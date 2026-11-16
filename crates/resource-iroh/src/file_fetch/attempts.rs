use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, Weak};

use resource_core::LocalWorkHandle;
use resource_core::repository::Repository;
use resource_crypto::DomainIndexKey;
use resource_service::ResourceSession;
use resource_types::FileFetchId;

use crate::{DeviceConnection, TransportError};

use super::{FileFetchAttempt, FileFetchTurn};

type Key = (FileFetchId, usize);
type Registry = Mutex<BTreeSet<Key>>;

/// Host-owned admission for independently scheduled source attempts. One
/// coordinator is used for this handle; it stores only active pair identities,
/// never task state, resource qualifications or successful acquisition.
///
/// Each wish may use different connections concurrently. The same wish and
/// exact connection may have only one admitted attempt until it finishes or
/// is dropped, including on a consuming wait failure. Retryable advance
/// errors keep the slot. The host still drives and cancels those attempts.
/// Dropping this index does not cancel independently owned attempts.
pub struct FileFetchAttempts<'h> {
    handle: &'h LocalWorkHandle,
    active: Arc<Registry>,
}

impl<'h> FileFetchAttempts<'h> {
    pub fn new(handle: &'h LocalWorkHandle) -> Self {
        Self {
            handle,
            active: Arc::default(),
        }
    }

    /// Start through the original wish and device checks. None means this
    /// exact pair already has an attempt, not completion or source failure.
    /// A rejected start releases its slot; no lock spans validation or IO.
    pub fn begin<'k, R: Repository>(
        &self,
        turn: FileFetchTurn,
        session: &ResourceSession<R>,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<Option<FileFetchAttempt<'h, 'k>>, TransportError> {
        let key = (turn.id, Arc::as_ptr(&turn.connection) as usize);
        if !self
            .active
            .lock()
            .expect("file-fetch attempt index poisoned")
            .insert(key)
        {
            return Ok(None);
        }
        let slot = AttemptSlot {
            registry: Arc::downgrade(&self.active),
            key,
            _connection: Arc::clone(&turn.connection),
        };
        let mut attempt = turn.begin(session, self.handle, index, maximum_response_bytes)?;
        attempt.slot = Some(slot);
        Ok(Some(attempt))
    }
}

pub(super) struct AttemptSlot {
    registry: Weak<Registry>,
    key: Key,
    // Keep the allocation identity unique until after removing its slot.
    _connection: Arc<DeviceConnection>,
}

impl Drop for AttemptSlot {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .lock()
                .expect("file-fetch attempt index poisoned")
                .remove(&self.key);
        }
    }
}
