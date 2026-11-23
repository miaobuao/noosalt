use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use peer_workflows::{CustodyTaskKey, ResourceSession};
use protocol_crypto::DomainIndexKey;
use replica_kernel::Caller;
use replica_kernel::repository::Repository;

use crate::TransportError;

use super::{ProtectionAttempt, ProtectionTurn};

type Registry = Mutex<BTreeSet<CustodyTaskKey>>;

/// Single-flight host admission for active `(target, version, destination)`
/// protection tasks. Stores only active task keys, never durable plan state
/// or verification status.
pub struct ProtectionAttempts<'c> {
    caller: &'c Caller,
    active: Arc<Registry>,
}

impl<'c> ProtectionAttempts<'c> {
    pub fn new(caller: &'c Caller) -> Self {
        Self {
            caller,
            active: Arc::default(),
        }
    }

    pub fn contains(&self, key: CustodyTaskKey) -> bool {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key)
    }

    /// Admit at most one live attempt for `turn.task.key`. Returns `Ok(None)`
    /// when an attempt for this exact `(target, version, destination)` is
    /// already running or parked on a wait timer.
    pub fn begin<'k, R: Repository>(
        &self,
        turn: ProtectionTurn,
        session: &ResourceSession<R>,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<Option<ProtectionAttempt<'c, 'k>>, TransportError> {
        let key = turn.task.key;
        if !self
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key)
        {
            return Ok(None);
        }
        let slot = AttemptSlot {
            registry: Arc::downgrade(&self.active),
            key,
        };
        let mut attempt = turn.begin(session, self.caller, index, maximum_response_bytes)?;
        attempt.slot = Some(slot);
        Ok(Some(attempt))
    }
}

pub(super) struct AttemptSlot {
    registry: Weak<Registry>,
    key: CustodyTaskKey,
}

impl Drop for AttemptSlot {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.key);
        }
    }
}
