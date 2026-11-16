use std::sync::Arc;

use resource_core::repository::Repository;
use resource_core::{Kernel, LocalWorkHandle};
use resource_crypto::DomainIndexKey;
use resource_service::ResourceSession;
use resource_types::FileFetchId;

use crate::resource::ConnectionOwner;
use crate::{DeviceConnection, DeviceSourceQueue, TransportError};

use super::FileFetchAttempt;

/// One disposable host scheduling hint. Opening an attempt still rechecks
/// the original wish, device session and independent resource qualifications.
pub struct FileFetchTurn {
    pub id: FileFetchId,
    pub connection: Arc<DeviceConnection>,
}

impl FileFetchTurn {
    /// Consume the hint into an independently owned source attempt. The
    /// original wish and device session are checked again before any IO.
    /// Removing its source from the schedule does not cancel this owner.
    pub fn begin<'h, 'k, R: Repository>(
        self,
        session: &ResourceSession<R>,
        handle: &'h LocalWorkHandle,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<FileFetchAttempt<'h, 'k>, TransportError> {
        FileFetchAttempt::begin(
            ConnectionOwner::Shared(self.connection),
            session,
            handle,
            self.id,
            index,
            maximum_response_bytes,
        )
    }
}

/// Give each source a finite sweep of the original pending FIFO. Advancing
/// both queues once per wish would permanently pair some wishes and sources.
/// A sweep counts its initial pending population, then uses only the existing
/// selector. Later arrivals cannot extend a sweep or overtake its waiters.
///
/// This is the sole selector for this handle while in use. The host drives
/// turns independently of network waits and owns/cancels actual attempts.
/// Turns do not reserve attempts or promise availability or eventual delivery.
/// The host supplies candidates it is willing to query for these wishes;
/// selection itself transmits no scope and discovers no resource provider.
pub struct FileFetchSchedule<'h> {
    handle: &'h LocalWorkHandle,
    sources: DeviceSourceQueue,
    source: Option<Arc<DeviceConnection>>,
    remaining: usize,
}

impl<'h> FileFetchSchedule<'h> {
    pub fn new(handle: &'h LocalWorkHandle, sources: DeviceSourceQueue) -> Self {
        Self {
            handle,
            sources,
            source: None,
            remaining: 0,
        }
    }

    pub fn insert(
        &mut self,
        kernel: &Kernel,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        self.sources.insert(kernel, connection)
    }

    /// Stop issuing turns for this exact source. Previously issued owners and
    /// attempts must be cancelled separately by the host.
    pub fn remove(&mut self, connection: &Arc<DeviceConnection>) -> bool {
        if self
            .source
            .as_ref()
            .is_some_and(|source| Arc::ptr_eq(source, connection))
        {
            self.source = None;
            self.remaining = 0;
        }
        self.sources.remove(connection)
    }

    /// One selection, with no IO, entropy, task copying or pending-list scan.
    /// A stale candidate ends its sweep and yields an error; the next call can
    /// select another source. All durable wish state remains in the service.
    pub fn next<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
    ) -> Result<Option<FileFetchTurn>, TransportError> {
        let count = session.pending_file_fetch_count(self.handle)?;
        if count == 0 {
            self.source = None;
            self.remaining = 0;
            return Ok(None);
        }
        if self.remaining == 0 {
            self.source = None;
            self.source = self.sources.next(session.kernel()?)?;
            if self.source.is_none() {
                return Ok(None);
            }
            self.remaining = count;
        }
        let source = self.source.as_ref().unwrap();
        if let Err(error) = session
            .kernel()?
            .check_device_session(source.session(), source.observation())
        {
            self.sources.remove(source);
            self.source = None;
            self.remaining = 0;
            return Err(error.into());
        }
        let id = session
            .next_file_fetch(self.handle)?
            .expect("nonempty pending index")
            .id;
        self.remaining -= 1;
        Ok(Some(FileFetchTurn {
            id,
            connection: Arc::clone(source),
        }))
    }

    pub fn into_sources(self) -> DeviceSourceQueue {
        self.sources
    }
}
