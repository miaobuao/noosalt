use std::sync::Arc;

use peer_workflows::ResourceSession;
use protocol_crypto::DomainIndexKey;
use protocol_types::FileFetchId;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, LocalWorkHandle};

use crate::streams::ConnectionOwner;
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

/// A finite pass over the schedule's current sources. Each source gets only
/// its original finite wish sweep; new wishes cannot extend that sweep.
/// Dropping a partial scan preserves the original schedule's cursor.
///
/// After None, a host can wait for an in-flight attempt or an independently
/// subscribed change instead of spinning over already admitted pairs.
/// Exhaustion says nothing about acquisition, availability or future work.
/// Source insertion/removal waits until this local scan is dropped; network
/// waits remain independently owned and must not block local scheduling.
#[must_use = "drive the finite scan or drop it to resume the schedule"]
pub struct FileFetchScan<'s, 'h> {
    schedule: &'s mut FileFetchSchedule<'h>,
    cursor: ScanCursor,
}

pub(super) struct ScanCursor {
    sources_left: usize,
    current_counted: bool,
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

    pub fn scan(&mut self) -> FileFetchScan<'_, 'h> {
        let cursor = ScanCursor::new(self);
        FileFetchScan {
            schedule: self,
            cursor,
        }
    }

    pub(super) fn restart_scan(&mut self) -> ScanCursor {
        // Finish the current finite sweep before starting a full new pass.
        // Resetting it on each change can rotate wishes and sources in
        // lockstep, permanently skipping pairs. The extra prefix preserves
        // its progress; the full pass also includes later arrivals there.
        let mut cursor = ScanCursor::new(self);
        cursor.sources_left += usize::from(self.remaining > 0);
        cursor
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
        let Some(source) = self.source.as_ref() else {
            return Ok(None);
        };
        if let Err(error) = session
            .kernel()?
            .check_device_session(source.session(), source.observation())
        {
            self.sources.remove(source);
            self.source = None;
            self.remaining = 0;
            return Err(error.into());
        }
        let Some(next) = session.next_file_fetch(self.handle)? else {
            self.source = None;
            self.remaining = 0;
            return Ok(None);
        };
        let id = next.id;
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

impl FileFetchScan<'_, '_> {
    /// Select one ordinary turn, or end this scan. Invalid sources consume
    /// their place and return the original error; later calls can continue.
    /// No task list, history scan, IO, entropy or persistent cursor is added.
    pub fn next<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
    ) -> Result<Option<FileFetchTurn>, TransportError> {
        self.cursor.next(self.schedule, session)
    }
}

impl ScanCursor {
    pub(super) fn new(schedule: &FileFetchSchedule<'_>) -> Self {
        Self {
            sources_left: schedule.sources.len(),
            current_counted: false,
        }
    }

    pub(super) fn next<R: Repository>(
        &mut self,
        schedule: &mut FileFetchSchedule<'_>,
        session: &mut ResourceSession<R>,
    ) -> Result<Option<FileFetchTurn>, TransportError> {
        if !self.current_counted || schedule.remaining == 0 {
            if self.sources_left == 0 {
                session.pending_file_fetch_count(schedule.handle)?;
                return Ok(None);
            }
            self.sources_left -= 1;
            self.current_counted = true;
        }
        let next = schedule.next(session);
        if matches!(next, Ok(None)) {
            self.sources_left = 0;
            self.current_counted = false;
        }
        next
    }
}
