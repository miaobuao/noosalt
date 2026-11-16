use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{Kernel, LocalWorkHandle};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_service::{FileFetchChanged, ResourceSession};
use resource_types::DomainControlId;
use resource_types::seal::ResourceSealProof;

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, DeviceSourceQueue, TransportError};

use super::schedule::ScanCursor;
use super::{
    FileFetchAttempts, FileFetchDispatch, FileFetchOutcome, FileFetchReady, FileFetchSchedule,
    FileFetchWaits,
};

/// One scheduling or dispatch turn. Pass it back to the driver that issued it through
/// advance before observing another turn. Dropping Ready abandons that owner;
/// dropping Changed or Scan preserves the driver's pending work.
#[must_use = "advance this action or explicitly abandon its ready owner"]
#[expect(
    clippy::large_enum_variant,
    reason = "keep the original ready owner inline without allocating for every dispatch"
)]
pub enum FileFetchAction<'a> {
    Changed,
    Scan,
    Ready(FileFetchReady<'a>),
}

/// Pull-driven execution around the original schedule, admission and waits.
/// Each host turn admits at most one pair or dispatches one ready owner.
/// Changes and work alternate when both exist; scanning and ready owners
/// also alternate, even across changes.
/// No session or repository borrow crosses next's wait.
///
/// The host yields between turns and supplies independent source/key/recovery
/// events. Unavailable and failures return unscheduled for explicit policy;
/// this driver discovers no providers and starts no tasks or retry timers.
/// Later change/source events rescan pending pairs whose admission was released;
/// handle failure reports and update candidates before continuing that scan.
/// Use one driver as the sole FIFO selector/admission coordinator for a handle.
/// Dropping it abandons queued runtime owners, never the durable wishes.
#[must_use = "drive next and advance, or drop to abandon runtime work"]
pub struct FileFetchDriver<'a> {
    handle: &'a LocalWorkHandle,
    index: &'a DomainIndexKey,
    maximum_response: usize,
    schedule: FileFetchSchedule<'a>,
    attempts: FileFetchAttempts<'a>,
    waits: FileFetchWaits<'a>,
    changed: FileFetchChanged,
    scan: Option<ScanCursor>,
    prefer_scan: bool,
    prefer_change: bool,
}

impl<'a> FileFetchDriver<'a> {
    /// Subscribe before examining work. The initial finite scan also handles
    /// wishes that predate this driver; an empty driver waits for a real event.
    pub fn new<R: Repository>(
        session: &ResourceSession<R>,
        handle: &'a LocalWorkHandle,
        index: &'a DomainIndexKey,
        sources: DeviceSourceQueue,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        let changed = session.file_fetch_changed(handle)?;
        let schedule = FileFetchSchedule::new(handle, sources);
        let scan = Some(ScanCursor::new(&schedule));
        Ok(Self {
            handle,
            index,
            maximum_response: maximum_response_bytes,
            schedule,
            attempts: FileFetchAttempts::new(handle),
            waits: FileFetchWaits::new(),
            changed,
            scan,
            prefer_scan: true,
            prefer_change: true,
        })
    }

    /// Observe one turn without borrowing a session. Cancelling this borrowed
    /// observation preserves queued owners, the finite scan and subscription.
    /// Already returned Ready owners remain the host's responsibility.
    pub async fn next(&mut self) -> FileFetchAction<'a> {
        poll_fn(|cx| {
            if self.prefer_change && Pin::new(&mut self.changed).poll(cx).is_ready() {
                self.prefer_change = false;
                return Poll::Ready(FileFetchAction::Changed);
            }
            if self.scan.is_some() && self.prefer_scan {
                self.prefer_change = true;
                self.prefer_scan = false;
                return Poll::Ready(FileFetchAction::Scan);
            }
            if let Poll::Ready(Some(ready)) = self.waits.poll_next(cx) {
                self.prefer_change = true;
                self.prefer_scan = true;
                return Poll::Ready(FileFetchAction::Ready(ready));
            }
            if self.scan.is_some() {
                self.prefer_change = true;
                self.prefer_scan = false;
                Poll::Ready(FileFetchAction::Scan)
            } else if Pin::new(&mut self.changed).poll(cx).is_ready() {
                self.prefer_change = false;
                Poll::Ready(FileFetchAction::Changed)
            } else {
                Poll::Pending
            }
        })
        .await
    }

    /// Execute one returned action. Changed rearms before cleanup and requests
    /// a full pass after the current source sweep. Scan selects at most one original
    /// pair, skipping
    /// active admission without spinning over the remainder. Ready uses the
    /// original one-step dispatch and its original completion transaction.
    ///
    /// Notifications may wait behind one work turn. Every dispatch still checks
    /// the original wish and qualification before IO or completion.
    /// None is a completed scheduling turn, not exhaustion or acquisition;
    /// observe next again after yielding. A stale source consumes its scan
    /// position and returns its error; later turns may continue the scan.
    pub fn advance<R: Repository>(
        &mut self,
        action: FileFetchAction<'a>,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> Result<Option<FileFetchDispatch<'a>>, TransportError> {
        match action {
            FileFetchAction::Changed => {
                self.changed = session.file_fetch_changed(self.handle)?;
                self.waits.cancel_finished(session, self.handle)?;
                self.rescan();
                Ok(None)
            }
            FileFetchAction::Scan => {
                let Some(scan) = self.scan.as_mut() else {
                    return Ok(None);
                };
                let Some(turn) = scan.next(&mut self.schedule, session)? else {
                    self.scan = None;
                    return Ok(None);
                };
                let id = turn.id;
                let connection = ConnectionOwner::Shared(Arc::clone(&turn.connection));
                match self
                    .attempts
                    .begin(turn, session, self.index, self.maximum_response)
                {
                    Ok(Some(attempt)) => {
                        self.waits.resume(attempt);
                        Ok(None)
                    }
                    Ok(None) => Ok(None),
                    Err(error) => Ok(Some(FileFetchDispatch {
                        id,
                        connection,
                        outcome: FileFetchOutcome::Failed {
                            error,
                            attempt: None,
                        },
                    })),
                }
            }
            FileFetchAction::Ready(ready) => Ok(Some(
                self.waits
                    .dispatch(ready, session, objects, proofs, entropy),
            )),
        }
    }

    /// Reconsider all current pending pairs after the unfinished source sweep.
    /// Repeated requests replace the finite pass without extending that sweep
    /// or accumulating more passes. Use this after an independent host event,
    /// such as new metadata, key material or an explicit retry decision. Active
    /// admission still skips existing owners. A stale handle requires a new
    /// driver after recovery; rescanning cannot refresh its authority.
    pub fn rescan(&mut self) {
        self.scan = Some(self.schedule.restart_scan());
    }

    /// Add a qualified candidate, then reconsider pending wishes through a new
    /// finite scan. Insertion sends no scope and grants no resource rights.
    pub fn insert_source(
        &mut self,
        kernel: &Kernel,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        let inserted = self.schedule.insert(kernel, connection)?;
        if inserted {
            self.rescan();
        }
        Ok(inserted)
    }

    /// Remove this exact candidate and cancel its queued owners immediately,
    /// including owners no longer in the source schedule. A same-endpoint
    /// replacement is unaffected. Returned/paused owners must be dropped by
    /// the host. Returns whether the source schedule changed.
    pub fn remove_source(&mut self, connection: &Arc<DeviceConnection>) -> bool {
        let removed = self.schedule.remove(connection);
        self.waits.cancel_connection(connection);
        if removed {
            self.rescan();
        }
        removed
    }

    /// Explicit host scheduling for paused owners and runtime cancellation.
    /// Use the original returned owner; never blindly resume Unavailable or a
    /// failed driver. The same admission slot remains live through deferral.
    pub fn waits_mut(&mut self) -> &mut FileFetchWaits<'a> {
        &mut self.waits
    }
}
