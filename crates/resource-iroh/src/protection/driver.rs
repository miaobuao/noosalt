use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{Caller, Kernel};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_service::{CustodyTaskKey, ProtectionChanged, ResourceSession};
use resource_types::seal::ResourceSealProof;
use resource_types::{DomainControlId, RecoveryTargetId};

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::schedule::ScanCursor;
use super::{
    ProtectionAttempts, ProtectionDispatch, ProtectionOutcome, ProtectionReady, ProtectionSchedule,
    ProtectionTargets, ProtectionWaits,
};

#[must_use = "advance this action or explicitly drop its ready attempt"]
#[expect(
    clippy::large_enum_variant,
    reason = "keep the ready owner inline without allocating for every dispatch"
)]
pub enum ProtectionAction<'a> {
    Changed,
    Scan,
    Ready(ProtectionReady<'a>),
}

/// Pull-driven orchestrator for autonomous file protection uploads,
/// live replica verification, and check-failure self-healing across connected
/// approved targets. Never borrows `ResourceSession` or `ObjectRepository`
/// across `next().await`.
#[must_use = "drive next and advance, or drop to abandon runtime attempts"]
pub struct ProtectionDriver<'a> {
    caller: &'a Caller,
    index: &'a DomainIndexKey,
    maximum_response: usize,
    schedule: ProtectionSchedule<'a>,
    attempts: ProtectionAttempts<'a>,
    waits: ProtectionWaits<'a>,
    changed: ProtectionChanged,
    scan: Option<ScanCursor>,
    prefer_scan: bool,
    prefer_change: bool,
}

impl<'a> ProtectionDriver<'a> {
    pub fn new<R: Repository>(
        session: &ResourceSession<R>,
        caller: &'a Caller,
        index: &'a DomainIndexKey,
        targets: ProtectionTargets,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        let changed = session.protection_changed(caller)?;
        let schedule = ProtectionSchedule::new(caller, targets);
        Ok(Self {
            caller,
            index,
            maximum_response: maximum_response_bytes,
            schedule,
            attempts: ProtectionAttempts::new(caller),
            waits: ProtectionWaits::new(),
            changed,
            scan: Some(ScanCursor::new()),
            prefer_scan: true,
            prefer_change: true,
        })
    }

    pub async fn next(&mut self) -> ProtectionAction<'a> {
        poll_fn(|cx| {
            if self.prefer_change && Pin::new(&mut self.changed).poll(cx).is_ready() {
                self.prefer_change = false;
                return Poll::Ready(ProtectionAction::Changed);
            }
            if self.scan.is_some() && self.prefer_scan {
                self.prefer_change = true;
                self.prefer_scan = false;
                return Poll::Ready(ProtectionAction::Scan);
            }
            if let Poll::Ready(Some(ready)) = self.waits.poll_next(cx) {
                self.prefer_change = true;
                self.prefer_scan = true;
                return Poll::Ready(ProtectionAction::Ready(ready));
            }
            if self.scan.is_some() {
                self.prefer_change = true;
                self.prefer_scan = false;
                Poll::Ready(ProtectionAction::Scan)
            } else if Pin::new(&mut self.changed).poll(cx).is_ready() {
                self.prefer_change = false;
                Poll::Ready(ProtectionAction::Changed)
            } else {
                Poll::Pending
            }
        })
        .await
    }

    pub fn advance<R: Repository>(
        &mut self,
        action: ProtectionAction<'a>,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> Result<Option<ProtectionDispatch<'a>>, TransportError> {
        match action {
            ProtectionAction::Changed => {
                self.changed = session.protection_changed(self.caller)?;
                self.waits.cancel_finished(session, self.caller)?;
                self.rescan();
                Ok(None)
            }
            ProtectionAction::Scan => {
                let Some(scan) = self.scan.as_mut() else {
                    return Ok(None);
                };
                let Some(turn) = scan.next(&mut self.schedule, session, &self.attempts)? else {
                    self.scan = None;
                    return Ok(None);
                };
                let key = turn.task.key;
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
                    Err(error) => Ok(Some(ProtectionDispatch {
                        key,
                        connection,
                        outcome: ProtectionOutcome::Failed {
                            error,
                            attempt: None,
                        },
                    })),
                }
            }
            ProtectionAction::Ready(ready) => Ok(Some(self.waits.dispatch(
                ready,
                session,
                self.caller,
                objects,
                proofs,
                entropy,
            ))),
        }
    }

    pub fn rescan(&mut self) {
        self.scan = Some(self.schedule.restart_scan());
    }

    /// Queue an explicit live replica check (even on `ReplicaVerified`
    /// replicas) and trigger a finite rescan.
    pub fn request_recheck(&mut self, key: CustodyTaskKey) -> bool {
        let inserted = self.schedule.request_recheck(key);
        self.rescan();
        inserted
    }

    /// Queue explicit live replica checks for every `ReplicaVerified` version
    /// relying on `destination` and trigger a finite rescan.
    pub fn request_target_rechecks<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        destination: RecoveryTargetId,
    ) -> Result<usize, TransportError> {
        let count = self
            .schedule
            .request_target_rechecks(session, destination)?;
        if count > 0 {
            self.rescan();
        }
        Ok(count)
    }

    /// Register or replace the live `DeviceConnection` for `destination`.
    /// Cancels superseded in-flight waits for `destination` when replaced so
    /// the new connection can take over without blocked slots.
    pub fn insert_target(
        &mut self,
        kernel: &Kernel,
        destination: RecoveryTargetId,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        let inserted = self
            .schedule
            .insert_target(kernel, destination, connection)?;
        if inserted {
            self.waits.cancel_destination(destination);
            self.rescan();
        }
        Ok(inserted)
    }

    /// Unregister `destination` and cancel any queued attempts targeting it.
    pub fn remove_target(&mut self, destination: RecoveryTargetId) -> bool {
        let removed = self.schedule.remove_target(destination).is_some();
        self.waits.cancel_destination(destination);
        if removed {
            self.rescan();
        }
        removed
    }

    /// Remove this exact `DeviceConnection` instance from all targets and
    /// cancel its queued attempts without affecting replacements.
    pub fn remove_connection(&mut self, connection: &Arc<DeviceConnection>) -> usize {
        let removed = self.schedule.remove_connection(connection).len();
        self.waits.cancel_connection(connection);
        if removed > 0 {
            self.rescan();
        }
        removed
    }

    pub fn waits_mut(&mut self) -> &mut ProtectionWaits<'a> {
        &mut self.waits
    }
}
