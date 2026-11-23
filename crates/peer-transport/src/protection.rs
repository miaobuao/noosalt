use peer_workflows::{CustodyTaskKey, CustodyTaskKind, FileProtectionStatus, ResourceSession};
use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::recovery::SignedCustodyReceiptV1;
use protocol_types::replication::ReplicaCustodyScope;
use protocol_types::seal::ResourceSealProof;
use protocol_types::{BackupId, DomainControlId, ObjectId};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, DeviceSessionInvalidated, FileReadRequest, RuleError};

use crate::streams::ConnectionOwner;
use crate::{
    CustodyCheckFetch, CustodyCheckProgress, CustodyClient, CustodyOpening, CustodyUpload,
    CustodyUploadProgress, DeviceConnection, TransportError,
};

mod schedule;
pub use schedule::{ProtectionScan, ProtectionSchedule, ProtectionTargets, ProtectionTurn};
mod attempts;
use attempts::AttemptSlot;
pub use attempts::ProtectionAttempts;
mod waits;
pub use waits::{ProtectionEvent, ProtectionReady, ProtectionWaits};
mod driver;
pub use driver::{ProtectionAction, ProtectionDriver};
mod dispatch;
pub use dispatch::{ProtectionDispatch, ProtectionOutcome};

enum Phase<'c, 'k> {
    Opening(CustodyOpening<'c>),
    UploadClient(CustodyClient<'c>),
    Upload(Box<CustodyUpload<'c>>),
    CheckClient(CustodyClient<'c>),
    Check(Box<CustodyCheckFetch<'c, 'k>>),
    Verified(FileProtectionStatus),
    CheckFailed(FileProtectionStatus),
    Unavailable,
}

/// Bounded advancement observations for one protection/custody attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ProtectionProgress {
    /// A local phase handoff completed; yield before advancing again.
    Progressed,
    NeedsNetwork,
    UploadBodyObject(ObjectId),
    ReceiptRecorded,
    CheckBundleVerified,
    CheckBodyObjectVerified(ObjectId),
    Verified,
    CheckFailed,
    Unavailable,
}

/// One destination-bound upload and live verification attempt for a
/// `(target, version, destination)` protection replica task. Never holds a
/// `ResourceSession` or `ObjectRepository` borrow across `.await`.
#[must_use = "advance or drop the protection attempt without deleting durable plans"]
pub struct ProtectionAttempt<'c, 'k> {
    owner: ConnectionOwner<'c>,
    caller: &'c Caller,
    key: CustodyTaskKey,
    backup: BackupId,
    kind: CustodyTaskKind,
    recheck: bool,
    index: &'k DomainIndexKey,
    maximum_response: usize,
    receipt: Option<Box<SignedCustodyReceiptV1>>,
    phase: Option<Phase<'c, 'k>>,
    slot: Option<AttemptSlot>,
}

impl DeviceConnection {
    /// Start an autonomous protection upload/verification attempt for `key`
    /// over this qualified `DeviceConnection`.
    pub fn begin_protection<'c, 'k, R: Repository>(
        &'c self,
        session: &ResourceSession<R>,
        caller: &'c Caller,
        key: CustodyTaskKey,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<ProtectionAttempt<'c, 'k>, TransportError> {
        ProtectionAttempt::begin(
            ConnectionOwner::Borrowed(self),
            session,
            caller,
            key,
            false,
            index,
            maximum_response_bytes,
        )
    }

    /// Start an explicit live replica verification (or repair if `CheckFailed`)
    /// for `key`, including already `ReplicaVerified` replicas.
    pub fn begin_protection_recheck<'c, 'k, R: Repository>(
        &'c self,
        session: &ResourceSession<R>,
        caller: &'c Caller,
        key: CustodyTaskKey,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<ProtectionAttempt<'c, 'k>, TransportError> {
        ProtectionAttempt::begin(
            ConnectionOwner::Borrowed(self),
            session,
            caller,
            key,
            true,
            index,
            maximum_response_bytes,
        )
    }
}

impl<'c, 'k> ProtectionAttempt<'c, 'k> {
    pub(super) fn begin<R: Repository>(
        owner: ConnectionOwner<'c>,
        session: &ResourceSession<R>,
        caller: &'c Caller,
        key: CustodyTaskKey,
        recheck: bool,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        session.verify_replica_custody_check_session(
            caller,
            owner.session(),
            owner.observation(),
            key.destination,
        )?;
        let kernel = session.kernel()?;
        kernel.check_domain_index_key(key.target.domain, index)?;
        let task = if recheck {
            session.custody_recheck_task(caller, key)?
        } else {
            session.custody_task_for(caller, key)?
        }
        .ok_or(peer_workflows::IntentError::UnknownFileProtection)?;
        if matches!(
            task.kind,
            CustodyTaskKind::UploadAndVerify | CustodyTaskKind::RepairAndVerify
        ) {
            let status = session.file_protection_status(caller, key.target, key.version)?;
            if status.backup != Some(task.backup) {
                return Err(peer_workflows::IntentError::InvalidSessionState.into());
            }
            // Validate plan profile compatibility before opening any QUIC stream.
            drop(session.begin_replica_custody_upload(
                caller,
                owner.session(),
                owner.observation(),
                key.destination,
                key.target,
                key.version,
            )?);
        }
        let scope = ReplicaCustodyScope {
            destination: key.destination,
            backup: task.backup,
        };
        let opening =
            CustodyOpening::begin_with_owner(owner.clone(), kernel, scope, maximum_response_bytes)?;
        Ok(Self {
            owner,
            caller,
            key,
            backup: task.backup,
            kind: task.kind,
            recheck,
            index,
            maximum_response: maximum_response_bytes,
            receipt: None,
            phase: Some(Phase::Opening(opening)),
            slot: None,
        })
    }
}

impl ProtectionAttempt<'_, '_> {
    pub fn key(&self) -> CustodyTaskKey {
        self.key
    }

    pub fn kind(&self) -> CustodyTaskKind {
        self.kind
    }

    pub fn receipt(&self) -> Option<&SignedCustodyReceiptV1> {
        self.receipt.as_deref()
    }

    pub(crate) fn has_phase(&self) -> bool {
        self.phase.is_some()
    }

    fn invalidated(&self) -> Result<DeviceSessionInvalidated, TransportError> {
        match self.phase.as_ref().ok_or(TransportError::Finished)? {
            Phase::Opening(opening) => Ok(opening.invalidated()),
            Phase::UploadClient(client) | Phase::CheckClient(client) => Ok(client.invalidated()),
            Phase::Upload(upload) => Ok(upload.invalidated()),
            Phase::Check(check) => Ok(check.invalidated()),
            Phase::Verified(_) | Phase::CheckFailed(_) | Phase::Unavailable => {
                Ok(self.owner.session().invalidated())
            }
        }
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectionProgress, TransportError> {
        let kernel = session.kernel()?;
        if !std::ptr::eq(caller, self.caller)
            && kernel.caller_subject(caller)? != kernel.caller_subject(self.caller)?
        {
            return Err(RuleError::WrongSubject.into());
        }
        match self.phase.as_mut().ok_or(TransportError::Finished)? {
            Phase::Opening(_) => return Ok(ProtectionProgress::NeedsNetwork),
            Phase::Upload(upload) => {
                match upload.advance(session, self.caller, objects, entropy)? {
                    CustodyUploadProgress::NeedsNetwork => {
                        return Ok(ProtectionProgress::NeedsNetwork);
                    }
                    CustodyUploadProgress::NeedBodyObject(id) => {
                        return Ok(ProtectionProgress::UploadBodyObject(id));
                    }
                    CustodyUploadProgress::ReceiptRecorded(receipt) => {
                        self.receipt = Some(receipt);
                        return Ok(ProtectionProgress::ReceiptRecorded);
                    }
                    CustodyUploadProgress::Unavailable => {
                        let Some(Phase::Upload(upload)) = self.phase.take() else {
                            unreachable!();
                        };
                        if let Ok((client, _)) = upload.finish() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort stream close after peer reported custody unavailable"
                            )]
                            let _ = client.finish();
                        }
                        self.phase = Some(Phase::Unavailable);
                        return Ok(ProtectionProgress::Unavailable);
                    }
                    CustodyUploadProgress::Complete => {}
                }
            }
            Phase::Check(check) => match check.advance(session, self.caller, entropy)? {
                CustodyCheckProgress::NeedsNetwork => return Ok(ProtectionProgress::NeedsNetwork),
                CustodyCheckProgress::BundleVerified => {
                    return Ok(ProtectionProgress::CheckBundleVerified);
                }
                CustodyCheckProgress::ObjectVerified(id) => {
                    return Ok(ProtectionProgress::CheckBodyObjectVerified(id));
                }
                CustodyCheckProgress::Verified(status) => {
                    let Some(Phase::Check(check)) = self.phase.take() else {
                        unreachable!();
                    };
                    check.into_client()?.finish()?;
                    self.phase = Some(Phase::Verified(status));
                    return Ok(ProtectionProgress::Verified);
                }
                CustodyCheckProgress::Failed(status) => {
                    let Some(Phase::Check(check)) = self.phase.take() else {
                        unreachable!();
                    };
                    if let Ok(client) = check.into_client() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort stream close after custody verification failed"
                        )]
                        let _ = client.finish();
                    }
                    self.phase = Some(Phase::CheckFailed(status));
                    return Ok(ProtectionProgress::CheckFailed);
                }
            },
            Phase::Verified(_) => return Ok(ProtectionProgress::Verified),
            Phase::CheckFailed(_) => return Ok(ProtectionProgress::CheckFailed),
            Phase::Unavailable => return Ok(ProtectionProgress::Unavailable),
            Phase::UploadClient(_) | Phase::CheckClient(_) => {}
        }

        self.phase = Some(match self.phase.take().ok_or(TransportError::Finished)? {
            Phase::UploadClient(client) => Phase::Upload(Box::new(client.begin_upload(
                session,
                self.caller,
                self.key.target,
                self.key.version,
            )?)),
            Phase::Upload(upload) => {
                let (client, receipt) = upload.finish()?;
                if self.receipt.is_none()
                    && let Some(receipt) = receipt
                {
                    self.receipt = Some(Box::new(receipt));
                }
                Phase::CheckClient(client)
            }
            Phase::CheckClient(client) => {
                let check = session.begin_custody_replica_check(
                    self.caller,
                    self.key.destination,
                    FileReadRequest {
                        target: self.key.target,
                        version: self.key.version.fact_id(),
                        proofs,
                    },
                    self.index,
                )?;
                Phase::Check(Box::new(client.begin_replica_check(
                    session,
                    self.caller,
                    check,
                )?))
            }
            _ => unreachable!(),
        });
        Ok(ProtectionProgress::Progressed)
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        self.phase = Some(match self.phase.take().ok_or(TransportError::Finished)? {
            Phase::Opening(opening) => {
                let client = opening.open().await?;
                match self.kind {
                    CustodyTaskKind::UploadAndVerify | CustodyTaskKind::RepairAndVerify => {
                        Phase::UploadClient(client)
                    }
                    CustodyTaskKind::Verify => Phase::CheckClient(client),
                }
            }
            Phase::Upload(mut upload) => {
                *upload = upload.exchange().await?;
                Phase::Upload(upload)
            }
            Phase::Check(mut check) => {
                *check = check.exchange().await?;
                Phase::Check(check)
            }
            _ => return Err(TransportError::WrongProtocol),
        });
        Ok(self)
    }

    /// Re-arm an `Unavailable` or `CheckFailed` attempt for explicit host retry
    /// (for example before parking via `waits_mut().resume_after(...)`). Returns
    /// `Ok(false)` if the underlying task no longer needs work (e.g. target
    /// revoked or externally verified).
    pub fn retry<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
    ) -> Result<bool, TransportError> {
        if !matches!(self.phase, Some(Phase::Unavailable | Phase::CheckFailed(_))) {
            return Err(TransportError::WrongProtocol);
        }
        session.verify_replica_custody_check_session(
            self.caller,
            self.owner.session(),
            self.owner.observation(),
            self.key.destination,
        )?;
        let Some(task) = (if self.recheck {
            session.custody_recheck_task(self.caller, self.key)?
        } else {
            session.custody_task_for(self.caller, self.key)?
        }) else {
            return Ok(false);
        };
        let scope = ReplicaCustodyScope {
            destination: self.key.destination,
            backup: task.backup,
        };
        let opening = CustodyOpening::begin_with_owner(
            self.owner.clone(),
            session.kernel()?,
            scope,
            self.maximum_response,
        )?;
        self.backup = task.backup;
        self.kind = task.kind;
        self.receipt = None;
        self.phase = Some(Phase::Opening(opening));
        Ok(true)
    }

    pub(crate) fn take_verified(
        mut self,
    ) -> Result<(FileProtectionStatus, Option<Box<SignedCustodyReceiptV1>>), TransportError> {
        let Some(Phase::Verified(status)) = self.phase.take() else {
            return Err(TransportError::WrongProtocol);
        };
        Ok((status, self.receipt.take()))
    }

    pub(crate) fn check_failed_status(&self) -> Result<FileProtectionStatus, TransportError> {
        let Some(Phase::CheckFailed(status)) = self.phase.as_ref() else {
            return Err(TransportError::WrongProtocol);
        };
        Ok(status.clone())
    }
}
