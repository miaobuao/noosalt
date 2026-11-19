use peer_workflows::{CustodyTaskKey, FileProtectionStatus, ResourceSession};
use protocol_crypto::EntropySource;
use protocol_types::DomainControlId;
use protocol_types::recovery::SignedCustodyReceiptV1;
use protocol_types::seal::ResourceSealProof;
use replica_kernel::Caller;
use replica_kernel::repository::{ObjectRepository, Repository};

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::{ProtectionAttempt, ProtectionProgress, ProtectionReady, ProtectionWaits};

#[must_use = "handle unavailable/failed outcomes before dispatching again"]
pub struct ProtectionDispatch<'a> {
    pub key: CustodyTaskKey,
    pub(super) connection: ConnectionOwner<'a>,
    pub(super) outcome: ProtectionOutcome<'a>,
}

impl<'a> ProtectionDispatch<'a> {
    pub fn connection(&self) -> &DeviceConnection {
        &self.connection
    }

    pub fn into_outcome(self) -> ProtectionOutcome<'a> {
        self.outcome
    }
}

pub enum ProtectionOutcome<'a> {
    Progressed(ProtectionProgress),
    Verified {
        status: FileProtectionStatus,
        receipt: Option<Box<SignedCustodyReceiptV1>>,
    },
    CheckFailed {
        status: FileProtectionStatus,
        attempt: Box<ProtectionAttempt<'a, 'a>>,
    },
    Unavailable {
        attempt: Box<ProtectionAttempt<'a, 'a>>,
    },
    Failed {
        error: TransportError,
        attempt: Option<Box<ProtectionAttempt<'a, 'a>>>,
    },
}

impl<'a> ProtectionWaits<'a> {
    pub fn dispatch<R: Repository>(
        &mut self,
        ready: ProtectionReady<'a>,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        objects: &mut impl ObjectRepository,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> ProtectionDispatch<'a> {
        let ProtectionReady {
            key,
            connection,
            result,
        } = ready;
        let outcome = match result {
            Err(error) => ProtectionOutcome::Failed {
                error,
                attempt: None,
            },
            Ok(mut attempt) => match attempt.advance(session, caller, objects, proofs, entropy) {
                Err(error) => ProtectionOutcome::Failed {
                    error,
                    attempt: attempt.has_phase().then(|| Box::new(attempt)),
                },
                Ok(ProtectionProgress::Verified) => match attempt.take_verified() {
                    Ok((status, receipt)) => ProtectionOutcome::Verified { status, receipt },
                    Err(error) => ProtectionOutcome::Failed {
                        error,
                        attempt: None,
                    },
                },
                Ok(ProtectionProgress::CheckFailed) => match attempt.check_failed_status() {
                    Ok(status) => ProtectionOutcome::CheckFailed {
                        status,
                        attempt: Box::new(attempt),
                    },
                    Err(error) => ProtectionOutcome::Failed {
                        error,
                        attempt: None,
                    },
                },
                Ok(ProtectionProgress::Unavailable) => ProtectionOutcome::Unavailable {
                    attempt: Box::new(attempt),
                },
                Ok(progress) => {
                    match progress {
                        ProtectionProgress::NeedsNetwork => self.exchange(attempt),
                        _ => self.resume(attempt),
                    }
                    ProtectionOutcome::Progressed(progress)
                }
            },
        };
        ProtectionDispatch {
            key,
            connection,
            outcome,
        }
    }
}
