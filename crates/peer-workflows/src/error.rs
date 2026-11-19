use std::fmt;

use protocol_crypto::CryptoError;
use protocol_types::ObjectId;
use protocol_types::codec::DecodeError;
use replica_kernel::objects::ObjectError;
use replica_kernel::repository::RepositoryError;
use replica_kernel::retention::RetentionError;
use replica_kernel::{RecoveryBundleError, RuleError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentError {
    Rule(RuleError),
    Crypto(CryptoError),
    Decode(DecodeError),
    Repository(RepositoryError),
    Retention(RetentionError),
    Object(ObjectError),
    RecoveryBundle(RecoveryBundleError),
    UnprotectedObject,
    OperationConflict,
    UnknownOperation,
    UnplannedOperation,
    UnpreparedOperation,
    NeedsReauthorization,
    RecoveryRequired,
    InvalidOperation,
    InvalidStore,
    InvalidSessionState,
    UnknownObjectWork,
    InvalidObjectWork,
    ObjectWorkConflict,
    MissingWorkObject,
    UnknownFileImport,
    InvalidFileImport,
    FileImportConflict,
    FileImportOffsetMismatch { expected: u64, actual: u64 },
    IncompleteFileImport,
    InvalidFileReadCheckpoint,
    UnknownFileEdit,
    InvalidFileEdit,
    IncompleteFileEdit,
    InvalidFileCommitCheckpoint,
    UnknownFileFetch,
    InvalidFileFetch,
    FileFetchConflict,
    ManagementConflict,
    InvalidManagementResult,
    UnknownPhaseSecret,
    InvalidPhaseSecret,
    UnknownDomainIndexKey,
    InvalidDomainIndexKey,
    UnknownPrivateKey,
    InvalidPrivateKey,
    InvalidRecoveryMaterial,
    InvalidUserSetup,
    UserSetupConflict,
    StaleRecoveryRequest,
    RecoveryMaterial(crate::RecoveryMaterialError),
    MissingFileObject(ObjectId),
    UnknownRecoveryTarget,
    InvalidRecoveryTarget,
    RecoveryTargetConflict,
    NoApprovedRecoveryTarget,
    UnknownFileProtection,
    FileProtectionConflict,
    InvalidCustodyReceipt,
    MissingCustodyReceipt,
    InvalidCustodyReplicaCheck,
    IncompleteCustodyReplicaCheck,
    UnknownCustodyService,
    InvalidCustodyService,
    CustodyServiceConflict,
    InvalidCustodyOffer,
    InvalidCustodyRecovery,
    UnknownPairingCeremony,
    InvalidPairingCeremony,
    PairingCeremonyConflict,
    PairingRejected,
    UnknownInvitation,
    InvalidInvitation,
    InvitationConflict,
    InvitationConsumed,
    InvitationRevoked,
    UnknownOutboxOperation,
    InvalidOutboxOperation,
    OutboxOperationConflict,
    OutboxRejected,
}

impl From<RecoveryBundleError> for IntentError {
    fn from(error: RecoveryBundleError) -> Self {
        match error {
            RecoveryBundleError::Rule(error) => Self::Rule(error),
            RecoveryBundleError::Crypto(error) => Self::Crypto(error),
            RecoveryBundleError::Decode(error) => Self::Decode(error),
            RecoveryBundleError::Object(error) => Self::Object(error),
            RecoveryBundleError::Repository(error) => Self::Repository(error),
            RecoveryBundleError::MissingBodyObject(id) => Self::MissingFileObject(id),
            other => Self::RecoveryBundle(other),
        }
    }
}

impl From<crate::RecoveryMaterialError> for IntentError {
    fn from(error: crate::RecoveryMaterialError) -> Self {
        Self::RecoveryMaterial(error)
    }
}

impl From<RuleError> for IntentError {
    fn from(error: RuleError) -> Self {
        Self::Rule(error)
    }
}

impl From<CryptoError> for IntentError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<DecodeError> for IntentError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<RepositoryError> for IntentError {
    fn from(error: RepositoryError) -> Self {
        Self::Repository(error)
    }
}

impl From<RetentionError> for IntentError {
    fn from(error: RetentionError) -> Self {
        Self::Retention(error)
    }
}

impl From<ObjectError> for IntentError {
    fn from(error: ObjectError) -> Self {
        Self::Object(error)
    }
}

impl fmt::Display for IntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IntentError {}
