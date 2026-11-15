use std::fmt;

use resource_core::RuleError;
use resource_core::objects::ObjectError;
use resource_core::repository::RepositoryError;
use resource_core::retention::RetentionError;
use resource_crypto::CryptoError;
use resource_types::ObjectId;
use resource_types::codec::DecodeError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentError {
    Rule(RuleError),
    Crypto(CryptoError),
    Decode(DecodeError),
    Repository(RepositoryError),
    Retention(RetentionError),
    Object(ObjectError),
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
