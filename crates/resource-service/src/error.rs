use std::fmt;

use resource_core::RuleError;
use resource_core::repository::RepositoryError;
use resource_crypto::CryptoError;
use resource_types::codec::DecodeError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentError {
    Rule(RuleError),
    Crypto(CryptoError),
    Decode(DecodeError),
    Repository(RepositoryError),
    OperationConflict,
    UnknownOperation,
    UnplannedOperation,
    NeedsReauthorization,
    RecoveryRequired,
    InvalidOperation,
    InvalidStore,
    InvalidControlState,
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

impl fmt::Display for IntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IntentError {}
