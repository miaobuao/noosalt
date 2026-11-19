use std::fmt;

use protocol_crypto::CryptoError;
use protocol_types::{FactId, ObjectId, ResourceRef};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleError {
    Crypto(CryptoError),
    WrongScope,
    WrongSubject,
    WrongTerm,
    MissingControl(ObjectId),
    MissingFact(FactId),
    MissingResource(ResourceRef),
    ResourceAlreadyExists,
    DuplicateDevice,
    InvalidChange,
    NotAuthorized,
    DeviceRetired,
    ManagementHostUnavailable,
    ControlFork,
    WaitingSeal,
    StaleRecovery,
    OwnershipUnproven,
    InvalidResourceMetadata,
    InvalidDirectoryMetadata,
    WrongResourceKind,
    AmbiguousResource,
    AmbiguousEntry,
    NonClosedSeal,
    ClosedPhase,
    StaleGeneration,
    Locked,
    CounterExhausted,
    RecipientsMismatch,
    WaitingKeys,
}

impl From<CryptoError> for RuleError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RuleError {}
