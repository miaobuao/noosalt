use std::fmt;

use protocol_core::{CoreError, DecodeError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelError {
    Core(CoreError),
    Decode(DecodeError),
    UnknownUser,
    UnknownDevice,
    DeviceRetired,
    UnknownDomain,
    MissingPhaseSecret,
    UnknownObject,
    Unauthorized,
    DomainFrozen,
    PreRotationBarrierActive,
    ClosedPhase,
    ParentDomainInvalid,
    MissingParentControlAnchor,
    InvalidControlChain,
    InvalidGenesisBinding,
    InvalidBodyForParents,
    InvalidParentCount,
    SubkeyRequired,
    SubkeyForbidden,
    SubkeyGenesisRefsForbidden,
    InvalidGenesisRetentionRefs,
    SubkeyUnauthorized,
    MissingPayloadRetentionRef,
    CompressionForbiddenForObject,
    PayloadTooLarge,
    RetainedRefsLimitExceeded,
    CrossDomainBlobForbidden,
    ContentRootMismatch,
    InvalidBlobRange,
    MissingBlobChunk,
    InvalidHandshake,
    QuotaExceeded,
    TakeoverAlreadyAuthorized,
    TakeoverUnauthorized,
    TakeoverOwnerStillActive,
    TakeoverBaseNotCertified,
    InvalidRetentionPin,
}

impl From<CoreError> for KernelError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<DecodeError> for KernelError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for KernelError {}
