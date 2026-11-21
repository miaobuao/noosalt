use std::fmt;

use identity_root::IdentityError;
use peer_runtime::RuntimeError;
use peer_workflows::{HostError, IntentError, KeyHostError, ProductError, RecoveryMaterialError};
use replica_kernel::RuleError;
use replica_kernel::repository::RepositoryError;
use replica_kernel::retention::RetentionError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorCode {
    InvalidInput,
    NotFound,
    AlreadyExists,
    DuplicateAccount,
    PermissionDenied,
    KeyHostUnavailable,
    StorageBusy,
    StorageCorrupt,
    StorageError,
    MissingObject,
    NetworkError,
    DeviceRetired,
    Conflict,
    ReadOnly,
    NotADirectory,
    IsADirectory,
    SessionInvalidated,
    Cancelled,
    Unsupported,
    WrongPassword,
    UnsupportedCardType,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientError {
    pub code: ClientErrorCode,
    pub message: String,
}

impl ClientError {
    pub fn new(code: ClientErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::InvalidInput, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::NotFound, message)
    }

    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::AlreadyExists, message)
    }

    pub fn duplicate_account(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::DuplicateAccount, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::Internal, message)
    }

    pub fn key_host(context: &str, err: &KeyHostError) -> Self {
        Self::new(map_key_host_error(err), format!("{context}: {err}"))
    }

    pub fn recovery_material(context: &str, err: &RecoveryMaterialError) -> Self {
        let code = match err {
            RecoveryMaterialError::Unavailable
            | RecoveryMaterialError::InteractionRequired
            | RecoveryMaterialError::Busy => ClientErrorCode::KeyHostUnavailable,
            RecoveryMaterialError::Conflict => ClientErrorCode::Conflict,
            RecoveryMaterialError::WrongTarget => ClientErrorCode::InvalidInput,
            _ => ClientErrorCode::StorageError,
        };
        Self::new(code, format!("{context}: {err}"))
    }

    pub fn repository(context: &str, err: RepositoryError) -> Self {
        Self::new(map_repo_error(err), format!("{context}: {err}"))
    }

    pub fn from_runtime(context: &str, err: &RuntimeError) -> Self {
        Self::new(map_runtime_error(err), format!("{context}: {err}"))
    }

    pub fn identity(context: &str, err: &IdentityError) -> Self {
        let code = match err {
            IdentityError::WrongRecoveryPassword => ClientErrorCode::WrongPassword,
            IdentityError::UnsupportedRecoveryCardType => ClientErrorCode::UnsupportedCardType,
            IdentityError::WeakRecoveryPassword
            | IdentityError::HintTooLong
            | IdentityError::InvalidRecoveryCard
            | IdentityError::InvalidWordCount
            | IdentityError::InvalidMnemonic
            | IdentityError::UnsupportedPassphrase
            | IdentityError::UserMismatch => ClientErrorCode::InvalidInput,
            IdentityError::EntropyUnavailable | IdentityError::Crypto(_) => {
                ClientErrorCode::Internal
            }
        };
        Self::new(code, format!("{context}: {err}"))
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClientError {}

pub fn is_missing_object(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Product(ProductError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
                | IntentError::MissingWorkObject
                | IntentError::MissingFileObject(_)
        )) | RuntimeError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
                | IntentError::MissingWorkObject
                | IntentError::MissingFileObject(_)
        )
    )
}

fn map_repo_error(err: RepositoryError) -> ClientErrorCode {
    match err {
        RepositoryError::Busy => ClientErrorCode::StorageBusy,
        RepositoryError::Conflict => ClientErrorCode::Conflict,
        RepositoryError::Corrupt => ClientErrorCode::StorageCorrupt,
        RepositoryError::Unavailable
        | RepositoryError::OutcomeUnknown
        | RepositoryError::InvalidTransaction
        | RepositoryError::CounterExhausted => ClientErrorCode::StorageError,
    }
}

fn map_rule_error(err: &RuleError) -> ClientErrorCode {
    match err {
        RuleError::DeviceRetired => ClientErrorCode::DeviceRetired,
        RuleError::NotAuthorized
        | RuleError::OwnershipUnproven
        | RuleError::WrongSubject
        | RuleError::WrongScope
        | RuleError::Locked => ClientErrorCode::PermissionDenied,
        RuleError::ResourceAlreadyExists | RuleError::DuplicateDevice => {
            ClientErrorCode::AlreadyExists
        }
        RuleError::MissingResource(_)
        | RuleError::MissingControl(_)
        | RuleError::MissingFact(_) => ClientErrorCode::NotFound,
        RuleError::ControlFork
        | RuleError::StaleGeneration
        | RuleError::WaitingKeys
        | RuleError::WaitingSeal
        | RuleError::AmbiguousEntry
        | RuleError::AmbiguousResource
        | RuleError::ClosedPhase => ClientErrorCode::Conflict,
        RuleError::ManagementHostUnavailable => ClientErrorCode::NetworkError,
        _ => ClientErrorCode::InvalidInput,
    }
}

fn map_intent_error(err: &IntentError) -> ClientErrorCode {
    match err {
        IntentError::Retention(RetentionError::MissingObject(_))
        | IntentError::MissingWorkObject
        | IntentError::MissingFileObject(_) => ClientErrorCode::MissingObject,
        IntentError::Rule(r) => map_rule_error(r),
        IntentError::Repository(r) => map_repo_error(*r),
        IntentError::OperationConflict
        | IntentError::ObjectWorkConflict
        | IntentError::FileImportConflict
        | IntentError::FileFetchConflict
        | IntentError::ManagementConflict => ClientErrorCode::Conflict,
        _ => ClientErrorCode::InvalidInput,
    }
}

fn map_key_host_error(err: &KeyHostError) -> ClientErrorCode {
    match err {
        KeyHostError::Unavailable
        | KeyHostError::Locked
        | KeyHostError::InteractionRequired
        | KeyHostError::Cancelled
        | KeyHostError::Busy
        | KeyHostError::UnsupportedProtection => ClientErrorCode::KeyHostUnavailable,
        KeyHostError::UnknownKey
        | KeyHostError::Ambiguous
        | KeyHostError::InvalidKey
        | KeyHostError::WrongStore
        | KeyHostError::EntropyUnavailable
        | KeyHostError::OutcomeUnknown => ClientErrorCode::StorageCorrupt,
    }
}

fn map_host_error(err: &HostError) -> ClientErrorCode {
    match err {
        HostError::Locked => ClientErrorCode::PermissionDenied,
        HostError::KeyHost(k) => map_key_host_error(k),
        HostError::Session(i) => map_intent_error(i),
        HostError::AlreadyUnlocked
        | HostError::NotLocked
        | HostError::CleanupRequired
        | HostError::StaleUnlock => ClientErrorCode::Conflict,
        HostError::NoLocalDeviceKey => ClientErrorCode::KeyHostUnavailable,
    }
}

fn map_runtime_error(err: &RuntimeError) -> ClientErrorCode {
    match err {
        RuntimeError::Rule(r) => map_rule_error(r),
        RuntimeError::Intent(i) => map_intent_error(i),
        RuntimeError::Transport(_) | RuntimeError::Session(_) => ClientErrorCode::NetworkError,
        RuntimeError::Crdt(_) => ClientErrorCode::InvalidInput,
        RuntimeError::KeyHost(k) => map_key_host_error(k),
        RuntimeError::Repository(r) => map_repo_error(*r),
        RuntimeError::Product(p) => match p {
            ProductError::Rule(r) => map_rule_error(r),
            ProductError::Intent(i) => map_intent_error(i),
            ProductError::Repository(r) => map_repo_error(*r),
            ProductError::KeyHost(k) => map_key_host_error(k),
            ProductError::RecoveryMaterial(
                RecoveryMaterialError::Unavailable
                | RecoveryMaterialError::Busy
                | RecoveryMaterialError::InteractionRequired,
            ) => ClientErrorCode::KeyHostUnavailable,
            ProductError::AlreadyInitialized => ClientErrorCode::AlreadyExists,
            ProductError::MissingEntry => ClientErrorCode::NotFound,
            ProductError::InvalidInput => ClientErrorCode::InvalidInput,
            ProductError::Host(h) => map_host_error(h),
            _ => ClientErrorCode::Internal,
        },
        RuntimeError::Host(h) => map_host_error(h),
        RuntimeError::Io(
            std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected,
        ) => ClientErrorCode::NetworkError,
        RuntimeError::Io(_)
        | RuntimeError::Shutdown
        | RuntimeError::LockPoisoned
        | RuntimeError::NoHost => ClientErrorCode::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_types::ObjectId;

    #[test]
    fn missing_file_object_maps_to_missing_object() {
        let obj = ObjectId::from_bytes([0x42; 32]);
        let direct = RuntimeError::Intent(IntentError::MissingFileObject(obj));
        let wrapped =
            RuntimeError::Product(ProductError::Intent(IntentError::MissingFileObject(obj)));

        assert!(is_missing_object(&direct));
        assert!(is_missing_object(&wrapped));
        assert_eq!(
            ClientError::from_runtime("read", &direct).code,
            ClientErrorCode::MissingObject
        );
        assert_eq!(
            ClientError::from_runtime("read", &wrapped).code,
            ClientErrorCode::MissingObject
        );
    }
}
