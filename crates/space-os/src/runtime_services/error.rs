use std::fmt;

use peer_fabric::{FabricError, HalError, KernelError, NodeError, RecoveryError};
use serde::{Deserialize, Serialize};
use space_fs::FsError;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClientErrorCode {
    InvalidInput,
    NotFound,
    AlreadyExists,
    DuplicateAccount,
    PermissionDenied,
    PermissionPromptRequired,
    ResourceExhausted,
    Timeout,
    KeyHostUnavailable,
    StorageBusy,
    StorageCorrupt,
    StorageVersionTooNew,
    DiskFull,
    QuotaExceeded,
    IndeterminateCommit,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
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

    pub fn duplicate_account(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::DuplicateAccount, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ClientErrorCode::Internal, message)
    }

    pub fn from_fabric(context: &str, err: &FabricError) -> Self {
        Self::new(map_fabric_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_node(context: &str, err: &NodeError) -> Self {
        Self::new(map_node_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_hal(context: &str, err: &HalError) -> Self {
        Self::from_node(context, &NodeError::Hal(err.clone()))
    }

    pub fn from_fs(context: &str, err: &FsError) -> Self {
        Self::new(map_fs_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_recovery(context: &str, err: &RecoveryError) -> Self {
        let code = match err {
            RecoveryError::WrongRecoveryPassword => ClientErrorCode::WrongPassword,
            RecoveryError::UnsupportedRecoveryCardType => ClientErrorCode::UnsupportedCardType,
            RecoveryError::InsufficientMemory => ClientErrorCode::ResourceExhausted,
            RecoveryError::WeakRecoveryPassword
            | RecoveryError::HintTooLong
            | RecoveryError::DisplayNameTooLong
            | RecoveryError::InvalidRecoveryCard
            | RecoveryError::InvalidWordCount
            | RecoveryError::InvalidMnemonic
            | RecoveryError::UnsupportedPassphrase
            | RecoveryError::UserMismatch => ClientErrorCode::InvalidInput,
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

pub fn map_kernel_error_code(err: &KernelError) -> ClientErrorCode {
    match err {
        KernelError::DeviceRetired => ClientErrorCode::DeviceRetired,
        KernelError::Unauthorized | KernelError::SubkeyUnauthorized => {
            ClientErrorCode::PermissionDenied
        }
        KernelError::UnknownUser
        | KernelError::UnknownDevice
        | KernelError::UnknownDomain
        | KernelError::UnknownObject => ClientErrorCode::NotFound,
        KernelError::MissingPhaseSecret | KernelError::MissingBlobChunk => {
            ClientErrorCode::MissingObject
        }
        KernelError::PreRotationBarrierActive | KernelError::ClosedPhase => {
            ClientErrorCode::Conflict
        }
        KernelError::QuotaExceeded => ClientErrorCode::QuotaExceeded,
        KernelError::Decode(_) => ClientErrorCode::StorageCorrupt,
        _ => ClientErrorCode::InvalidInput,
    }
}

pub fn map_node_error_code(err: &NodeError) -> ClientErrorCode {
    match err {
        NodeError::Locked => ClientErrorCode::PermissionDenied,
        NodeError::Kernel(k) => map_kernel_error_code(k),
        NodeError::SessionNotFound => ClientErrorCode::NotFound,
        NodeError::QuotaExceeded => ClientErrorCode::QuotaExceeded,
        NodeError::IndeterminateCommit(_) => ClientErrorCode::IndeterminateCommit,
        NodeError::Hal(hal) => match hal {
            HalError::VersionTooNew { .. } => ClientErrorCode::StorageVersionTooNew,
            HalError::Busy(_) => ClientErrorCode::StorageBusy,
            HalError::Corrupt(_) => ClientErrorCode::StorageCorrupt,
            HalError::DiskFull(_) => ClientErrorCode::DiskFull,
            HalError::Store(_) => ClientErrorCode::StorageError,
            HalError::Key(_) => ClientErrorCode::KeyHostUnavailable,
            HalError::Net(_) | HalError::Closed => ClientErrorCode::NetworkError,
        },
    }
}

pub fn map_fabric_error_code(err: &FabricError) -> ClientErrorCode {
    match err {
        FabricError::Unauthorized => ClientErrorCode::PermissionDenied,
        FabricError::Rejected(k) => map_kernel_error_code(k),
        FabricError::RoutedToLocalWork(reason) => map_kernel_error_code(&reason.as_kernel_error()),
        FabricError::Node(n) => map_node_error_code(n),
        FabricError::Transport(_) => ClientErrorCode::NetworkError,
        FabricError::VersionMismatch(_) => ClientErrorCode::Unsupported,
    }
}

pub fn map_fs_error_code(err: &FsError) -> ClientErrorCode {
    match err {
        FsError::NotFound => ClientErrorCode::NotFound,
        FsError::MissingObject => ClientErrorCode::MissingObject,
        FsError::PermissionDenied => ClientErrorCode::PermissionDenied,
        FsError::ReadOnly => ClientErrorCode::ReadOnly,
        FsError::SessionInvalidated => ClientErrorCode::SessionInvalidated,
        FsError::AlreadyExists => ClientErrorCode::AlreadyExists,
        FsError::Conflict => ClientErrorCode::Conflict,
        FsError::Cancelled => ClientErrorCode::Cancelled,
        FsError::Unsupported => ClientErrorCode::Unsupported,
        FsError::NotADirectory => ClientErrorCode::NotADirectory,
        FsError::IsADirectory => ClientErrorCode::IsADirectory,
        FsError::InvalidPath | FsError::InvalidInput(_) => ClientErrorCode::InvalidInput,
        FsError::VersionTooNew { .. } => ClientErrorCode::StorageVersionTooNew,
        FsError::Backend(_) => ClientErrorCode::Internal,
    }
}
