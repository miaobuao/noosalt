use std::fmt;

use peer_fabric::{FabricError, HalError, KernelError, NodeError, RecoveryError};
use space_vfs::VfsError;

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

    pub fn from_fabric(context: &str, err: &FabricError) -> Self {
        Self::new(map_fabric_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_node(context: &str, err: &NodeError) -> Self {
        Self::new(map_node_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_hal(context: &str, err: &HalError) -> Self {
        Self::from_node(context, &NodeError::Hal(err.clone()))
    }

    pub fn from_vfs(context: &str, err: &VfsError) -> Self {
        Self::new(map_vfs_error_code(err), format!("{context}: {err}"))
    }

    pub fn from_recovery(context: &str, err: &RecoveryError) -> Self {
        let code = match err {
            RecoveryError::WrongRecoveryPassword => ClientErrorCode::WrongPassword,
            RecoveryError::UnsupportedRecoveryCardType => ClientErrorCode::UnsupportedCardType,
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
        KernelError::Unauthorized
        | KernelError::DomainFrozen
        | KernelError::SubkeyUnauthorized
        | KernelError::TakeoverUnauthorized => ClientErrorCode::PermissionDenied,
        KernelError::UnknownUser
        | KernelError::UnknownDevice
        | KernelError::UnknownDomain
        | KernelError::UnknownObject => ClientErrorCode::NotFound,
        KernelError::MissingPhaseSecret | KernelError::MissingBlobChunk => {
            ClientErrorCode::MissingObject
        }
        KernelError::PreRotationBarrierActive
        | KernelError::ClosedPhase
        | KernelError::TakeoverAlreadyAuthorized
        | KernelError::TakeoverOwnerStillActive
        | KernelError::TakeoverBaseNotCertified
        | KernelError::QuotaExceeded => ClientErrorCode::Conflict,
        KernelError::Decode(_) => ClientErrorCode::StorageCorrupt,
        _ => ClientErrorCode::InvalidInput,
    }
}

pub fn map_node_error_code(err: &NodeError) -> ClientErrorCode {
    match err {
        NodeError::Locked => ClientErrorCode::PermissionDenied,
        NodeError::Kernel(k) => map_kernel_error_code(k),
        NodeError::SessionNotFound => ClientErrorCode::NotFound,
        NodeError::QuotaExceeded => ClientErrorCode::Conflict,
        NodeError::IndeterminateCommit(_) => ClientErrorCode::StorageError,
        NodeError::Hal(hal) => {
            let text = hal.to_string().to_ascii_lowercase();
            if text.contains("busy") || text.contains("locked by another") {
                ClientErrorCode::StorageBusy
            } else if text.contains("key(") || text.contains("keychain") {
                ClientErrorCode::KeyHostUnavailable
            } else if text.contains("net(") || text.contains("closed") {
                ClientErrorCode::NetworkError
            } else if text.contains("corrupt") {
                ClientErrorCode::StorageCorrupt
            } else {
                ClientErrorCode::StorageError
            }
        }
    }
}

pub fn map_fabric_error_code(err: &FabricError) -> ClientErrorCode {
    match err {
        FabricError::Unauthorized => ClientErrorCode::PermissionDenied,
        FabricError::Rejected(k) => map_kernel_error_code(k),
        FabricError::RoutedToLocalWork(reason) => map_kernel_error_code(&reason.as_kernel_error()),
        FabricError::Node(n) => map_node_error_code(n),
        FabricError::Transport(_) => ClientErrorCode::NetworkError,
    }
}

pub fn map_vfs_error_code(err: &VfsError) -> ClientErrorCode {
    match err {
        VfsError::NotFound => ClientErrorCode::NotFound,
        VfsError::MissingObject => ClientErrorCode::MissingObject,
        VfsError::PermissionDenied => ClientErrorCode::PermissionDenied,
        VfsError::ReadOnly => ClientErrorCode::ReadOnly,
        VfsError::SessionInvalidated => ClientErrorCode::SessionInvalidated,
        VfsError::AlreadyExists => ClientErrorCode::AlreadyExists,
        VfsError::Conflict => ClientErrorCode::Conflict,
        VfsError::Cancelled => ClientErrorCode::Cancelled,
        VfsError::Unsupported => ClientErrorCode::Unsupported,
        VfsError::NotADirectory => ClientErrorCode::NotADirectory,
        VfsError::IsADirectory => ClientErrorCode::IsADirectory,
        VfsError::InvalidPath | VfsError::InvalidInput(_) => ClientErrorCode::InvalidInput,
        VfsError::Backend(_) => ClientErrorCode::Internal,
    }
}
