use std::fmt;

use protocol_types::LocalStoreId;

use crate::{EntropySource, LocalStoreKey};

/// A platform's protection class, not a durability, user-verification,
/// hardware non-exportability, file-save or backup receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKeyProtection {
    /// Provider-managed software material, not an attestation of the provider's
    /// at-rest encryption settings or power-loss persistence contract.
    SystemSoftware,
    /// Explicit local key file opted in by caller/test configuration, not OS
    /// credential-store protection.
    ExplicitKeyFile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyHostInteraction {
    /// Never open a platform authentication prompt in a background task.
    NonInteractive,
    UserInitiated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyHostError {
    Unavailable,
    Locked,
    InteractionRequired,
    Cancelled,
    Busy,
    UnknownKey,
    Ambiguous,
    InvalidKey,
    WrongStore,
    UnsupportedProtection,
    EntropyUnavailable,
    /// Retry by finding and validating the original entry; never replace it.
    OutcomeUnknown,
}

impl fmt::Display for KeyHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for KeyHostError {}

/// An unlocked platform result, installation-bound data rather than a caller
/// capability. Trusted adapters construct it; UI must not receive its secret.
///
/// ```compile_fail
/// use protocol_crypto::ProtectedStoreKey;
/// fn log(key: &ProtectedStoreKey) { println!("{key:?}"); }
/// ```
pub struct ProtectedStoreKey {
    store: LocalStoreId,
    protection: StoreKeyProtection,
    key: LocalStoreKey,
}

impl ProtectedStoreKey {
    /// Platform-adapter boundary, not evidence from an untrusted caller.
    pub fn system_software(store: LocalStoreId, key: LocalStoreKey) -> Self {
        Self {
            store,
            key,
            protection: StoreKeyProtection::SystemSoftware,
        }
    }

    /// Explicit opt-in key-file boundary for unprivileged test/file keyhosts.
    pub fn explicit_key_file(store: LocalStoreId, key: LocalStoreKey) -> Self {
        Self {
            store,
            key,
            protection: StoreKeyProtection::ExplicitKeyFile,
        }
    }

    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    pub fn protection(&self) -> StoreKeyProtection {
        self.protection
    }

    /// Trusted adapter/workflows extraction boundary. Consumes the protected
    /// wrapper to hand raw store-key material to verified host/session open
    /// workflows; callers must never log, clone, or expose this key to UI.
    pub fn into_key(self) -> LocalStoreKey {
        self.key
    }
}

/// Platform protection only; no permissions, repository writes or UI unlock
/// state. Calls may block on OS IO/prompts: execute outside the host's actor,
/// then return the result with its original one-shot UnlockAttempt.
pub trait StoreKeyHost {
    /// Bootstrap only. Reuse an exact existing validated key after uncertainty,
    /// generate only when absent, never overwrite or pick among duplicates.
    /// New protection may require platform UI, so creation requires explicit
    /// UserInitiated interaction; background callers may only reuse material.
    /// An adapter must serialize provisioning in its platform namespace and
    /// verify the unique original entry after a write before returning it.
    /// The assembly still owns the installation's independent repository writer.
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError>;

    /// Existing installations never regenerate missing material. Unavailable
    /// platform protection must not fall back to plaintext or memory storage.
    fn unseal(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError>;
}
