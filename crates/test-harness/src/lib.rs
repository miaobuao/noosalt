#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Test-only in-memory storage, keyhost, deterministic entropy, and fault-injection
//! adapters for fast unit tests and deterministic simulation testing (DST).
//!
//! Static architecture lint enforces that `test-harness` may ONLY appear in
//! `[dev-dependencies]` and never in any production crate's normal dependencies.

mod entropy;
mod keyhost;
mod objects;
mod repository;

pub use entropy::DeterministicEntropy;
pub use keyhost::{MemRecoveryMaterialHost, MemStoreKeyHost};
pub use objects::{MemObjectHandle, MemObjectRepository, ObjectFaultState};
pub use repository::{MemInstallationHandle, MemInstallationRepository, RepoFaultState};

/// Scan raw storage bytes to verify that sensitive plaintext markers or key
/// material never leaked unencrypted onto disk/storage images.
pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
