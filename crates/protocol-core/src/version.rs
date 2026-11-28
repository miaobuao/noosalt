//! Pure monotonic local-storage format version gating primitive.
//!
//! Zero I/O, zero async, zero platform dependencies: every single-writer local storage boundary
//! (SQLite, IndexedDB, node substrate metadata, peer fabric metadata, account registry, local VFS)
//! shares this exact state-machine decision contract without coupling their underlying I/O or
//! transaction mechanisms.

use std::fmt;
use std::num::NonZeroU64;

/// Canonical initial storage format version (`1`).
pub const STORAGE_VERSION_V1: NonZeroU64 = NonZeroU64::MIN;

/// Monotonic persisted-format version decision for a single-writer local storage boundary.
///
/// Zero-valued versions cannot be constructed inside `NeedsUpgrade` or `TooNew` thanks to
/// `NonZeroU64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageVersionDecision {
    /// Brand-new storage with no persisted version yet (`stored == 0`).
    Fresh,
    /// Persisted format matches the runtime's current version (`stored == supported`).
    Current,
    /// Persisted format was written by an older version (`0 < stored < supported`) and must run
    /// sequential forward upgrade steps up to `to`.
    NeedsUpgrade { from: NonZeroU64, to: NonZeroU64 },
    /// Persisted format was written by a newer runtime than this binary supports
    /// (`stored > supported`), e.g. after downgrading the client.
    TooNew {
        found: NonZeroU64,
        supported: NonZeroU64,
    },
}

/// Mandatory action returned by [`evaluate_storage_gate`] and [`evaluate_numeric_storage_gate`].
///
/// Forces callers to handle empty-store bootstrapping, ready state, and forward-only upgrade
/// explicitly instead of re-implementing ad-hoc version checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageGateAction {
    /// Store is genuinely empty and has no format version yet: caller must stamp `version`.
    Bootstrap(NonZeroU64),
    /// Persisted format version matches the runtime's `supported` version.
    Ready,
    /// Persisted format was written by an older version (`0 < from < to`) and must run
    /// sequential forward upgrade steps up to `to`.
    Upgrade { from: NonZeroU64, to: NonZeroU64 },
}

/// Typed rejection returned by [`evaluate_storage_gate`] and [`evaluate_numeric_storage_gate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageGateError {
    /// Non-empty store is missing its format version header (corrupt or foreign).
    MissingVersionOnNonEmptyStore,
    /// Persisted version header is malformed, truncated, or zero on a non-empty store.
    CorruptVersionHeader,
    /// Persisted format version is newer than this binary supports (downgrade).
    TooNew {
        found: NonZeroU64,
        supported: NonZeroU64,
    },
}

impl fmt::Display for StorageGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingVersionOnNonEmptyStore => {
                f.write_str("missing storage version header on non-empty store")
            }
            Self::CorruptVersionHeader => f.write_str("corrupt or zero storage version header"),
            Self::TooNew { found, supported } => write!(
                f,
                "storage version {found} is newer than supported version {supported}"
            ),
        }
    }
}

impl std::error::Error for StorageGateError {}

/// Evaluates a persisted `stored` version integer against the runtime's `supported` version.
pub const fn check_storage_version(stored: u64, supported: NonZeroU64) -> StorageVersionDecision {
    let supported_raw = supported.get();
    if stored == 0 {
        StorageVersionDecision::Fresh
    } else if stored == supported_raw {
        StorageVersionDecision::Current
    } else if let Some(found) = NonZeroU64::new(stored) {
        if stored < supported_raw {
            StorageVersionDecision::NeedsUpgrade {
                from: found,
                to: supported,
            }
        } else {
            StorageVersionDecision::TooNew { found, supported }
        }
    } else {
        StorageVersionDecision::Fresh
    }
}

/// Evaluates an optional numeric storage version together with whether the store is genuinely empty.
///
/// Prevents non-empty stores with missing or zero version headers from being silently stamped as
/// fresh.
pub const fn evaluate_numeric_storage_gate(
    stored: Option<u64>,
    is_store_empty: bool,
    supported: NonZeroU64,
) -> Result<StorageGateAction, StorageGateError> {
    match stored {
        None => {
            if is_store_empty {
                Ok(StorageGateAction::Bootstrap(supported))
            } else {
                Err(StorageGateError::MissingVersionOnNonEmptyStore)
            }
        }
        Some(raw) => match check_storage_version(raw, supported) {
            StorageVersionDecision::Fresh => {
                if is_store_empty {
                    Ok(StorageGateAction::Bootstrap(supported))
                } else {
                    Err(StorageGateError::CorruptVersionHeader)
                }
            }
            StorageVersionDecision::Current => Ok(StorageGateAction::Ready),
            StorageVersionDecision::NeedsUpgrade { from, to } => {
                Ok(StorageGateAction::Upgrade { from, to })
            }
            StorageVersionDecision::TooNew { found, supported } => {
                Err(StorageGateError::TooNew { found, supported })
            }
        },
    }
}

/// Evaluates an optional 8-byte big-endian KV storage version header together with whether the
/// store is genuinely empty.
pub fn evaluate_storage_gate(
    stored_bytes: Option<&[u8]>,
    is_store_empty: bool,
    supported: NonZeroU64,
) -> Result<StorageGateAction, StorageGateError> {
    match stored_bytes {
        None => evaluate_numeric_storage_gate(None, is_store_empty, supported),
        Some(bytes) => {
            let Some(ver) = decode_storage_version(bytes) else {
                return Err(StorageGateError::CorruptVersionHeader);
            };
            evaluate_numeric_storage_gate(Some(ver.get()), is_store_empty, supported)
        }
    }
}

/// Encodes a non-zero storage version as canonical 8-byte big-endian bytes for KV metadata slots.
pub const fn encode_storage_version(version: NonZeroU64) -> [u8; 8] {
    version.get().to_be_bytes()
}

/// Decodes an 8-byte big-endian non-zero storage version from a KV metadata slot.
/// Returns `None` on wrong byte length or illegal zero version (fail-closed).
pub fn decode_storage_version(bytes: &[u8]) -> Option<NonZeroU64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    NonZeroU64::new(u64::from_be_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nz(v: u64) -> NonZeroU64 {
        NonZeroU64::new(v).expect("non-zero test version")
    }

    #[test]
    fn check_storage_version_partitions_all_states() {
        assert_eq!(
            check_storage_version(0, STORAGE_VERSION_V1),
            StorageVersionDecision::Fresh
        );
        assert_eq!(
            check_storage_version(1, STORAGE_VERSION_V1),
            StorageVersionDecision::Current
        );
        assert_eq!(
            check_storage_version(2, STORAGE_VERSION_V1),
            StorageVersionDecision::TooNew {
                found: nz(2),
                supported: STORAGE_VERSION_V1,
            }
        );
        assert_eq!(
            check_storage_version(u64::MAX, STORAGE_VERSION_V1),
            StorageVersionDecision::TooNew {
                found: nz(u64::MAX),
                supported: STORAGE_VERSION_V1,
            }
        );
        assert_eq!(
            check_storage_version(1, nz(3)),
            StorageVersionDecision::NeedsUpgrade {
                from: nz(1),
                to: nz(3),
            }
        );
        assert_eq!(
            check_storage_version(3, nz(3)),
            StorageVersionDecision::Current
        );
    }

    #[test]
    fn evaluate_storage_gate_enforces_empty_store_and_fail_closed_invariants() {
        // Fresh empty store -> Bootstrap
        assert_eq!(
            evaluate_storage_gate(None, true, STORAGE_VERSION_V1),
            Ok(StorageGateAction::Bootstrap(STORAGE_VERSION_V1))
        );
        assert_eq!(
            evaluate_numeric_storage_gate(Some(0), true, STORAGE_VERSION_V1),
            Ok(StorageGateAction::Bootstrap(STORAGE_VERSION_V1))
        );

        // Non-empty store missing or zero version -> Fail-Closed
        assert_eq!(
            evaluate_storage_gate(None, false, STORAGE_VERSION_V1),
            Err(StorageGateError::MissingVersionOnNonEmptyStore)
        );
        assert_eq!(
            evaluate_numeric_storage_gate(Some(0), false, STORAGE_VERSION_V1),
            Err(StorageGateError::CorruptVersionHeader)
        );

        // Matching version -> Ready
        let v1_bytes = encode_storage_version(STORAGE_VERSION_V1);
        assert_eq!(
            evaluate_storage_gate(Some(&v1_bytes), false, STORAGE_VERSION_V1),
            Ok(StorageGateAction::Ready)
        );

        // Older version -> Upgrade
        assert_eq!(
            evaluate_storage_gate(Some(&v1_bytes), false, nz(3)),
            Ok(StorageGateAction::Upgrade {
                from: STORAGE_VERSION_V1,
                to: nz(3),
            })
        );

        // Newer version -> TooNew
        let v2_bytes = encode_storage_version(nz(2));
        assert_eq!(
            evaluate_storage_gate(Some(&v2_bytes), false, STORAGE_VERSION_V1),
            Err(StorageGateError::TooNew {
                found: nz(2),
                supported: STORAGE_VERSION_V1,
            })
        );

        // Corrupt bytes -> CorruptVersionHeader (even if is_store_empty == true)
        assert_eq!(
            evaluate_storage_gate(Some(&[0u8; 8]), true, STORAGE_VERSION_V1),
            Err(StorageGateError::CorruptVersionHeader)
        );
        assert_eq!(
            evaluate_storage_gate(Some(&[1u8, 2, 3]), false, STORAGE_VERSION_V1),
            Err(StorageGateError::CorruptVersionHeader)
        );
    }

    #[test]
    fn encode_decode_storage_version_roundtrips_and_rejects_corrupt() {
        let encoded = encode_storage_version(STORAGE_VERSION_V1);
        assert_eq!(encoded, [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(decode_storage_version(&encoded), Some(STORAGE_VERSION_V1));

        let high = nz(42);
        assert_eq!(
            decode_storage_version(&encode_storage_version(high)),
            Some(high)
        );

        assert_eq!(decode_storage_version(&[]), None);
        assert_eq!(decode_storage_version(&[0; 7]), None);
        assert_eq!(decode_storage_version(&[0; 9]), None);
        assert_eq!(decode_storage_version(&[0; 8]), None);
    }
}
