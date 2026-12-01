//! Isolated `Drop` Blind Store-and-Forward Subsystem.
//!
//! Strictly isolated inside `peer-fabric`:
//! - Dual blind buckets (`drop-domain` and HPKE-wrapped `drop-user` onboarding/grants/approvals).
//! - `VerifiedBlindScope` admission (`OuterAuthenticated` only; custodian has zero decrypt keys,
//!   enforces bucket/envelope type binding, active device/parent-domain membership, per-user private
//!   `drop-user` subscribe isolation, and live post-revocation push cutoff).
//! - Commitment-first quota and pinned opaque chunk storage (`RetentionPinReceipt`) before signing
//!   `DurableAckV1` (bucket-scoped `pin_id`, monotonic non-truncating TTL extension, duplicate/renewal
//!   deduplication, atomic expired `RetentionPin` release preventing leaks and reboot resurrection).
//! - Deadlock-free HRW custodian selection `(is_in_audience ASC, -storage_class ASC, hrw_hash ASC)`
//!   excluding `self` and `StorageClass::Ephemeral`.
//! - Zero-polling bounded-channel long-lived `Drop(Subscribe)` push stream with RAII subscriber
//!   cleanup and durable cursor `(custodian_boot_epoch, last_seq)` coupled with
//!   `Admitted | PendingDependency | DeterministicallyRejected`.
//! - Separated `OfflineDeliveryObligation` with custodian coverage re-anchoring and converged
//!   recipient delivery tracking.

mod bucket;
mod client_runtime;
mod custodian;
mod custodian_runtime;
mod envelope;
mod obligations;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
mod wire;

use std::num::NonZeroU32;

pub use bucket::{
    DropBucketId, DropCandidate, derive_domain_drop_bucket, derive_user_drop_bucket,
    select_drop_custodians,
};
pub use custodian::{DropPutDecision, verify_drop_put_ack};
pub(crate) use custodian::{
    DropSubsystemState, decode_seq_u64, drop_cursor_kv_key, drop_item_kv_key, drop_seq_kv_key,
    encode_seq_u64, expired_item_delete_ops,
};
pub use envelope::{DropEnvelopeV1, DropUserEnvelopeV1, UserDropPayloadV1};
pub use wire::{
    CustodianCoverage, DropBucketRange, DropBucketWatermark, DropCursorState, DropPendingEntry,
    DropQuotaPolicy, DropStoredMeta, DropStreamFrame, DropSubscribeCursor,
    OfflineDeliveryObligation, OfflineDeliveryState,
};

/// Hard cap for a single blind Drop envelope.
pub const MAX_DROP_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
/// Default Drop retention TTL (24h monotonic).
pub const DEFAULT_DROP_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum permitted Drop retention TTL (7 days monotonic).
pub const MAX_DROP_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Default custodian disk floor (4 GiB).
pub const DEFAULT_DROP_DISK_FLOOR_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Hard cap on active items retained in a single `(parent_domain, bucket)` on a custodian.
pub const MAX_DROP_ITEMS_PER_BUCKET: usize = 4_096;
/// Hard cap on total active items retained across all buckets on a custodian.
pub const MAX_DROP_ITEMS_TOTAL: usize = 65_536;
/// Periodic interval for background Drop expiry sweep, obligation refresh, and subscription reconcile.
pub(crate) const DROP_MAINTENANCE_INTERVAL_MS: u64 = 30_000;
/// Hard bound on receiver durable `PendingDependency` queue.
pub const MAX_PENDING_DEP_QUEUE: usize = 2048;
/// Bounded per-subscriber live push queue depth (prevents slow-client OOM).
const SUBSCRIBER_CHANNEL_CAPACITY: usize = 256;
/// Maximum HPKE device slots per `DropUserEnvelopeV1` (each DEK ciphertext is 48B).
const MAX_USER_DROP_DEVICE_SLOTS: usize = 64;
const MAX_DEK_SLOT_CIPHERTEXT_BYTES: usize = 64;

const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};

const PURPOSE_DROP_DOMAIN_BUCKET: &[u8] = b"spacekernel/drop-domain/v1";
const PURPOSE_DROP_USER_BUCKET: &[u8] = b"spacekernel/drop-user/v1";
const PURPOSE_DROP_PIN_ID: &[u8] = b"spacekernel/drop-pin/v1";
const PURPOSE_DROP_HRW: &[u8] = b"spacekernel/drop-hrw/v1";
const PURPOSE_DROP_USER_SIG: &[u8] = b"spacekernel/drop-user-sig/v1";
const PURPOSE_DROP_USER_SLOT_INFO: &[u8] = b"spacekernel/drop-user-slot-info/v1";
const PURPOSE_DROP_USER_SLOT_AAD: &[u8] = b"spacekernel/drop-user-slot-aad/v1";
const PURPOSE_DROP_USER_BODY_AAD: &[u8] = b"spacekernel/drop-user-body-aad/v1";
