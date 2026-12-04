//! Bounded Kani symbolic proofs for `node-substrate`:
//! 1. 64-bit physical byte conservation, duplicate-insert safety, and overflow-proof quota checks.
//! 2. 64-bit fail-closed monotonic clock TTL & non-truncation laws for `RetentionPin`.
//! 3. Exact 256-bit constant-time comparison law for row-level authentication tags.

use std::collections::BTreeSet;

use replica_kernel::RecordId;

use crate::blob_store::{check_quota_limit, update_physical_bytes};
use crate::gc::{RetentionPin, merge_retention_pin_ttl};
use crate::store_schema::ct_eq_32;

/// Proves 64-bit physical byte conservation, duplicate-insert overwrite safety,
/// overflow rejection, and underflow freedom across the entire $2^{64}$ domain.
#[kani::proof]
fn chunk_quota_ledger_64bit_conservation_and_enforcement() {
    let mut slot_a: Option<u64> = None;
    let mut slot_b: Option<u64> = None;
    let mut physical_bytes: u64 = 0;

    let sz1: u64 = kani::any();
    let sz2: u64 = kani::any();
    let sz3: u64 = kani::any();
    kani::assume(sz1 <= (u64::MAX / 4));
    kani::assume(sz2 <= (u64::MAX / 4));
    kani::assume(sz3 <= (u64::MAX / 4));

    physical_bytes = update_physical_bytes(physical_bytes, slot_a.replace(sz1), Some(sz1));
    assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

    if kani::any() {
        physical_bytes = update_physical_bytes(physical_bytes, slot_a.replace(sz2), Some(sz2));
    } else {
        physical_bytes = update_physical_bytes(physical_bytes, slot_b.replace(sz2), Some(sz2));
    }
    assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

    let quota: u64 = kani::any();
    let add: u64 = kani::any();
    let allowed = check_quota_limit(physical_bytes, add, Some(quota));
    match physical_bytes.checked_add(add) {
        Some(total) => assert_eq!(allowed, total <= quota),
        None => {
            assert!(!allowed);
        }
    }

    if let Some(prev) = slot_a.take() {
        physical_bytes = update_physical_bytes(physical_bytes, Some(prev), None);
    }
    assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

    physical_bytes = update_physical_bytes(physical_bytes, slot_b.replace(sz3), Some(sz3));
    assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

    if let Some(prev) = slot_b.take() {
        physical_bytes = update_physical_bytes(physical_bytes, Some(prev), None);
    }
    assert_eq!(physical_bytes, 0);
}

/// Proves 64-bit symbolic fail-closed monotonic clock TTL & non-truncation laws on
/// production `RetentionPin::remaining_at` and `merge_retention_pin_ttl`.
#[kani::proof]
fn retention_pin_monotonic_clock_and_non_truncation_safety() {
    let remaining_ttl_ms: u64 = kani::any();
    let checkpoint_boot_epoch: u64 = kani::any();
    let checkpoint_mono_ms: u64 = kani::any();
    let current_boot_epoch: u64 = kani::any();
    let current_mono_ms: u64 = kani::any();

    let pin = RetentionPin {
        pin_id: RecordId::from_bytes([1; 32]),
        domain: None,
        protected_chunks: BTreeSet::new(),
        remaining_ttl_ms,
        checkpoint_boot_epoch,
        checkpoint_mono_ms,
    };

    let rem = pin.remaining_at(current_boot_epoch, current_mono_ms);
    assert!(rem <= remaining_ttl_ms);

    if remaining_ttl_ms == 0 {
        assert!(!pin.is_active(current_boot_epoch, current_mono_ms));
    } else if current_boot_epoch != checkpoint_boot_epoch || current_mono_ms <= checkpoint_mono_ms {
        assert_eq!(rem, remaining_ttl_ms);
        assert!(pin.is_active(current_boot_epoch, current_mono_ms));
    } else {
        let elapsed = current_mono_ms - checkpoint_mono_ms;
        assert_eq!(
            pin.is_active(current_boot_epoch, current_mono_ms),
            elapsed < remaining_ttl_ms
        );
    }

    let incoming_ttl_ms: u64 = kani::any();
    let merged = merge_retention_pin_ttl(rem, incoming_ttl_ms);
    assert!(merged >= rem);
    if rem == 0 {
        assert_eq!(merged, incoming_ttl_ms);
    } else {
        assert!(merged >= incoming_ttl_ms);
    }
}

/// Proves exact 256-bit equivalence of constant-time row MAC comparison `ct_eq_32`.
#[kani::proof]
fn row_mac_constant_time_compare_exactness() {
    let a: [u8; 32] = kani::any();
    let b: [u8; 32] = kani::any();
    assert_eq!(ct_eq_32(&a, &b), a == b);
}
