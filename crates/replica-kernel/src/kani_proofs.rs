//! Focused Kani symbolic proofs for L1 `replica-kernel` core wire & 64-bit safety invariants.
//!
//! Restraint rule (`AGENTS.md`):
//! - Finite enum truth tables (`Role::intersect`, `BaseWritePolicy` matrix, dedup `if` checks)
//!   and `BTreeMap`-backed multi-step `DomainState` / `ObjectState` / `Kernel` transition sweeps
//!   live in fast exhaustive Rust unit tests & DST/TLA+.
//! - Kani is strictly reserved for bit-exact symbolic proofs over $2^{64}$ arithmetic spaces
//!   and arbitrary untrusted byte streams:
//!   1. Canonical CBOR bijection (zero signature malleability) & hard parent bounds on L1 wire types.
//!   2. 64-bit symbolic fail-closed `RetentionPin::remaining_at` & monotonic `merge_retention_pin_ttl`.
//!   3. 64-bit symbolic `verify_chunk_header_binding` & `compute_chunk_overlap` (zero overflow, exact length conservation).

use std::collections::BTreeSet;

use protocol_core::{
    AccessDomainId, BlobChunkId, BlobCompressionV1, ChunkFingerprint, ChunkLogicalLen,
    DomainControlId, ObjectNonce, RecordId, WireValue,
};

use crate::blob::{
    ChunkDescriptor, ChunkEncoding, ChunkKey, CipherHeaderV1, CipherKind, compute_chunk_overlap,
    verify_chunk_header_binding,
};
use crate::causal::{
    DagPolicy, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, ObjectFlags, RetentionPin, WritePolicy,
    merge_retention_pin_ttl,
};
use crate::domain::{GrantableRole, Role, TakeoverProof};

/// 1. Proves canonical bijection (zero signature malleability), zero panic, and hard parent bounds
/// across L1 wire types (`DagPolicy`, `WritePolicy`, `Role`, `GrantableRole`, `ObjectFlags`, `TakeoverProof`).
#[kani::proof]
#[kani::unwind(8)]
fn wire_types_canonical_bijection_and_bounds() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(policy) = DagPolicy::from_canonical_bytes(slice) {
        assert_eq!(policy.to_canonical_bytes().as_slice(), slice);
        match policy {
            DagPolicy::Mergeable {
                max_parents_per_record,
            } => {
                assert!(max_parents_per_record.get() >= 1);
                assert!(max_parents_per_record.get() <= MAX_MERGEABLE_PARENTS);
            }
            DagPolicy::AuthorChained { max_parents } => {
                assert!(max_parents.get() >= 1);
                assert!(max_parents.get() <= MAX_LOG_PARENTS);
            }
        }
    }

    if let Ok(wp) = WritePolicy::from_canonical_bytes(slice) {
        assert_eq!(wp.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(role) = Role::from_canonical_bytes(slice) {
        assert_eq!(role.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(grole) = GrantableRole::from_canonical_bytes(slice) {
        assert_eq!(grole.to_canonical_bytes().as_slice(), slice);
        assert_ne!(grole.as_role(), Role::Owner);
    }
    if let Ok(flags) = ObjectFlags::from_canonical_bytes(slice) {
        assert_eq!(flags.to_canonical_bytes().as_slice(), slice);
        assert_eq!(flags.bits() & !ObjectFlags::VALID_MASK, 0);
    }
    if let Ok(tp) = TakeoverProof::from_canonical_bytes(slice) {
        assert_eq!(tp.to_canonical_bytes().as_slice(), slice);
    }
}

/// 1b. Proves canonical bijection of unified `TakeoverProof` over full 36-byte untrusted input
/// (ensuring zero signature malleability and unrepresentable unilateral Path A proofs).
#[kani::proof]
#[kani::unwind(38)]
fn takeover_proof_canonical_bijection() {
    let buf: [u8; 36] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];
    if let Ok(tp) = TakeoverProof::from_canonical_bytes(slice) {
        assert_eq!(tp.to_canonical_bytes().as_slice(), slice);
    }
}

/// 2. Proves 64-bit symbolic fail-closed monotonic clock TTL & non-truncation laws on
/// production `RetentionPin::remaining_at` and `merge_retention_pin_ttl`:
/// - Crash/reboot (`boot_epoch` change) or clock rewind NEVER expires an active pin.
/// - Re-pinning NEVER truncates an active pin's remaining TTL.
/// - Zero arithmetic underflow/overflow across the entire $2^{64}$ domain.
#[kani::proof]
fn retention_pin_monotonic_clock_and_non_truncation_safety() {
    let remaining_ttl_ms: u64 = kani::any();
    let checkpoint_boot_epoch: u64 = kani::any();
    let checkpoint_mono_ms: u64 = kani::any();
    let current_boot_epoch: u64 = kani::any();
    let current_mono_ms: u64 = kani::any();

    let pin = RetentionPin {
        pin_id: RecordId::from_bytes([1; 32]),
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

/// 3. Direct 64-bit symbolic proof over production `verify_chunk_header_binding`
/// and `compute_chunk_overlap` (no overflow, exact length conservation, cross-domain fail-closed).
#[kani::proof]
#[kani::unwind(34)]
fn blob_ref_header_binding_and_range_overlap_safety() {
    let index_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let desc_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let header_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let kind = if kani::any::<bool>() {
        CipherKind::DataChunk
    } else {
        CipherKind::ManifestBranch
    };
    let raw_logical_len: u32 = kani::any();
    let Ok(logical_len) = ChunkLogicalLen::try_from_u32(raw_logical_len) else {
        return;
    };
    let encoding = if kani::any::<bool>() {
        let raw_encoded: u64 = kani::any();
        let Ok(enc) = ChunkEncoding::compressed(logical_len, raw_encoded) else {
            return;
        };
        enc
    } else {
        ChunkEncoding::None {
            logical_length: logical_len,
        }
    };
    let header_encoded_raw: u64 = kani::any();
    let Ok(header) = CipherHeaderV1::new(
        kind,
        header_domain,
        header_encoded_raw,
        ObjectNonce::from_bytes([8; 24]),
    ) else {
        return;
    };
    let ciphertext_len: usize = kani::any();

    let descriptor = ChunkDescriptor::new(
        BlobChunkId::from_bytes([4; 32]),
        desc_domain,
        encoding,
        ChunkKey::from_bytes([5; 32]),
        ChunkFingerprint::from_bytes([6; 32]),
        DomainControlId::from_bytes([7; 32]),
    );

    if verify_chunk_header_binding(index_domain, &descriptor, &header, ciphertext_len).is_ok() {
        assert_eq!(kind, CipherKind::DataChunk);
        assert_eq!(header.domain_id(), descriptor.domain_id());
        assert_eq!(descriptor.domain_id(), index_domain);
        assert_eq!(header.encoded_length(), descriptor.encoded_length());
        if descriptor.compression() == BlobCompressionV1::None {
            assert_eq!(descriptor.encoded_length(), descriptor.logical_length());
        }
        assert_eq!(
            descriptor.encoded_length().checked_add(16),
            Some(ciphertext_len as u64)
        );
    }

    let chunk_start: u64 = kani::any();
    let req_start: u64 = kani::any();
    let req_end: u64 = kani::any();
    let logical_length = logical_len.as_u64();
    match compute_chunk_overlap(chunk_start, logical_len, req_start, req_end) {
        Ok(Some((sel_start, sel_end))) => {
            let chunk_end = chunk_start.saturating_add(logical_length);
            assert_eq!(chunk_start.checked_add(logical_length), Some(chunk_end));
            assert!(sel_start < sel_end);
            assert!((sel_end as u64) <= logical_length);
            assert_eq!(
                (sel_end - sel_start) as u64,
                chunk_end.min(req_end) - chunk_start.max(req_start)
            );
        }
        Ok(None) => {
            let chunk_end = chunk_start.saturating_add(logical_length);
            assert_eq!(chunk_start.checked_add(logical_length), Some(chunk_end));
            assert!(chunk_start.max(req_start) >= chunk_end.min(req_end));
        }
        Err(_) => {
            assert!(chunk_start.checked_add(logical_length).is_none());
        }
    }
}
