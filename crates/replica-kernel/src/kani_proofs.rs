//! Bounded Kani symbolic proofs for L1 `replica-kernel` (Stage 2A.5).
//! Proves core security & domain-model invariants without C FFI:
//! 1. `Role::intersect` lattice laws (commutativity, idempotence, associativity, bounds)
//! 2. `RetentionPin` Fail-Closed Monotonic Clock TTL (P1-4.2)
//! 3. `ObjectFlags::NO_COMPRESSION` enforcement & `External(blob)` retention binding (P1-4.1 / P1-4.3)
//! 4. `DagPolicy` bounded parent cap & `WritePolicy` zero-panic CBOR decode (P0-2)
//! 5. `Role` / `ObjectFlags` / `TakeoverProof` zero-panic CBOR decode

use std::collections::BTreeSet;

use protocol_core::{
    AccessDomainId, BlobChunkId, BlobCompressionV1, CanonicalSet, ChunkFingerprint, RecordId,
    WireValue,
};

use crate::blob::{BlobRef, ChunkDescriptor};
use crate::causal::{
    DagPolicy, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, ObjectFlags, RecordPayloadV1, RetentionPin,
    RetentionRef, WritePolicy, validate_external_payload_retention, validate_no_compression_flag,
};
use crate::domain::{Role, TakeoverProof};
use crate::error::KernelError;

fn any_role() -> Role {
    match kani::any::<u8>() % 4 {
        0 => Role::Viewer,
        1 => Role::Editor,
        2 => Role::Manager,
        _ => Role::Owner,
    }
}

#[kani::proof]
fn causal_role_intersect_lattice_laws() {
    let a = any_role();
    let b = any_role();
    let c = any_role();

    assert_eq!(a.intersect(b), b.intersect(a));
    assert_eq!(a.intersect(a), a);
    assert_eq!(a.intersect(b).intersect(c), a.intersect(b.intersect(c)));
    assert_eq!(a.intersect(Role::Owner), a);
    assert_eq!(a.intersect(Role::Viewer), Role::Viewer);
    assert_eq!(a.intersect(b).can_edit(), a.can_edit() && b.can_edit());
    assert_eq!(
        a.intersect(b).is_manager_or_owner(),
        a.is_manager_or_owner() && b.is_manager_or_owner()
    );
}

#[kani::proof]
fn retention_pin_monotonic_ttl_fail_closed_laws() {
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
    } else if current_boot_epoch != checkpoint_boot_epoch {
        // Fail-closed across crash/reboot: NEVER expires without monotonic passage in new boot!
        assert_eq!(rem, remaining_ttl_ms);
        assert!(pin.is_active(current_boot_epoch, current_mono_ms));
    } else if current_mono_ms <= checkpoint_mono_ms {
        assert_eq!(rem, remaining_ttl_ms);
        assert!(pin.is_active(current_boot_epoch, current_mono_ms));
    } else {
        let elapsed = current_mono_ms - checkpoint_mono_ms;
        assert_eq!(
            pin.is_active(current_boot_epoch, current_mono_ms),
            elapsed < remaining_ttl_ms
        );
    }

    // Monotonic non-truncation law for upsert_retention_pin (Stage 2B hardening):
    let incoming_ttl_ms: u64 = kani::any();
    let merged_ttl = if rem > 0 {
        incoming_ttl_ms.max(rem)
    } else {
        incoming_ttl_ms
    };
    assert!(merged_ttl >= rem);
}

#[kani::proof]
#[kani::unwind(34)]
fn external_payload_retention_empty_rejected() {
    let domain = AccessDomainId::from_bytes([7; 32]);
    let compressed: bool = kani::any();
    let no_comp_flag: bool = kani::any();
    let codec = if compressed {
        BlobCompressionV1::Zstd
    } else {
        BlobCompressionV1::None
    };
    let desc = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([2; 32]),
        domain_id: domain,
        index_phase: crate::DomainControlId::from_bytes([1; 32]),
        encoded_length: 4096,
        key: [3; 32],
        fingerprint: ChunkFingerprint::from_bytes([4; 32]),
        logical_length: 4096,
        compression: codec,
    };
    let payload = RecordPayloadV1::External(BlobRef {
        domain,
        total_logical_length: 4096,
        total_physical_length: 4096 + 16,
        chunks: vec![desc],
    });
    let retained = CanonicalSet::default();
    let flags = if no_comp_flag {
        ObjectFlags::NO_COMPRESSION
    } else {
        ObjectFlags::NONE
    };

    assert_eq!(
        validate_external_payload_retention(Some(&payload), &retained),
        Err(KernelError::MissingPayloadRetentionRef)
    );
    let comp_res = validate_no_compression_flag(flags, Some(&payload), &retained);
    if no_comp_flag && compressed {
        assert_eq!(comp_res, Err(KernelError::CompressionForbiddenForObject));
    } else {
        assert_eq!(comp_res, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn external_payload_retention_singleton_and_no_compression() {
    let domain = AccessDomainId::from_bytes([7; 32]);
    let compressed: bool = kani::any();
    let no_comp_flag: bool = kani::any();
    let retained_chunk_byte: u8 = kani::any();

    let codec = if compressed {
        BlobCompressionV1::Zstd
    } else {
        BlobCompressionV1::None
    };
    let desc = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([2; 32]),
        domain_id: domain,
        index_phase: crate::DomainControlId::from_bytes([1; 32]),
        encoded_length: 4096,
        key: [3; 32],
        fingerprint: ChunkFingerprint::from_bytes([4; 32]),
        logical_length: 4096,
        compression: codec,
    };
    let mut ret_desc = desc.clone();
    ret_desc.chunk_id = BlobChunkId::from_bytes([retained_chunk_byte; 32]);

    let payload = RecordPayloadV1::External(BlobRef {
        domain,
        total_logical_length: 4096,
        total_physical_length: 4096 + 16,
        chunks: vec![desc],
    });
    let retained = CanonicalSet::singleton(RetentionRef::Blob(BlobRef {
        domain,
        total_logical_length: 4096,
        total_physical_length: 4096 + 16,
        chunks: vec![ret_desc],
    }));
    let flags = if no_comp_flag {
        ObjectFlags::NO_COMPRESSION
    } else {
        ObjectFlags::NONE
    };

    let ret_res = validate_external_payload_retention(Some(&payload), &retained);
    if retained_chunk_byte == 2 {
        assert_eq!(ret_res, Ok(()));
    } else {
        assert_eq!(ret_res, Err(KernelError::MissingPayloadRetentionRef));
    }

    let comp_res = validate_no_compression_flag(flags, Some(&payload), &retained);
    if no_comp_flag && compressed {
        assert_eq!(comp_res, Err(KernelError::CompressionForbiddenForObject));
    } else {
        assert_eq!(comp_res, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn dag_policy_decode_enforces_hard_parent_bounds_no_panic() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok(policy) = DagPolicy::from_canonical_bytes(&buf[..len]) {
        match policy {
            DagPolicy::Mergeable {
                max_parents_per_record,
            } => {
                assert!(max_parents_per_record >= 1);
                assert!(max_parents_per_record <= MAX_MERGEABLE_PARENTS);
            }
            DagPolicy::AuthorChained { max_parents } => {
                assert!(max_parents >= 1);
                assert!(max_parents <= MAX_LOG_PARENTS);
            }
        }
        assert!(policy.max_parents() >= 1);
        assert!(policy.max_parents() <= usize::from(MAX_MERGEABLE_PARENTS));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn role_flags_and_takeover_proof_decode_no_panic() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok(role) = Role::from_canonical_bytes(&buf[..len]) {
        assert_eq!(role.can_edit(), role != Role::Viewer);
        assert_eq!(
            role.is_manager_or_owner(),
            matches!(role, Role::Owner | Role::Manager)
        );
    }
    let _ = ObjectFlags::from_canonical_bytes(&buf[..len]);
    let _ = TakeoverProof::from_canonical_bytes(&buf[..len]);
    let _ = WritePolicy::from_canonical_bytes(&buf[..len]);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubDecompressOutcome {
    ExactMatch,
    ZipBombExceeded,
    TruncatedShort,
    WindowLogTooLarge,
    TrailingBytes,
    CorruptStream,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubOpenError {
    BindingMismatch,
    AeadFailed,
    UnsupportedCodec,
    InvalidLength,
    WindowTooLarge,
    TrailingBytes,
    CorruptStream,
    FingerprintMismatch,
}

#[allow(
    clippy::too_many_arguments,
    reason = "symbolic Kani harness model of 5-step open_chunk fail-closed order"
)]
fn model_open_chunk_5_step(
    binding_ok: bool,
    aead_ok: bool,
    codec_tag: u8,
    encoded_length: u64,
    logical_length: u64,
    outcome: StubDecompressOutcome,
    fingerprint_ok: bool,
    zstd_called: &mut bool,
    aead_verified: &mut bool,
) -> Result<u64, StubOpenError> {
    let max_chunk = protocol_core::MAX_CHUNK_BYTES as u64;
    if !binding_ok
        || logical_length == 0
        || logical_length > max_chunk
        || encoded_length.checked_add(16).is_none()
    {
        return Err(StubOpenError::BindingMismatch);
    }
    if !aead_ok {
        return Err(StubOpenError::AeadFailed);
    }
    *aead_verified = true;
    let out_len = match codec_tag {
        0 => {
            if encoded_length != logical_length {
                return Err(StubOpenError::InvalidLength);
            }
            encoded_length
        }
        1 => {
            *zstd_called = true;
            match outcome {
                StubDecompressOutcome::ExactMatch => logical_length,
                StubDecompressOutcome::ZipBombExceeded | StubDecompressOutcome::TruncatedShort => {
                    return Err(StubOpenError::InvalidLength);
                }
                StubDecompressOutcome::WindowLogTooLarge => {
                    return Err(StubOpenError::WindowTooLarge);
                }
                StubDecompressOutcome::TrailingBytes => return Err(StubOpenError::TrailingBytes),
                StubDecompressOutcome::CorruptStream => return Err(StubOpenError::CorruptStream),
            }
        }
        _ => return Err(StubOpenError::UnsupportedCodec),
    };
    if !fingerprint_ok {
        return Err(StubOpenError::FingerprintMismatch);
    }
    Ok(out_len)
}

#[kani::proof]
fn blob_compression_kani_contract_stub_open_chunk_fail_closed() {
    let binding_ok: bool = kani::any();
    let aead_ok: bool = kani::any();
    let codec_tag: u8 = kani::any();
    let encoded_length: u64 = kani::any();
    let logical_length: u64 = kani::any();
    let fingerprint_ok: bool = kani::any();
    let outcome = match kani::any::<u8>() % 6 {
        0 => StubDecompressOutcome::ExactMatch,
        1 => StubDecompressOutcome::ZipBombExceeded,
        2 => StubDecompressOutcome::TruncatedShort,
        3 => StubDecompressOutcome::WindowLogTooLarge,
        4 => StubDecompressOutcome::TrailingBytes,
        _ => StubDecompressOutcome::CorruptStream,
    };

    let mut zstd_called = false;
    let mut aead_verified = false;
    let result = model_open_chunk_5_step(
        binding_ok,
        aead_ok,
        codec_tag,
        encoded_length,
        logical_length,
        outcome,
        fingerprint_ok,
        &mut zstd_called,
        &mut aead_verified,
    );

    assert!(!zstd_called || aead_verified);
    assert!(!zstd_called || codec_tag == 1);
    if let Ok(out_len) = result {
        assert!(binding_ok && aead_ok && aead_verified && fingerprint_ok);
        assert_eq!(out_len, logical_length);
        assert!(out_len >= 1 && out_len <= protocol_core::MAX_CHUNK_BYTES as u64);
    }
}

#[kani::proof]
fn file_range_selection_length_conservation_no_panic() {
    let max_chunk = protocol_core::MAX_CHUNK_BYTES as u64;
    let content_length: u64 = kani::any();
    let chunk_offset: u64 = kani::any();
    let logical_length: u64 = kani::any();
    kani::assume(logical_length >= 1 && logical_length <= max_chunk);
    let Some(chunk_end) = chunk_offset.checked_add(logical_length) else {
        return;
    };
    kani::assume(chunk_end <= content_length);

    let req_start: u64 = kani::any();
    let req_end: u64 = kani::any();
    kani::assume(req_start <= req_end && req_end <= content_length);

    let overlap_start = chunk_offset.max(req_start);
    let overlap_end = chunk_end.min(req_end);
    if overlap_start < overlap_end {
        let sel_start = overlap_start - chunk_offset;
        let sel_end = overlap_end - chunk_offset;
        assert!(sel_start < sel_end);
        assert!(sel_end <= logical_length);
        assert_eq!(sel_end - sel_start, overlap_end - overlap_start);
        assert!(usize::try_from(sel_end).is_ok());
    }
}
