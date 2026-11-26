//! Bounded Kani symbolic proofs for L1 `replica-kernel` (Stage 2A.5).
//! Proves core security & domain-model invariants without C FFI:
//! 1. `Role::intersect` lattice laws (commutativity, idempotence, associativity, bounds)
//! 2. `RetentionPin` Fail-Closed Monotonic Clock TTL (P1-4.2)
//! 3. `ObjectFlags::NO_COMPRESSION` enforcement & `External(blob)` retention binding (P1-4.1 / P1-4.3)
//! 4. `DagPolicy` bounded parent cap & `WritePolicy` zero-panic CBOR decode (P0-2)
//! 5. `Role` / `ObjectFlags` / `TakeoverProof` zero-panic CBOR decode

use std::collections::BTreeSet;

use protocol_core::{
    AccessDomainId, BlobChunkId, BlobCompressionPolicy, BlobCompressionV1, CanonicalSet,
    ChunkFingerprint, DomainControlId, GroupId, ObjectNonce, RecordId, WireValue,
};

use crate::blob::{
    BlobRef, ChunkDescriptor, CipherHeaderV1, CipherKind, compute_chunk_overlap,
    is_dedup_candidate_allowed, verify_chunk_header_binding,
};
use crate::causal::{
    BaseWritePolicy, DagPolicy, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, ObjectFlags,
    RecordPayloadV1, RetentionPin, RetentionRef, WritePolicy, evaluate_base_write_policy,
    merge_retention_pin_ttl, validate_external_payload_retention, validate_no_compression_flag,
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

    // Monotonic non-truncation law via production `merge_retention_pin_ttl`:
    let incoming_ttl_ms: u64 = kani::any();
    let merged_ttl = merge_retention_pin_ttl(rem, incoming_ttl_ms);
    assert!(merged_ttl >= rem);
    if rem == 0 {
        assert_eq!(merged_ttl, incoming_ttl_ms);
    } else {
        assert!(merged_ttl >= incoming_ttl_ms);
    }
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

/// Direct Kani symbolic proof over production `evaluate_base_write_policy`:
/// proves RBAC exhaustiveness across ALL `(Role, BaseWritePolicy, is_creator, in_group)` states,
/// including that `Role::Viewer` is NEVER authorized under any policy (even as creator or group member).
#[kani::proof]
fn base_write_policy_rbac_exhaustiveness() {
    let role = any_role();
    let is_creator: bool = kani::any();
    let in_group: bool = kani::any();
    let policy = match kani::any::<u8>() % 4 {
        0 => BaseWritePolicy::ManagersOnly,
        1 => BaseWritePolicy::AuthorOnly,
        2 => BaseWritePolicy::DomainEditors,
        _ => BaseWritePolicy::Group(GroupId::from_bytes([9; 32])),
    };

    let allowed = evaluate_base_write_policy(role, policy, is_creator, in_group);
    if role == Role::Viewer {
        assert!(!allowed);
        return;
    }
    match policy {
        BaseWritePolicy::ManagersOnly => {
            assert_eq!(allowed, role.is_manager_or_owner());
        }
        BaseWritePolicy::AuthorOnly => {
            assert_eq!(allowed, is_creator || role.is_manager_or_owner());
        }
        BaseWritePolicy::DomainEditors => {
            assert!(allowed);
        }
        BaseWritePolicy::Group(_) => {
            assert_eq!(allowed, role.is_manager_or_owner() || in_group);
        }
    }
}

/// Direct Kani symbolic proof over production `is_dedup_candidate_allowed`:
/// proves `Off` policy NEVER reuses a compressed chunk, and domain/phase/length mismatches always fail closed.
#[kani::proof]
#[kani::unwind(34)]
fn dedup_candidate_policy_and_phase_isolation() {
    let policy = if kani::any::<bool>() {
        BlobCompressionPolicy::Off
    } else {
        BlobCompressionPolicy::default()
    };
    let index_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let existing_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let index_phase = DomainControlId::from_bytes([kani::any::<u8>(); 32]);
    let existing_phase = DomainControlId::from_bytes([kani::any::<u8>(); 32]);
    let logical_length: u64 = kani::any();
    let existing_logical: u64 = kani::any();
    let existing_codec = if kani::any::<bool>() {
        BlobCompressionV1::Zstd
    } else {
        BlobCompressionV1::None
    };

    let existing = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([1; 32]),
        domain_id: existing_domain,
        encoded_length: existing_logical,
        key: [2; 32],
        fingerprint: ChunkFingerprint::from_bytes([3; 32]),
        logical_length: existing_logical,
        compression: existing_codec,
        index_phase: existing_phase,
    };

    let allowed =
        is_dedup_candidate_allowed(policy, index_domain, index_phase, logical_length, &existing);

    if allowed {
        assert_eq!(existing_domain, index_domain);
        assert_eq!(existing_phase, index_phase);
        assert_eq!(existing_logical, logical_length);
        if matches!(policy, BlobCompressionPolicy::Off) {
            assert_eq!(existing_codec, BlobCompressionV1::None);
        }
    }
    if existing_domain == index_domain
        && existing_phase == index_phase
        && existing_logical == logical_length
        && (matches!(policy, BlobCompressionPolicy::Auto(_))
            || existing_codec == BlobCompressionV1::None)
    {
        assert!(allowed);
    }
}

/// Direct Kani symbolic proof over production `verify_chunk_header_binding` (Step 1 of `open_chunk`):
/// proves EVERY header/domain/kind/codec/length/ciphertext-size violation fails closed BEFORE AEAD or Zstd.
#[kani::proof]
#[kani::unwind(34)]
fn open_chunk_header_binding_fail_closed() {
    let index_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let desc_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let header_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let kind = if kani::any::<bool>() {
        CipherKind::DataChunk
    } else {
        CipherKind::ManifestBranch
    };
    let codec = if kani::any::<bool>() {
        BlobCompressionV1::Zstd
    } else {
        BlobCompressionV1::None
    };
    let logical_length: u64 = kani::any();
    let desc_encoded_length: u64 = kani::any();
    let header_encoded_length: u64 = kani::any();
    let ciphertext_len: usize = kani::any();

    let descriptor = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([4; 32]),
        domain_id: desc_domain,
        encoded_length: desc_encoded_length,
        key: [5; 32],
        fingerprint: ChunkFingerprint::from_bytes([6; 32]),
        logical_length,
        compression: codec,
        index_phase: DomainControlId::from_bytes([7; 32]),
    };
    let header = CipherHeaderV1 {
        kind,
        domain_id: header_domain,
        encoded_length: header_encoded_length,
        nonce: ObjectNonce::from_bytes([8; 24]),
    };

    let res = verify_chunk_header_binding(index_domain, &descriptor, &header, ciphertext_len);
    if res.is_ok() {
        assert_eq!(kind, CipherKind::DataChunk);
        assert_eq!(header_domain, desc_domain);
        assert_eq!(desc_domain, index_domain);
        assert_eq!(header_encoded_length, desc_encoded_length);
        assert!(logical_length >= 1 && logical_length <= protocol_core::MAX_CHUNK_BYTES);
        if codec == BlobCompressionV1::None {
            assert_eq!(desc_encoded_length, logical_length);
        }
        assert_eq!(
            desc_encoded_length.checked_add(16),
            Some(ciphertext_len as u64)
        );
    }
}

/// Direct Kani symbolic proof over production `BlobRef::validate`:
/// proves cross-domain chunks and mismatched logical/physical totals ALWAYS fail closed.
#[kani::proof]
#[kani::unwind(34)]
fn blob_ref_validate_cross_domain_and_sum_fail_closed() {
    let blob_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let c0_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let c1_domain = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let l0: u64 = kani::any();
    let e0: u64 = kani::any();
    let l1: u64 = kani::any();
    let e1: u64 = kani::any();
    let total_logical: u64 = kani::any();
    let total_physical: u64 = kani::any();

    let c0 = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([1; 32]),
        domain_id: c0_domain,
        encoded_length: e0,
        key: [2; 32],
        fingerprint: ChunkFingerprint::from_bytes([3; 32]),
        logical_length: l0,
        compression: BlobCompressionV1::Zstd,
        index_phase: DomainControlId::from_bytes([4; 32]),
    };
    let c1 = ChunkDescriptor {
        chunk_id: BlobChunkId::from_bytes([5; 32]),
        domain_id: c1_domain,
        encoded_length: e1,
        key: [6; 32],
        fingerprint: ChunkFingerprint::from_bytes([7; 32]),
        logical_length: l1,
        compression: BlobCompressionV1::None,
        index_phase: DomainControlId::from_bytes([8; 32]),
    };
    let blob = BlobRef {
        domain: blob_domain,
        total_logical_length: total_logical,
        total_physical_length: total_physical,
        chunks: vec![c0, c1],
    };

    if blob.validate().is_ok() {
        assert_eq!(c0_domain, blob_domain);
        assert_eq!(c1_domain, blob_domain);
        assert!(l0 >= 1 && l0 <= protocol_core::MAX_CHUNK_BYTES);
        assert!(l1 >= 1 && l1 <= protocol_core::MAX_CHUNK_BYTES);
        assert_eq!(e1, l1);
        assert_eq!(l0.checked_add(l1), Some(total_logical));
        assert_eq!(
            e0.checked_add(16)
                .and_then(|p0| e1.checked_add(16).and_then(|p1| p0.checked_add(p1))),
            Some(total_physical)
        );
    }
}

/// Direct Kani symbolic proof over production `compute_chunk_overlap` (used by `read_blob_range`):
/// proves exact slice length conservation, in-bounds indexing, and zero overflow/panic.
#[kani::proof]
fn read_blob_range_overlap_length_conservation() {
    let chunk_start: u64 = kani::any();
    let logical_length: u64 = kani::any();
    let req_start: u64 = kani::any();
    let req_end: u64 = kani::any();

    match compute_chunk_overlap(chunk_start, logical_length, req_start, req_end) {
        Ok(Some((sel_start, sel_end))) => {
            assert!(logical_length >= 1 && logical_length <= protocol_core::MAX_CHUNK_BYTES);
            let chunk_end = chunk_start.saturating_add(logical_length);
            assert_eq!(chunk_start.checked_add(logical_length), Some(chunk_end));
            assert!(sel_start < sel_end);
            assert!((sel_end as u64) <= logical_length);
            let expected_start = chunk_start.max(req_start);
            let expected_end = chunk_end.min(req_end);
            assert_eq!((sel_end - sel_start) as u64, expected_end - expected_start);
        }
        Ok(None) => {
            assert!(logical_length >= 1 && logical_length <= protocol_core::MAX_CHUNK_BYTES);
            let chunk_end = chunk_start.saturating_add(logical_length);
            assert_eq!(chunk_start.checked_add(logical_length), Some(chunk_end));
            assert!(chunk_start.max(req_start) >= chunk_end.min(req_end));
        }
        Err(_) => {
            assert!(
                logical_length == 0
                    || logical_length > protocol_core::MAX_CHUNK_BYTES
                    || chunk_start.checked_add(logical_length).is_none()
            );
        }
    }
}
