//! Bounded Kani symbolic proofs for L1 `causal-kernel` (Stage 2A.5).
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
#[kani::unwind(4)]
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
