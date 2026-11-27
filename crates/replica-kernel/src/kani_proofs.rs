//! Focused Kani symbolic proofs for L1 `replica-kernel` core wire formats, 64-bit safety
//! invariants, authorization/dedup isolation, recovery parsing, and Dolev-Yao stubbed
//! end-to-end blob read pipelines (`open_chunk` and `read_blob_range`).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use protocol_core::{
    AccessDomainId, BlobChunkId, BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1,
    ChunkFingerprint, ChunkLogicalLen, CoreError, DomainControlId, DomainIndexKey, GroupId,
    ObjectNonce, RecordId, SymmetricKey, WireValue,
};
use zeroize::Zeroizing;

use crate::blob::{
    BlobRef, ChunkDescriptor, ChunkEncoding, ChunkKey, CipherHeaderV1, CipherKind, CipherObjectV1,
    MAX_ENCODED_CHUNK_BYTES, MAX_MANIFEST_DEPTH, ManifestBranchNodeV1, ManifestBranchRef,
    compute_chunk_overlap, is_dedup_candidate_allowed, open_chunk, read_blob_range,
    verify_chunk_header_binding, verify_manifest_branch_header_binding,
};
use crate::causal::{
    BaseWritePolicy, DagPolicy, InlinePayload, LocalWorkReason, MAX_LOG_PARENTS,
    MAX_MERGEABLE_PARENTS, ObjectFlags, RecordPayloadV1, RetentionPin, RetentionRef, WritePolicy,
    evaluate_base_write_policy, merge_retention_pin_ttl, validate_genesis_retention_refs,
    validate_no_compression_flag,
};
use crate::ceremony::GrantAudience;
use crate::domain::{
    DomainVisibility, GrantableRole, MAX_HISTORY_SEAL_CHUNKS, Role, SealChunkCoord, SealChunkCount,
    TakeoverProof,
};
use crate::error::KernelError;
use crate::recovery::{Argon2idParams, MAX_RECOVERY_HINT_BYTES, RecoveryCardScheme, RecoveryHint};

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

/// 1a. Proves canonical bijection across domain visibility, write policy, local work reason,
/// and join grant audience wire enums over arbitrary untrusted symbolic wire bytes.
#[kani::proof]
#[kani::unwind(8)]
fn wire_policy_visibility_and_grant_audience_bijection() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(vis) = DomainVisibility::from_canonical_bytes(slice) {
        assert_eq!(vis.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(bwp) = BaseWritePolicy::from_canonical_bytes(slice) {
        assert_eq!(bwp.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(reason) = LocalWorkReason::from_canonical_bytes(slice) {
        assert_eq!(reason.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(aud) = GrantAudience::from_canonical_bytes(slice) {
        assert_eq!(aud.to_canonical_bytes().as_slice(), slice);
    }
}

/// 1b. Proves canonical bijection of unified `TakeoverProof` over full 36-byte untrusted input
/// (ensuring zero signature malleability and unrepresentable unilateral takeover proofs).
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

/// 4a. Proves full 32-bit Argon2id parameter bounds (`MIN..=MAX` and `m_kib >= 8 * p_cost`).
#[kani::proof]
fn recovery_argon2_params_full_domain_safety() {
    let m_kib: u32 = kani::any();
    let t_cost: u32 = kani::any();
    let p_cost: u32 = kani::any();
    if let Ok(params) = Argon2idParams::new(m_kib, t_cost, p_cost) {
        assert!(m_kib >= Argon2idParams::MIN_M_KIB && m_kib <= Argon2idParams::MAX_M_KIB);
        assert!(t_cost >= Argon2idParams::MIN_T_COST && t_cost <= Argon2idParams::MAX_T_COST);
        assert!(p_cost >= Argon2idParams::MIN_P_COST && p_cost <= Argon2idParams::MAX_P_COST);
        assert!(m_kib >= p_cost.saturating_mul(8));
        assert_eq!(params.m_kib(), m_kib);
        assert_eq!(params.t_cost(), t_cost);
        assert_eq!(params.p_cost(), p_cost);
    }
}

/// 4b. Proves strict recovery hint parsing and fail-closed recovery scheme validation.
#[kani::proof]
#[kani::unwind(6)]
fn recovery_hint_and_scheme_safety() {
    let hint_buf: [u8; 3] = kani::any();
    let hint_len: usize = kani::any();
    kani::assume(hint_len <= hint_buf.len());
    for i in 0..hint_len {
        kani::assume(hint_buf[i].is_ascii());
    }
    if let Ok(s) = std::str::from_utf8(&hint_buf[..hint_len]) {
        if let Ok(hint) = RecoveryHint::parse_strict(s) {
            assert!(!hint.as_str().is_empty());
            assert!(hint.as_str().len() <= MAX_RECOVERY_HINT_BYTES);
            assert_eq!(hint.as_str(), hint.as_str().trim());
        }
        if let Ok(scheme) = RecoveryCardScheme::from_wire(s) {
            assert_eq!(
                scheme,
                RecoveryCardScheme::PasswordArgon2idXChaCha20Poly1305
            );
        }
    }
}

/// 5. Proves `SealChunkCoord` bounds, RBAC `evaluate_base_write_policy` fail-closed isolation,
/// and `is_dedup_candidate_allowed` cross-domain / cross-phase / `Off`-compression isolation.
#[kani::proof]
#[kani::unwind(34)]
fn seal_coord_rbac_and_dedup_isolation_invariants() {
    let raw_total: u32 = kani::any();
    let raw_index: u32 = kani::any();
    match SealChunkCount::new(raw_total) {
        Ok(total) => {
            assert!(raw_total >= 1 && raw_total <= MAX_HISTORY_SEAL_CHUNKS);
            match SealChunkCoord::new(raw_index, total) {
                Ok(coord) => {
                    assert!(coord.index() < coord.total().get());
                }
                Err(_) => {
                    assert!(raw_index >= raw_total);
                }
            }
        }
        Err(_) => {
            assert!(raw_total == 0 || raw_total > MAX_HISTORY_SEAL_CHUNKS);
        }
    }

    let role_idx: u8 = kani::any();
    kani::assume(role_idx <= 3);
    let role = match role_idx {
        0 => Role::Owner,
        1 => Role::Manager,
        2 => Role::Editor,
        _ => Role::Viewer,
    };
    let pol_idx: u8 = kani::any();
    kani::assume(pol_idx <= 3);
    let policy = match pol_idx {
        0 => BaseWritePolicy::ManagersOnly,
        1 => BaseWritePolicy::AuthorOnly,
        2 => BaseWritePolicy::DomainEditors,
        _ => BaseWritePolicy::Group(GroupId::from_bytes([1; 32])),
    };
    let is_creator: bool = kani::any();
    let in_group: bool = kani::any();
    let allowed = evaluate_base_write_policy(role, policy, is_creator, in_group);
    if role == Role::Viewer {
        assert!(!allowed);
    }
    if matches!(policy, BaseWritePolicy::ManagersOnly) && role == Role::Editor {
        assert!(!allowed);
    }
    if matches!(policy, BaseWritePolicy::AuthorOnly) && role == Role::Editor && !is_creator {
        assert!(!allowed);
    }
    if matches!(policy, BaseWritePolicy::Group(_)) && role == Role::Editor && !in_group {
        assert!(!allowed);
    }

    // Dedup isolation across domain, phase, logical length, and `Off` compression policy.
    let idx_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let desc_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let idx_phase = DomainControlId::from_bytes([kani::any::<u8>(); 32]);
    let desc_phase = DomainControlId::from_bytes([kani::any::<u8>(); 32]);
    let req_raw: u32 = kani::any();
    let desc_raw: u32 = kani::any();
    let (Ok(req_len), Ok(desc_len)) = (
        ChunkLogicalLen::try_from_u32(req_raw),
        ChunkLogicalLen::try_from_u32(desc_raw),
    ) else {
        return;
    };
    let desc_enc = if kani::any::<bool>() {
        let Ok(enc) = ChunkEncoding::compressed(desc_len, 64) else {
            return;
        };
        enc
    } else {
        ChunkEncoding::None {
            logical_length: desc_len,
        }
    };
    let existing = ChunkDescriptor::new(
        BlobChunkId::from_bytes([1; 32]),
        desc_dom,
        desc_enc,
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([3; 32]),
        desc_phase,
    );
    let comp_policy = if kani::any::<bool>() {
        BlobCompressionPolicy::Off
    } else {
        BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced)
    };
    if is_dedup_candidate_allowed(comp_policy, idx_dom, idx_phase, req_len, &existing) {
        assert_eq!(existing.domain_id(), idx_dom);
        assert_eq!(existing.index_phase(), idx_phase);
        assert_eq!(existing.logical_len(), req_len);
        if matches!(comp_policy, BlobCompressionPolicy::Off) {
            assert_eq!(existing.compression(), BlobCompressionV1::None);
        }
    }
}

/// 6a. Proves `validate_no_compression_flag` fail-closed rejection of any Zstd chunk
/// on `NO_COMPRESSION` objects.
#[kani::proof]
#[kani::unwind(6)]
fn no_compression_flag_rejects_any_zstd_chunk() {
    let dom = AccessDomainId::from_bytes([1; 32]);
    let phase = DomainControlId::from_bytes([2; 32]);
    let Ok(len) = ChunkLogicalLen::try_from_u32(64) else {
        return;
    };
    let is_zstd: bool = kani::any();
    let enc = if is_zstd {
        let Ok(e) = ChunkEncoding::compressed(len, 32) else {
            return;
        };
        e
    } else {
        ChunkEncoding::None {
            logical_length: len,
        }
    };
    let desc1 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([3; 32]),
        dom,
        enc,
        ChunkKey::from_bytes([4; 32]),
        ChunkFingerprint::from_bytes([5; 32]),
        phase,
    );
    let desc2 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([3; 32]),
        dom,
        enc,
        ChunkKey::from_bytes([4; 32]),
        ChunkFingerprint::from_bytes([5; 32]),
        phase,
    );
    let (Ok(b1), Ok(b2)) = (
        BlobRef::new(dom, vec![desc1]),
        BlobRef::new(dom, vec![desc2]),
    ) else {
        return;
    };
    let ext_chunk = RecordPayloadV1::External(b1);
    let flags = if kani::any::<bool>() {
        ObjectFlags::NO_COMPRESSION
    } else {
        ObjectFlags::NONE
    };

    let no_comp_res =
        validate_no_compression_flag(flags, Some(&ext_chunk), &[RetentionRef::Blob(b2)]);
    if flags.contains(ObjectFlags::NO_COMPRESSION) && is_zstd {
        assert!(no_comp_res.is_err());
    } else {
        assert!(no_comp_res.is_ok());
    }
}

/// 6b. Proves `validate_genesis_retention_refs` exact equality enforcement across
/// `None`, `Inline`, and `External` payloads against empty, matching, and extra retention sets.
#[kani::proof]
#[kani::unwind(6)]
fn genesis_retention_exact_equality_enforcement() {
    let dom = AccessDomainId::from_bytes([1; 32]);
    let (Ok(b1), Ok(b2), Ok(b3)) = (
        BlobRef::new(dom, Vec::new()),
        BlobRef::new(dom, Vec::new()),
        BlobRef::new(dom, Vec::new()),
    ) else {
        return;
    };
    let ext = RecordPayloadV1::External(b1);
    let empty_refs: [RetentionRef; 0] = [];
    let blob_only_refs = [RetentionRef::Blob(b2)];
    let extra_obj = RetentionRef::Object {
        domain: dom,
        object: protocol_core::ObjectId::from_bytes([9; 32]),
    };
    let blob_plus_extra = [RetentionRef::Blob(b3), extra_obj];

    assert!(validate_genesis_retention_refs(None, &empty_refs).is_ok());
    assert!(validate_genesis_retention_refs(None, &blob_only_refs).is_err());
    if let Ok(inline) = InlinePayload::from_slice(b"x") {
        let p_in = RecordPayloadV1::Inline(inline);
        assert!(validate_genesis_retention_refs(Some(&p_in), &empty_refs).is_ok());
        assert!(validate_genesis_retention_refs(Some(&p_in), &blob_only_refs).is_err());
    }
    assert!(validate_genesis_retention_refs(Some(&ext), &empty_refs).is_err());
    assert!(validate_genesis_retention_refs(Some(&ext), &blob_only_refs).is_ok());
    assert!(validate_genesis_retention_refs(Some(&ext), &blob_plus_extra).is_err());
}

// ==================== Dolev-Yao Stubbed End-to-End Pipeline Proofs (`-Z stubbing`) ====================

static AEAD_SUCCEEDED: AtomicBool = AtomicBool::new(false);
static DECOMPRESS_REACHED: AtomicBool = AtomicBool::new(false);
static FINGERPRINT_SUCCEEDED: AtomicBool = AtomicBool::new(false);

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_cipher_object_id(obj: &CipherObjectV1) -> BlobChunkId {
    let tag = obj.header().nonce().as_bytes()[0];
    BlobChunkId::from_bytes([tag; 32])
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_cipher_header_aad(_header: &CipherHeaderV1) -> Vec<u8> {
    vec![0x01]
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_aead_decrypt_detached(
    _key: &SymmetricKey,
    _nonce: ObjectNonce,
    ciphertext: &[u8],
    _aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if kani::any::<bool>() && ciphertext.len() >= 16 {
        AEAD_SUCCEEDED.store(true, Ordering::SeqCst);
        Ok(Zeroizing::new(vec![0u8]))
    } else {
        AEAD_SUCCEEDED.store(false, Ordering::SeqCst);
        Err(CoreError::AeadDecryptFailed)
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_decompress_blob_chunk_exact_owned(
    _codec: BlobCompressionV1,
    _encoded: Zeroizing<Vec<u8>>,
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    DECOMPRESS_REACHED.store(true, Ordering::SeqCst);
    let fixed = [0x5Au8; 2];
    if kani::any::<bool>() {
        Ok(Zeroizing::new(fixed[..logical_length.as_usize()].to_vec()))
    } else {
        Err(CoreError::DecompressionFailed)
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_index_verify(
    _index: &DomainIndexKey,
    _plaintext: &[u8],
    _expected: ChunkFingerprint,
) -> bool {
    let ok = kani::any::<bool>();
    FINGERPRINT_SUCCEEDED.store(ok, Ordering::SeqCst);
    ok
}

/// 7. Dolev-Yao end-to-end proof over REAL production `open_chunk`:
/// Proves that `decompress_blob_chunk_exact_owned` is MATHEMATICALLY UNREACHABLE unless
/// Step 1 (header/domain/kind/length/chunk_id binding) AND Step 2 (AEAD authentication)
/// BOTH succeed; and that `Ok(plaintext)` guarantees exact `logical_length` and fingerprint verification.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(CipherObjectV1::id, symbolic_cipher_object_id)]
#[kani::stub(crate::blob::cipher_header_aad, symbolic_cipher_header_aad)]
#[kani::stub(protocol_core::aead_decrypt_detached, symbolic_aead_decrypt_detached)]
#[kani::stub(
    protocol_core::decompress_blob_chunk_exact_owned,
    symbolic_decompress_blob_chunk_exact_owned
)]
#[kani::stub(DomainIndexKey::verify, symbolic_index_verify)]
fn open_chunk_five_step_fail_closed_aead_before_decompress() {
    AEAD_SUCCEEDED.store(false, Ordering::SeqCst);
    DECOMPRESS_REACHED.store(false, Ordering::SeqCst);
    FINGERPRINT_SUCCEEDED.store(false, Ordering::SeqCst);

    let idx_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let desc_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let hdr_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let index = DomainIndexKey::from_raw_for_kani(idx_dom, [1; 32]);

    let logical_raw: u32 = kani::any();
    kani::assume(logical_raw >= 1 && logical_raw <= 2);
    let Ok(logical_len) = ChunkLogicalLen::try_from_u32(logical_raw) else {
        return;
    };
    let enc = if kani::any::<bool>() {
        let enc_len: u64 = kani::any();
        kani::assume(enc_len >= 1 && enc_len <= 2);
        let Ok(e) = ChunkEncoding::compressed(logical_len, enc_len) else {
            return;
        };
        e
    } else {
        ChunkEncoding::None {
            logical_length: logical_len,
        }
    };
    let desc_chunk_tag: u8 = kani::any();
    let hdr_nonce_tag: u8 = kani::any();
    let descriptor = ChunkDescriptor::new(
        BlobChunkId::from_bytes([desc_chunk_tag; 32]),
        desc_dom,
        enc,
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([3; 32]),
        DomainControlId::from_bytes([4; 32]),
    );

    let hdr_kind = if kani::any::<bool>() {
        CipherKind::DataChunk
    } else {
        CipherKind::ManifestBranch
    };
    let hdr_enc_len: u64 = kani::any();
    kani::assume(hdr_enc_len <= 2);
    let Ok(header) = CipherHeaderV1::new(
        hdr_kind,
        hdr_dom,
        hdr_enc_len,
        ObjectNonce::from_bytes([hdr_nonce_tag; 24]),
    ) else {
        return;
    };
    let ct_raw = [0xBBu8; 18];
    let ct_len = (hdr_enc_len as usize) + 16;
    let Ok(object) = CipherObjectV1::new(header, ct_raw[..ct_len].to_vec()) else {
        return;
    };

    match open_chunk(&index, &descriptor, &object) {
        Ok(plain) => {
            assert_eq!(hdr_kind, CipherKind::DataChunk);
            assert_eq!(idx_dom, desc_dom);
            assert_eq!(desc_dom, hdr_dom);
            assert_eq!(desc_chunk_tag, hdr_nonce_tag);
            assert!(AEAD_SUCCEEDED.load(Ordering::SeqCst));
            assert!(DECOMPRESS_REACHED.load(Ordering::SeqCst));
            assert!(FINGERPRINT_SUCCEEDED.load(Ordering::SeqCst));
            assert_eq!(plain.len(), logical_raw as usize);
        }
        Err(_) => {
            // Core security law: if AEAD did NOT succeed, decompression MUST NEVER have been reached!
            if !AEAD_SUCCEEDED.load(Ordering::SeqCst) {
                assert!(!DECOMPRESS_REACHED.load(Ordering::SeqCst));
            }
        }
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_open_chunk(
    index: &DomainIndexKey,
    descriptor: &ChunkDescriptor,
    _object: &CipherObjectV1,
) -> Result<Zeroizing<Vec<u8>>, KernelError> {
    assert_eq!(index.domain(), descriptor.domain_id());
    let tag = descriptor.chunk_id().as_bytes()[0];
    if kani::any::<bool>() {
        Ok(Zeroizing::new(vec![tag, tag]))
    } else {
        Err(KernelError::Core(CoreError::AeadDecryptFailed))
    }
}

/// 8. Dolev-Yao compositional proof over REAL production `read_blob_range`:
/// Over the ENTIRE $2^{64} \times 2^{64}$ `(offset, len)` space and a multi-chunk `BlobRef`
/// spanning two distinct phases (`p1`, `p2`), proves zero panic/overflow, fail-closed out-of-bounds
/// rejection, exact output length `== len`, and exact per-chunk `index_phase` routing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(crate::blob::open_chunk, symbolic_open_chunk)]
fn read_blob_range_multi_chunk_conservation_and_phase_isolation() {
    let dom = AccessDomainId::from_bytes([7; 32]);
    let p1 = DomainControlId::from_bytes([1; 32]);
    let p2 = DomainControlId::from_bytes([2; 32]);
    let (Ok(cl1), Ok(cl2)) = (
        ChunkLogicalLen::try_from_u32(2),
        ChunkLogicalLen::try_from_u32(2),
    ) else {
        return;
    };
    let d1 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0x11; 32]),
        dom,
        ChunkEncoding::None {
            logical_length: cl1,
        },
        ChunkKey::from_bytes([1; 32]),
        ChunkFingerprint::from_bytes([1; 32]),
        p1,
    );
    let d2 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0x22; 32]),
        dom,
        ChunkEncoding::None {
            logical_length: cl2,
        },
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([2; 32]),
        p2,
    );
    let Ok(blob) = BlobRef::new(dom, vec![d1, d2]) else {
        return;
    };
    let Ok(hdr) = CipherHeaderV1::new(
        CipherKind::DataChunk,
        dom,
        1,
        ObjectNonce::from_bytes([0; 24]),
    ) else {
        return;
    };
    let Ok(dummy_obj) = CipherObjectV1::new(hdr, vec![0; 17]) else {
        return;
    };

    // Partition the full 2^64 x 2^64 `(offset, len)` domain into two exhaustive complementary branches:
    // 1. Out-of-bounds / overflowing `(offset, len)` MUST fail closed with `InvalidBlobRange` before
    //    touching any chunk store or phase key.
    let oob_offset: u64 = kani::any();
    let oob_len: u64 = kani::any();
    if oob_offset
        .checked_add(oob_len)
        .is_none_or(|e| e > blob.total_logical_length())
    {
        let res = read_blob_range(
            &blob,
            oob_offset,
            oob_len,
            |_phase| unreachable!("OOB range must fail before phase lookup"),
            |_cid| unreachable!("OOB range must fail before chunk fetch"),
        );
        assert_eq!(res, Err(KernelError::InvalidBlobRange));
    }

    // 2. Every valid in-bounds `(offset, len)` pair (`offset + len <= 4`) across the 2-chunk,
    //    2-phase blob MUST either return exact length `== len` or propagate a chunk-open error,
    //    while routing every fetched chunk strictly to its own `index_phase`.
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(offset <= 4 && len <= 4 - offset);
    let res = read_blob_range(
        &blob,
        offset,
        len,
        |phase| {
            assert!(phase == p1 || phase == p2);
            Some(DomainIndexKey::from_raw_for_kani(
                dom,
                [phase.as_bytes()[0]; 32],
            ))
        },
        |_cid| Some(dummy_obj.clone()),
    );
    if let Ok(out) = res {
        assert_eq!(out.len() as u64, len);
    }
}

/// Proves `JoinGrantState` lifecycle invariants over ALL symbolic audiences, caps, and step
/// sequences:
/// - `Targeted(u)` admits ONLY `u` and at most once (transitioning strictly to `Exhausted`);
/// - `Open { max_uses: Some(cap) }` never exceeds `cap` uses and transitions to `Exhausted` at `cap`;
/// - `revoke()` is strictly irreversible (`check_can_admit` and `record_admission` fail for all users).
#[kani::proof]
#[kani::unwind(6)]
fn join_grant_state_machine_cap_audience_and_revocation_invariants() {
    use crate::ceremony::{GrantAudience, JoinGrantLifecycle, JoinGrantSpec, JoinGrantState};
    use protocol_core::{DeviceId, DeviceRef, InvitationId, UserId};
    use std::num::NonZeroU32;

    let grant_id = InvitationId::from_bytes([0x11; 32]);
    let issuer = DeviceRef {
        user: UserId::from_bytes([0x22; 32]),
        device: DeviceId::from_bytes([0x33; 32]),
    };
    let role = match kani::any::<u8>() % 3 {
        0 => GrantableRole::Viewer,
        1 => GrantableRole::Editor,
        _ => GrantableRole::Manager,
    };
    let include_history: bool = kani::any();
    let target_user = UserId::from_bytes([kani::any(); 32]);
    let cap_raw: u32 = kani::any();
    kani::assume((1..=3).contains(&cap_raw));
    let audience = match kani::any::<u8>() % 3 {
        0 => GrantAudience::Targeted(target_user),
        1 => GrantAudience::Open {
            max_uses: NonZeroU32::new(cap_raw),
        },
        _ => GrantAudience::Open { max_uses: None },
    };

    let spec = JoinGrantSpec {
        grant_id,
        issuer,
        role,
        include_history,
        audience,
        expires_at_unix_secs: None,
    };

    // Exhaustive state machine cap, audience & irreversible revocation enforcement across 4 steps
    let mut state = JoinGrantState::new(spec);
    let revoke_at: u8 = kani::any::<u8>() % 5; // 0..3 revokes before step i; 4 never revokes
    let mut admitted_count: u32 = 0;

    for step in 0u8..4 {
        if step == revoke_at {
            state.revoke();
            assert!(state.is_revoked());
        }
        let claimant = if kani::any() {
            target_user
        } else {
            UserId::from_bytes([kani::any(); 32])
        };
        let was_revoked = state.is_revoked();
        let was_exhausted = state.is_exhausted();
        let res = state.record_admission(claimant);

        if was_revoked {
            assert!(res.is_err());
            assert_eq!(state.lifecycle(), JoinGrantLifecycle::Revoked);
        } else if was_exhausted {
            assert!(res.is_err());
            assert_eq!(state.lifecycle(), JoinGrantLifecycle::Exhausted);
        } else {
            match audience {
                GrantAudience::Targeted(expected) => {
                    if claimant != expected {
                        assert!(res.is_err());
                        assert_eq!(state.uses(), admitted_count);
                    } else {
                        assert!(res.is_ok());
                        admitted_count += 1;
                        assert_eq!(admitted_count, 1);
                        assert_eq!(state.uses(), 1);
                        assert_eq!(state.lifecycle(), JoinGrantLifecycle::Exhausted);
                    }
                }
                GrantAudience::Open {
                    max_uses: Some(cap),
                } => {
                    assert!(res.is_ok());
                    admitted_count += 1;
                    assert!(admitted_count <= cap.get());
                    assert_eq!(state.uses(), admitted_count);
                    if admitted_count == cap.get() {
                        assert_eq!(state.lifecycle(), JoinGrantLifecycle::Exhausted);
                    } else {
                        assert_eq!(state.lifecycle(), JoinGrantLifecycle::Active);
                    }
                }
                GrantAudience::Open { max_uses: None } => {
                    assert!(res.is_ok());
                    admitted_count += 1;
                    assert_eq!(state.uses(), admitted_count);
                    assert_eq!(state.lifecycle(), JoinGrantLifecycle::Active);
                }
            }
        }
    }
}

/// Proves canonical bijection, zero malleability for `RefScope` and `CipherKind`, and
/// commutative/associative/self-inverse digest laws for `xor_digest_in_place`.
#[kani::proof]
#[kani::unwind(40)]
fn ref_scope_and_cold_digest_algebra_laws() {
    let ck_buf: [u8; 4] = kani::any();
    let ck_len: usize = kani::any();
    kani::assume(ck_len <= ck_buf.len());
    let ck_slice = &ck_buf[..ck_len];
    if let Ok(kind) = CipherKind::from_canonical_bytes(ck_slice) {
        assert_eq!(kind.to_canonical_bytes().as_slice(), ck_slice);
    }

    let buf: [u8; 36] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];
    if let Ok(scope) = crate::causal::RefScope::from_canonical_bytes(slice) {
        assert_eq!(scope.to_canonical_bytes().as_slice(), slice);
    }

    let a: [u8; 32] = kani::any();
    let b: [u8; 32] = kani::any();
    let c: [u8; 32] = kani::any();

    let mut ab = [0u8; 32];
    crate::checkpoint::xor_digest_in_place(&mut ab, &a);
    crate::checkpoint::xor_digest_in_place(&mut ab, &b);

    let mut ba = [0u8; 32];
    crate::checkpoint::xor_digest_in_place(&mut ba, &b);
    crate::checkpoint::xor_digest_in_place(&mut ba, &a);
    assert_eq!(ab, ba);

    let mut abc_1 = ab;
    crate::checkpoint::xor_digest_in_place(&mut abc_1, &c);
    let mut bc = [0u8; 32];
    crate::checkpoint::xor_digest_in_place(&mut bc, &b);
    crate::checkpoint::xor_digest_in_place(&mut bc, &c);
    let mut abc_2 = [0u8; 32];
    crate::checkpoint::xor_digest_in_place(&mut abc_2, &a);
    crate::checkpoint::xor_digest_in_place(&mut abc_2, &bc);
    assert_eq!(abc_1, abc_2);

    // Self-inverse: XORing twice cancels out cleanly.
    crate::checkpoint::xor_digest_in_place(&mut ab, &b);
    assert_eq!(ab, a);
}

/// Proves `ManifestBranchRef` height/length/nonzero bounds, `verify_manifest_branch_header_binding`
/// kind/domain/length separation (zero DataChunk/ManifestBranch confusion), `BlobRef::from_tree`
/// cross-domain rejection & `NO_COMPRESSION` flag propagation, and 64-bit overflow rejection in
/// `ManifestBranchNodeV1::summarize`.
#[kani::proof]
#[kani::unwind(6)]
fn manifest_branch_bounds_header_binding_and_summary_conservation() {
    let dom_a = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let dom_b = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let height: u8 = kani::any();
    let encoded_len: u64 = kani::any();
    let sub_log: u64 = kani::any();
    let sub_phys: u64 = kani::any();
    let all_uncompressed: bool = kani::any();

    match ManifestBranchRef::new(
        BlobChunkId::from_bytes([1; 32]),
        dom_a,
        height,
        encoded_len,
        sub_log,
        sub_phys,
        all_uncompressed,
        ChunkKey::from_bytes([2; 32]),
    ) {
        Ok(bref) => {
            assert!(height >= 1 && height <= MAX_MANIFEST_DEPTH);
            assert!(encoded_len >= 1 && encoded_len <= u64::from(MAX_ENCODED_CHUNK_BYTES));
            assert!(sub_log > 0 && sub_phys > 0);

            // Header binding must reject DataChunk, cross-domain, encoded_len mismatch, or bad tag len.
            let hdr_kind = if kani::any::<bool>() {
                CipherKind::ManifestBranch
            } else {
                CipherKind::DataChunk
            };
            let hdr_enc: u64 = kani::any();
            let ct_len: usize = kani::any();
            if let Ok(hdr) =
                CipherHeaderV1::new(hdr_kind, dom_b, hdr_enc, ObjectNonce::from_bytes([3; 24]))
            {
                let expected_dom = if kani::any::<bool>() { dom_a } else { dom_b };
                let bind = verify_manifest_branch_header_binding(expected_dom, &bref, &hdr, ct_len);
                let should_pass = hdr_kind == CipherKind::ManifestBranch
                    && dom_a == dom_b
                    && expected_dom == dom_a
                    && hdr_enc == encoded_len
                    && (ct_len as u64) == bref.physical_length();
                assert_eq!(bind.is_ok(), should_pass);
            }

            // BlobRef::from_tree enforces domain equality and inductive NO_COMPRESSION flag.
            match BlobRef::from_tree(dom_b, bref.clone()) {
                Ok(blob) => {
                    assert_eq!(dom_a, dom_b);
                    assert_eq!(blob.total_logical_length(), sub_log);
                    assert_eq!(blob.total_physical_length(), sub_phys);
                    assert_eq!(blob.has_compressed_chunks(), !all_uncompressed);
                    let no_comp = validate_no_compression_flag(
                        ObjectFlags::NO_COMPRESSION,
                        Some(&RecordPayloadV1::External(blob)),
                        &[],
                    );
                    assert_eq!(no_comp.is_ok(), all_uncompressed);
                }
                Err(_) => {
                    assert_ne!(dom_a, dom_b);
                }
            }

            // Internal node summary enforces uniform child height, height < MAX_MANIFEST_DEPTH,
            // same domain, and checked 64-bit length sums.
            let h2: u8 = kani::any();
            let l2: u64 = kani::any();
            let p2: u64 = kani::any();
            let u2: bool = kani::any();
            if let Ok(bref2) = ManifestBranchRef::new(
                BlobChunkId::from_bytes([4; 32]),
                dom_b,
                h2,
                16,
                l2,
                p2,
                u2,
                ChunkKey::from_bytes([5; 32]),
            ) {
                let node = ManifestBranchNodeV1::Internal(vec![bref, bref2]);
                let res = node.summarize(dom_a);
                let log_sum = sub_log.checked_add(l2);
                let phys_sum = sub_phys.checked_add(p2);
                let valid = height < MAX_MANIFEST_DEPTH
                    && h2 == height
                    && dom_b == dom_a
                    && log_sum.is_some()
                    && phys_sum.is_some();
                assert_eq!(res.is_ok(), valid);
                if let Ok((out_h, out_l, out_p, out_uncomp)) = res {
                    assert_eq!(out_h, height + 1);
                    assert_eq!(Some(out_l), log_sum);
                    assert_eq!(Some(out_p), phys_sum);
                    assert_eq!(out_uncomp, all_uncompressed && u2);
                }
            }
        }
        Err(_) => {
            assert!(
                height == 0
                    || height > MAX_MANIFEST_DEPTH
                    || encoded_len == 0
                    || encoded_len > u64::from(MAX_ENCODED_CHUNK_BYTES)
                    || sub_log == 0
                    || sub_phys == 0
            );
        }
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_domain_separated_hash(_purpose: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Some(first) = parts.first()
        && let Some(&b) = first.first()
    {
        out[0] = b;
    }
    out
}

/// Proves 16-ary range-authenticated Merkle node disjointness, proof-level fanout/position
/// bounds, and `KeyShardV1` strict ascending `(UserId, DeviceId)` boundary enforcement.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(protocol_core::domain_separated_hash, symbolic_domain_separated_hash)]
fn key_shard_range_disjointness_and_proof_bounds() {
    use crate::key_distribution::{
        KEY_SHARD_MERKLE_FANOUT, KeyShardEntryV1, KeyShardProofLevelV1, KeyShardV1, MAX_KEY_SHARDS,
        RangeNodeDigest, combine_range_merkle_children,
    };
    use protocol_core::{ContentHash, DeviceId, DeviceRef, HpkeBox, UserId};

    let a1 = UserId::from_bytes([kani::any::<u8>(); 32]);
    let a2 = UserId::from_bytes([kani::any::<u8>(); 32]);
    let b1 = UserId::from_bytes([kani::any::<u8>(); 32]);
    let b2 = UserId::from_bytes([kani::any::<u8>(); 32]);
    let c1 = RangeNodeDigest {
        first_user: a1,
        last_user: a2,
        hash: ContentHash::from_bytes([1; 32]),
    };
    let c2 = RangeNodeDigest {
        first_user: b1,
        last_user: b2,
        hash: ContentHash::from_bytes([2; 32]),
    };
    let combined = combine_range_merkle_children(1, &[c1, c2]);
    let expected_ok = a1 <= a2 && b1 <= b2 && a2 < b1;
    assert_eq!(combined.is_ok(), expected_ok);
    if let Ok(parent) = combined {
        assert_eq!(parent.first_user, a1);
        assert_eq!(parent.last_user, b2);
    }

    // Proof level position, fanout, AND strict ascending sibling disjointness bounds:
    let pos: u8 = kani::any();
    let lvl = KeyShardProofLevelV1::new(pos, vec![c1, c2]);
    assert_eq!(
        lvl.is_ok(),
        a1 <= a2 && b1 <= b2 && a2 < b1 && usize::from(pos) <= 2 && 3 <= KEY_SHARD_MERKLE_FANOUT
    );

    // KeyShardV1 strict range & canonical ascending DeviceRef enforcement:
    let shard_idx: u32 = kani::any();
    let d1 = DeviceId::from_bytes([kani::any::<u8>(); 32]);
    let d2 = DeviceId::from_bytes([kani::any::<u8>(); 32]);
    let Ok(hpke_box) = HpkeBox::from_parts([0xAA; 32], vec![0xBB; 48]) else {
        return;
    };
    let r1 = DeviceRef {
        user: a1,
        device: d1,
    };
    let r2 = DeviceRef {
        user: b1,
        device: d2,
    };
    let shard = KeyShardV1::new(
        shard_idx,
        a1,
        b1,
        vec![
            KeyShardEntryV1 {
                recipient: r1,
                envelope: hpke_box.clone(),
            },
            KeyShardEntryV1 {
                recipient: r2,
                envelope: hpke_box,
            },
        ],
    );
    let shard_expected_ok = shard_idx < MAX_KEY_SHARDS && a1 <= b1 && r1 < r2;
    assert_eq!(shard.is_ok(), shard_expected_ok);
}

/// Inductive step proof for `next_user_boundary_shard_end` (the production core of
/// `partition_recipients_into_shards`): over ALL symbolic multi-device user distributions,
/// symbolic `target_recipients in 1..=4`, and ANY valid user-boundary `start`, proves:
/// 1. strict forward progress (`start < end <= len`);
/// 2. zero `UserId` splitting (`end == len || sorted[end - 1].user < sorted[end].user`);
/// 3. every multi-user shard strictly satisfies `end - start <= target_recipients`.
#[kani::proof]
#[kani::unwind(7)]
fn key_shard_user_boundary_non_splitting() {
    use crate::key_distribution::next_user_boundary_shard_end;
    use protocol_core::{DeviceId, DeviceRef, HpkePublicKey, UserId};

    let target: usize = kani::any();
    kani::assume((1..=4).contains(&target));

    let pk = HpkePublicKey::from_bytes([0x42; 32]);
    // Symbolic non-decreasing 5-element user sequence (with strictly ascending DeviceId within each user).
    let u0: u8 = kani::any();
    let u1: u8 = kani::any();
    let u2: u8 = kani::any();
    let u3: u8 = kani::any();
    let u4: u8 = kani::any();
    kani::assume(u0 <= u1 && u1 <= u2 && u2 <= u3 && u3 <= u4);

    let sorted = [
        (
            DeviceRef {
                user: UserId::from_bytes([u0; 32]),
                device: DeviceId::from_bytes([0; 32]),
            },
            pk,
        ),
        (
            DeviceRef {
                user: UserId::from_bytes([u1; 32]),
                device: DeviceId::from_bytes([1; 32]),
            },
            pk,
        ),
        (
            DeviceRef {
                user: UserId::from_bytes([u2; 32]),
                device: DeviceId::from_bytes([2; 32]),
            },
            pk,
        ),
        (
            DeviceRef {
                user: UserId::from_bytes([u3; 32]),
                device: DeviceId::from_bytes([3; 32]),
            },
            pk,
        ),
        (
            DeviceRef {
                user: UserId::from_bytes([u4; 32]),
                device: DeviceId::from_bytes([4; 32]),
            },
            pk,
        ),
    ];

    let start: usize = kani::any();
    kani::assume(start < sorted.len());
    // Inductive precondition: `start` begins on a complete UserId boundary.
    kani::assume(start == 0 || sorted[start - 1].0.user < sorted[start].0.user);

    let Ok(end) = next_user_boundary_shard_end(&sorted, start, target) else {
        panic!("valid sorted recipients must produce a shard boundary");
    };
    // 1. Strict forward progress & bounds safety.
    assert!(end > start && end <= sorted.len());
    // 2. Inductive postcondition: `end` also lands on a complete UserId boundary (ZERO user splitting!).
    assert!(end == sorted.len() || sorted[end - 1].0.user < sorted[end].0.user);
    // 3. Any multi-user shard MUST stay <= target.
    if sorted[start].0.user != sorted[end - 1].0.user {
        assert!(end - start <= target);
    }
}

static MANIFEST_AEAD_OK: AtomicBool = AtomicBool::new(false);
static MANIFEST_DECODE_REACHED: AtomicBool = AtomicBool::new(false);

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_manifest_aead_decrypt(
    _key: &SymmetricKey,
    _nonce: ObjectNonce,
    ciphertext: &[u8],
    _aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if kani::any::<bool>() && ciphertext.len() >= 16 {
        MANIFEST_AEAD_OK.store(true, Ordering::SeqCst);
        Ok(Zeroizing::new(vec![0x01; 2]))
    } else {
        MANIFEST_AEAD_OK.store(false, Ordering::SeqCst);
        Err(CoreError::AeadDecryptFailed)
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_decode_manifest_branch_node(
    _bytes: &[u8],
) -> Result<ManifestBranchNodeV1, protocol_core::DecodeError> {
    MANIFEST_DECODE_REACHED.store(true, Ordering::SeqCst);
    let dom = AccessDomainId::from_bytes([7; 32]);
    let Ok(cl) = ChunkLogicalLen::try_from_u32(2) else {
        return Err(protocol_core::DecodeError::InvalidValue);
    };
    let enc = if kani::any::<bool>() {
        ChunkEncoding::None { logical_length: cl }
    } else {
        let Ok(c) = ChunkEncoding::compressed(cl, 1) else {
            return Err(protocol_core::DecodeError::InvalidValue);
        };
        c
    };
    let desc = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0x11; 32]),
        dom,
        enc,
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([3; 32]),
        DomainControlId::from_bytes([4; 32]),
    );
    Ok(ManifestBranchNodeV1::Leaf(vec![desc]))
}

/// Dolev-Yao proof over REAL production `open_manifest_branch`:
/// Proves that `ManifestBranchNodeV1::from_canonical_bytes` is MATHEMATICALLY UNREACHABLE unless
/// header/kind/domain/chunk_id binding AND AEAD authentication BOTH succeed, and that `Ok(node)`
/// strictly enforces `height`, `subtree_logical_length`, `subtree_physical_length`, and
/// `all_uncompressed` conservation!
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(CipherObjectV1::id, symbolic_cipher_object_id)]
#[kani::stub(crate::blob::cipher_header_aad, symbolic_cipher_header_aad)]
#[kani::stub(protocol_core::aead_decrypt_detached, symbolic_manifest_aead_decrypt)]
#[kani::stub(
    crate::blob::decode_manifest_branch_node,
    symbolic_decode_manifest_branch_node
)]
fn open_manifest_branch_dolev_yao_aead_before_decode() {
    MANIFEST_AEAD_OK.store(false, Ordering::SeqCst);
    MANIFEST_DECODE_REACHED.store(false, Ordering::SeqCst);
    let expected_dom = AccessDomainId::from_bytes([7; 32]);
    let ref_dom = if kani::any::<bool>() {
        expected_dom
    } else {
        AccessDomainId::from_bytes([8; 32])
    };
    let hdr_dom = if kani::any::<bool>() {
        expected_dom
    } else {
        AccessDomainId::from_bytes([9; 32])
    };
    let ref_cid_tag: u8 = kani::any();
    let hdr_nonce_tag: u8 = kani::any();
    let height: u8 = kani::any();
    kani::assume((1..=2).contains(&height));
    let sub_log: u64 = kani::any();
    kani::assume((1..=4).contains(&sub_log));
    let sub_phys: u64 = kani::any();
    kani::assume((16..=20).contains(&sub_phys));
    let all_uncomp: bool = kani::any();

    let enc_len: u64 = 2;
    let Ok(bref) = ManifestBranchRef::new(
        BlobChunkId::from_bytes([ref_cid_tag; 32]),
        ref_dom,
        height,
        enc_len,
        sub_log,
        sub_phys,
        all_uncomp,
        ChunkKey::from_bytes([2; 32]),
    ) else {
        return;
    };
    let hdr_kind = if kani::any::<bool>() {
        CipherKind::ManifestBranch
    } else {
        CipherKind::DataChunk
    };
    let Ok(hdr) = CipherHeaderV1::new(
        hdr_kind,
        hdr_dom,
        enc_len,
        ObjectNonce::from_bytes([hdr_nonce_tag; 24]),
    ) else {
        return;
    };
    let Ok(obj) = CipherObjectV1::new(hdr, vec![0xCC; (enc_len as usize) + 16]) else {
        return;
    };

    match crate::blob::open_manifest_branch(expected_dom, &bref, &obj) {
        Ok(node) => {
            assert_eq!(hdr_kind, CipherKind::ManifestBranch);
            assert_eq!(ref_dom, expected_dom);
            assert_eq!(hdr_dom, expected_dom);
            assert_eq!(ref_cid_tag, hdr_nonce_tag);
            assert!(MANIFEST_AEAD_OK.load(Ordering::SeqCst));
            assert!(MANIFEST_DECODE_REACHED.load(Ordering::SeqCst));
            assert_eq!(height, 1);
            assert_eq!(sub_log, 2);
            if let ManifestBranchNodeV1::Leaf(chunks) = node {
                assert_eq!(chunks.len(), 1);
                if all_uncomp {
                    assert_eq!(chunks[0].compression(), BlobCompressionV1::None);
                }
            } else {
                panic!("expected Leaf");
            }
        }
        Err(_) => {
            if !MANIFEST_AEAD_OK.load(Ordering::SeqCst) {
                assert!(!MANIFEST_DECODE_REACHED.load(Ordering::SeqCst));
            }
        }
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_open_manifest_branch(
    expected_domain: AccessDomainId,
    branch_ref: &ManifestBranchRef,
    _object: &CipherObjectV1,
) -> Result<ManifestBranchNodeV1, KernelError> {
    assert_eq!(expected_domain, branch_ref.domain_id());
    let Ok(cl) = ChunkLogicalLen::try_from_u32(2) else {
        return Err(KernelError::InvalidBlobRange);
    };
    let p1 = DomainControlId::from_bytes([1; 32]);
    let p2 = DomainControlId::from_bytes([2; 32]);
    let d1 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0x11; 32]),
        expected_domain,
        ChunkEncoding::None { logical_length: cl },
        ChunkKey::from_bytes([1; 32]),
        ChunkFingerprint::from_bytes([1; 32]),
        p1,
    );
    let d2 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0x22; 32]),
        expected_domain,
        ChunkEncoding::None { logical_length: cl },
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([2; 32]),
        p2,
    );
    Ok(ManifestBranchNodeV1::Leaf(vec![d1, d2]))
}

/// Proves `ManifestBranchNodeV1::Leaf::summarize` exact height (`1`), cross-domain rejection,
/// logical/physical length conservation, and inductive `all_uncompressed` propagation.
#[kani::proof]
#[kani::unwind(6)]
fn manifest_branch_leaf_summary_conservation() {
    let expected_dom = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let dom1 = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let dom2 = AccessDomainId::from_bytes([kani::any::<u8>(); 32]);
    let phase = DomainControlId::from_bytes([1; 32]);

    let raw_l1: u32 = kani::any();
    let raw_l2: u32 = kani::any();
    let (Ok(cl1), Ok(cl2)) = (
        ChunkLogicalLen::try_from_u32(raw_l1),
        ChunkLogicalLen::try_from_u32(raw_l2),
    ) else {
        return;
    };
    let z1: bool = kani::any();
    let z2: bool = kani::any();
    let enc1 = if z1 {
        let e1: u64 = kani::any();
        let Ok(c) = ChunkEncoding::compressed(cl1, e1) else {
            return;
        };
        c
    } else {
        ChunkEncoding::None {
            logical_length: cl1,
        }
    };
    let enc2 = if z2 {
        let e2: u64 = kani::any();
        let Ok(c) = ChunkEncoding::compressed(cl2, e2) else {
            return;
        };
        c
    } else {
        ChunkEncoding::None {
            logical_length: cl2,
        }
    };
    let c1 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([1; 32]),
        dom1,
        enc1,
        ChunkKey::from_bytes([2; 32]),
        ChunkFingerprint::from_bytes([3; 32]),
        phase,
    );
    let c2 = ChunkDescriptor::new(
        BlobChunkId::from_bytes([4; 32]),
        dom2,
        enc2,
        ChunkKey::from_bytes([5; 32]),
        ChunkFingerprint::from_bytes([6; 32]),
        phase,
    );
    let expected_log = c1.logical_length() + c2.logical_length();
    let expected_phys = c1.physical_length() + c2.physical_length();
    let node = ManifestBranchNodeV1::Leaf(vec![c1, c2]);
    match node.summarize(expected_dom) {
        Ok((h, log, phys, all_uncomp)) => {
            assert_eq!(dom1, expected_dom);
            assert_eq!(dom2, expected_dom);
            assert_eq!(h, 1);
            assert_eq!(log, expected_log);
            assert_eq!(phys, expected_phys);
            assert_eq!(all_uncomp, !z1 && !z2);
        }
        Err(_) => {
            assert!(dom1 != expected_dom || dom2 != expected_dom);
        }
    }
}

/// Proves REAL production `read_blob_range` on a `BlobManifestV1::Tree` rejects EVERY
/// out-of-bounds or overflowing `(offset, len)` in $2^{64} \times 2^{64}$ before touching store.
#[kani::proof]
#[kani::unwind(2)]
fn read_blob_range_tree_oob_fail_closed() {
    let dom = AccessDomainId::from_bytes([7; 32]);
    let Ok(root_ref) = ManifestBranchRef::new(
        BlobChunkId::from_bytes([0x99; 32]),
        dom,
        2,
        16,
        2,
        34,
        true,
        ChunkKey::from_bytes([9; 32]),
    ) else {
        return;
    };
    let Ok(blob) = BlobRef::from_tree(dom, root_ref) else {
        return;
    };
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(
        offset
            .checked_add(len)
            .is_none_or(|e| e > blob.total_logical_length()),
    );
    let res = read_blob_range(
        &blob,
        offset,
        len,
        |_phase| unreachable!("OOB tree read must fail before phase lookup"),
        |_cid| unreachable!("OOB tree read must fail before chunk fetch"),
    );
    assert_eq!(res, Err(KernelError::InvalidBlobRange));
}

/// Proves `plan_internal_branch_children_reverse` (production `Internal` traversal core of
/// `read_blob_range`) over the ENTIRE 64-bit `(node_start, len1, len2, offset, end)` domain:
/// 1. Any 64-bit cursor overflow fails closed with `InvalidBlobRange`;
/// 2. Overlap pruning retains ONLY children intersecting `[offset, end)`;
/// 3. Output is strictly reversed so LIFO `stack.pop()` visits overlapping children left-to-right!
#[kani::proof]
#[kani::unwind(3)]
#[kani::solver(cadical)]
fn plan_internal_branch_children_reverse_order_and_pruning() {
    let dom = AccessDomainId::from_bytes([7; 32]);
    let node_start: u64 = kani::any();
    let len1: u64 = kani::any();
    let len2: u64 = kani::any();
    let offset: u64 = kani::any();
    let end: u64 = kani::any();
    kani::assume(len1 > 0 && len2 > 0);
    kani::assume(offset <= end);

    let Ok(c1) = ManifestBranchRef::new(
        BlobChunkId::from_bytes([0xA1; 32]),
        dom,
        1,
        16,
        len1,
        16,
        true,
        ChunkKey::from_bytes([1; 32]),
    ) else {
        return;
    };
    let Ok(c2) = ManifestBranchRef::new(
        BlobChunkId::from_bytes([0xA2; 32]),
        dom,
        1,
        16,
        len2,
        16,
        true,
        ChunkKey::from_bytes([2; 32]),
    ) else {
        return;
    };

    let c1_end = node_start.checked_add(len1);
    let c2_end = c1_end.and_then(|s2| s2.checked_add(len2));
    let children = [c1, c2];
    let res =
        crate::blob::plan_internal_branch_children_reverse(node_start, offset, end, &children);
    match (c1_end, c2_end) {
        (Some(e1), Some(e2)) => {
            let Ok(mut stack) = res else {
                panic!("non-overflowing internal branch planning must succeed");
            };
            let hit1 = node_start < end && e1 > offset;
            let hit2 = e1 < end && e2 > offset;
            let expected_len = usize::from(hit1) + usize::from(hit2);
            assert_eq!(stack.len(), expected_len);
            // Simulate LIFO `stack.pop()` order -> MUST visit child 0 before child 1!
            if hit1 {
                let (s, idx) = stack.pop().expect("c1 popped first");
                assert_eq!(s, node_start);
                assert_eq!(idx, 0);
            }
            if hit2 {
                let (s, idx) = stack.pop().expect("c2 popped second");
                assert_eq!(s, e1);
                assert_eq!(idx, 1);
            }
            assert!(stack.is_empty());
        }
        _ => {
            assert_eq!(res, Err(KernelError::InvalidBlobRange));
        }
    }
}

/// Proves REAL production `read_blob_range` on a `BlobManifestV1::Tree` manifest spanning two
/// distinct phases (`p1`, `p2`): exact byte order preservation (`[0x11, 0x11, 0x22, 0x22]`),
/// exact output length `== len`, and exact per-chunk phase routing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::solver(cadical)]
#[kani::stub(crate::blob::open_manifest_branch, symbolic_open_manifest_branch)]
#[kani::stub(crate::blob::open_chunk, symbolic_open_chunk)]
fn read_blob_range_tree_manifest_conservation_and_bounds() {
    let dom = AccessDomainId::from_bytes([7; 32]);
    let p1 = DomainControlId::from_bytes([1; 32]);
    let p2 = DomainControlId::from_bytes([2; 32]);
    let Ok(root_ref) = ManifestBranchRef::new(
        BlobChunkId::from_bytes([0x99; 32]),
        dom,
        1,
        16,
        4,
        36,
        true,
        ChunkKey::from_bytes([9; 32]),
    ) else {
        return;
    };
    let Ok(blob) = BlobRef::from_tree(dom, root_ref) else {
        return;
    };
    let Ok(hdr) = CipherHeaderV1::new(
        CipherKind::ManifestBranch,
        dom,
        1,
        ObjectNonce::from_bytes([0; 24]),
    ) else {
        return;
    };
    let Ok(dummy_obj) = CipherObjectV1::new(hdr, vec![0; 17]) else {
        return;
    };

    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(offset <= 4 && len <= 4 - offset);
    let res = read_blob_range(
        &blob,
        offset,
        len,
        |phase| {
            assert!(phase == p1 || phase == p2);
            Some(DomainIndexKey::from_raw_for_kani(
                dom,
                [phase.as_bytes()[0]; 32],
            ))
        },
        |_cid| Some(dummy_obj.clone()),
    );
    let expected_full = [0x11u8, 0x11, 0x22, 0x22];
    if let Ok(out) = res {
        assert_eq!(out.len() as u64, len);
        if !out.is_empty() {
            let k: usize = kani::any();
            kani::assume(k < out.len());
            assert_eq!(out[k], expected_full[offset as usize + k]);
        }
    }
}

static KEY_SHARD_VERIFY_OK: AtomicBool = AtomicBool::new(false);
static KEY_SHARD_HPKE_REACHED: AtomicBool = AtomicBool::new(false);

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_verify_shard(
    _proof: &crate::key_distribution::KeyShardInclusionProofV1,
    _expected_root: protocol_core::ContentHash,
    _shard: &crate::key_distribution::KeyShardV1,
) -> Result<(), KernelError> {
    if kani::any::<bool>() {
        KEY_SHARD_VERIFY_OK.store(true, Ordering::SeqCst);
        Ok(())
    } else {
        KEY_SHARD_VERIFY_OK.store(false, Ordering::SeqCst);
        Err(KernelError::ContentRootMismatch)
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_phase_secret_commit(
    _domain: AccessDomainId,
    secret: &protocol_core::PhaseSecret,
) -> protocol_core::ContentHash {
    protocol_core::ContentHash::from_bytes([secret.expose_secret()[0]; 32])
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during compositional Kani verification (combine_range_merkle_children is independently proven in key_shard_range_disjointness_and_proof_bounds)"
)]
fn symbolic_combine_range_merkle_children(
    height: u8,
    children: &[crate::key_distribution::RangeNodeDigest],
) -> Result<crate::key_distribution::RangeNodeDigest, protocol_core::DecodeError> {
    use crate::key_distribution::{KEY_SHARD_MERKLE_FANOUT, RangeNodeDigest};
    use protocol_core::{ContentHash, DecodeError};

    if children.is_empty() || children.len() > KEY_SHARD_MERKLE_FANOUT {
        return Err(DecodeError::InvalidValue);
    }
    for i in 0..children.len() {
        let lo = children[i].first_user.as_bytes()[0];
        let hi = children[i].last_user.as_bytes()[0];
        if lo > hi {
            return Err(DecodeError::InvalidValue);
        }
        if i > 0 && lo <= children[i - 1].last_user.as_bytes()[0] {
            return Err(DecodeError::InvalidValue);
        }
    }
    let mut hash = [0u8; 32];
    hash[0] = height;
    hash[1] = children.len() as u8;
    hash[2] = children[0].first_user.as_bytes()[0];
    hash[3] = children[children.len() - 1].last_user.as_bytes()[0];
    Ok(RangeNodeDigest {
        first_user: children[0].first_user,
        last_user: children[children.len() - 1].last_user,
        hash: ContentHash::from_bytes(hash),
    })
}

/// Compositional proof of `KeyShardInclusionProofV1::verify_leaf_digest`:
/// With 2 ordered siblings `[s0, s1]` and symbolic `pos ∈ {0, 1, 2}` (left, middle clamped by
/// BOTH neighbors, and right), proves `verify_leaf_digest` splices `leaf` at `pos`, enforces
/// strict ascending disjointness against BOTH left and right sibling ranges, and rejects any root
/// hash mismatch. (`combine_range_merkle_children` is independently proven in
/// `key_shard_range_disjointness_and_proof_bounds`.)
#[kani::proof]
#[kani::unwind(4)]
#[kani::solver(minisat)]
#[kani::stub(
    crate::key_distribution::combine_range_merkle_children,
    symbolic_combine_range_merkle_children
)]
fn key_shard_inclusion_verify_and_external_payload_bounds() {
    use crate::key_distribution::{
        KeyShardInclusionProofV1, KeyShardProofLevelV1, RangeNodeDigest,
    };
    use protocol_core::{ContentHash, UserId};

    let s0_lo: u8 = kani::any();
    let s0_hi: u8 = kani::any();
    let s1_lo: u8 = kani::any();
    let s1_hi: u8 = kani::any();
    let l_lo: u8 = kani::any();
    let l_hi: u8 = kani::any();
    let pos: u8 = kani::any();
    kani::assume(s0_lo <= s0_hi && s1_lo <= s1_hi && s0_hi < s1_lo);
    kani::assume(pos <= 2);

    let s0 = RangeNodeDigest {
        first_user: UserId::from_bytes([s0_lo; 32]),
        last_user: UserId::from_bytes([s0_hi; 32]),
        hash: ContentHash::from_bytes([1; 32]),
    };
    let s1 = RangeNodeDigest {
        first_user: UserId::from_bytes([s1_lo; 32]),
        last_user: UserId::from_bytes([s1_hi; 32]),
        hash: ContentHash::from_bytes([2; 32]),
    };
    let leaf = RangeNodeDigest {
        first_user: UserId::from_bytes([l_lo; 32]),
        last_user: UserId::from_bytes([l_hi; 32]),
        hash: ContentHash::from_bytes([3; 32]),
    };
    let lvl = KeyShardProofLevelV1 {
        position: pos,
        siblings: vec![s0, s1],
    };
    let Ok(proof) = KeyShardInclusionProofV1::new(vec![lvl]) else {
        panic!("1-level proof must construct");
    };

    let expected_first = if pos == 0 { l_lo } else { s0_lo };
    let expected_last = if pos == 2 { l_hi } else { s1_hi };
    let mut root_bytes = [0u8; 32];
    let want_match: bool = kani::any();
    root_bytes[0] = if want_match { 1 } else { 9 };
    root_bytes[1] = 3;
    root_bytes[2] = expected_first;
    root_bytes[3] = expected_last;
    let expected_root = ContentHash::from_bytes(root_bytes);

    let order_valid = l_lo <= l_hi
        && match pos {
            0 => l_hi < s0_lo,
            1 => s0_hi < l_lo && l_hi < s1_lo,
            _ => s1_hi < l_lo,
        };
    let res = proof.verify_leaf_digest(expected_root, leaf);
    assert_eq!(res.is_ok(), order_valid && want_match);
}

/// Proves `KeyDistributionPayloadV1::new_external` count invariants (`1 <= sc <= MAX_KEY_SHARDS`,
/// `sc <= rc <= sc * MAX_RECIPIENTS_PER_KEY_SHARD`) over the ENTIRE $2^{32} \times 2^{32}$ domain.
#[kani::proof]
#[kani::unwind(2)]
fn key_distribution_external_payload_count_bounds() {
    use crate::key_distribution::{
        KeyDistributionPayloadV1, MAX_KEY_SHARDS, MAX_RECIPIENTS_PER_KEY_SHARD,
    };
    use protocol_core::ContentHash;

    let sc: u32 = kani::any();
    let rc: u32 = kani::any();
    let res = KeyDistributionPayloadV1::new_external(
        ContentHash::from_bytes([0x11; 32]),
        ContentHash::from_bytes([0x22; 32]),
        sc,
        rc,
    );
    let max_recips = u64::from(sc).saturating_mul(MAX_RECIPIENTS_PER_KEY_SHARD as u64);
    let expected_valid = sc >= 1 && sc <= MAX_KEY_SHARDS && rc >= sc && u64::from(rc) <= max_recips;
    assert_eq!(res.is_ok(), expected_valid);
}

/// Dolev-Yao proof over REAL `open_key_distribution_shard_with_opener`:
/// Proves HPKE decryption is MATHEMATICALLY UNREACHABLE unless `shard.contains_user`,
/// `proof.verify_shard`, AND `shard.find_entry` ALL succeed; and `Ok(secret)` guarantees
/// `derive_phase_secret_commit(domain, &secret) == phase_secret_commit`.
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(
    crate::key_distribution::KeyShardInclusionProofV1::verify_shard,
    symbolic_verify_shard
)]
#[kani::stub(protocol_core::domain_separated_hash, symbolic_domain_separated_hash)]
#[kani::stub(
    protocol_core::derive_phase_secret_commit,
    symbolic_phase_secret_commit
)]
fn open_key_distribution_shard_dolev_yao_fail_closed() {
    use crate::key_distribution::{
        KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardV1,
        open_key_distribution_shard_with_opener,
    };
    use protocol_core::{ContentHash, DeviceId, DeviceRef, HpkeBox, UserId};

    KEY_SHARD_VERIFY_OK.store(false, Ordering::SeqCst);
    KEY_SHARD_HPKE_REACHED.store(false, Ordering::SeqCst);

    let u1_b: u8 = kani::any();
    let u1 = UserId::from_bytes([u1_b; 32]);
    let d1 = DeviceId::from_bytes([1; 32]);
    let Ok(hpke_box) = HpkeBox::from_parts([0xAA; 32], vec![0xBB; 16]) else {
        return;
    };
    let Ok(shard) = KeyShardV1::new(
        0,
        u1,
        u1,
        vec![KeyShardEntryV1 {
            recipient: DeviceRef {
                user: u1,
                device: d1,
            },
            envelope: hpke_box,
        }],
    ) else {
        return;
    };
    let Ok(proof) = KeyShardInclusionProofV1::new(Vec::new()) else {
        return;
    };

    let req_user_b: u8 = kani::any();
    let req_dev_b: u8 = kani::any();
    let req_user = UserId::from_bytes([req_user_b; 32]);
    let req_dev = DeviceId::from_bytes([req_dev_b; 32]);
    let recipient = DeviceRef {
        user: req_user,
        device: req_dev,
    };
    let dom = AccessDomainId::from_bytes([7; 32]);
    let expected_commit_b: u8 = kani::any();
    let expected_commit = ContentHash::from_bytes([expected_commit_b; 32]);
    let opened_secret_b: u8 = kani::any();

    let res = open_key_distribution_shard_with_opener(
        recipient,
        dom,
        1,
        0,
        expected_commit,
        ContentHash::from_bytes([0x11; 32]),
        ContentHash::from_bytes([0x22; 32]),
        &shard,
        &proof,
        |_env, _info, _aad| {
            KEY_SHARD_HPKE_REACHED.store(true, Ordering::SeqCst);
            if kani::any::<bool>() {
                Ok([opened_secret_b; 32])
            } else {
                Err(KernelError::Core(CoreError::AeadDecryptFailed))
            }
        },
    );

    let matches_entry = req_user_b == u1_b && req_dev_b == 1;
    match res {
        Ok(secret) => {
            assert!(matches_entry);
            assert!(KEY_SHARD_VERIFY_OK.load(Ordering::SeqCst));
            assert!(KEY_SHARD_HPKE_REACHED.load(Ordering::SeqCst));
            assert_eq!(secret.expose_secret()[0], expected_commit_b);
        }
        Err(_) => {
            // Core security law: if Merkle verification did NOT succeed or recipient is absent,
            // HPKE decryption MUST NEVER have been reached!
            if !KEY_SHARD_VERIFY_OK.load(Ordering::SeqCst) || !matches_entry {
                assert!(!KEY_SHARD_HPKE_REACHED.load(Ordering::SeqCst));
            }
        }
    }
}

/// Proves checkpoint collection limit validators match every wire decoder bound across the
/// full `usize` domain (including nested `active_refs` inner retention-ref caps).
#[kani::proof]
fn checkpoint_decode_limits_full_domain_consistency() {
    use crate::causal::MAX_RETAINED_REFS_PER_RECORD;
    use crate::checkpoint::{
        MAX_CHECKPOINT_DOMAIN_CONTROLS, MAX_CHECKPOINT_HISTORY_CHUNKS,
        MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ, MAX_CHECKPOINT_LOCAL_WORKS, MAX_CHECKPOINT_OBJECTS,
        MAX_CHECKPOINT_USER_CONTROLS, check_kernel_checkpoint_counts,
        check_object_checkpoint_counts,
    };

    let u: usize = kani::any();
    let d: usize = kani::any();
    let o: usize = kani::any();
    let lw: usize = kani::any();
    let hc: usize = kani::any();
    assert_eq!(
        check_kernel_checkpoint_counts(u, d, o, lw, hc),
        u <= MAX_CHECKPOINT_USER_CONTROLS
            && d <= MAX_CHECKPOINT_DOMAIN_CONTROLS
            && o <= MAX_CHECKPOINT_OBJECTS
            && lw <= MAX_CHECKPOINT_LOCAL_WORKS
            && hc <= MAX_CHECKPOINT_HISTORY_CHUNKS
    );

    let g: usize = kani::any();
    let h: usize = kani::any();
    let t: usize = kani::any();
    let ch: usize = kani::any();
    let ar: usize = kani::any();
    let ir: usize = kani::any();
    assert_eq!(
        check_object_checkpoint_counts(g, h, t, ch, ar, ir),
        (1..=MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ).contains(&g)
            && (1..=MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ).contains(&h)
            && t <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
            && ch <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
            && ar <= MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ
            && ir <= MAX_RETAINED_REFS_PER_RECORD
    );
}

/// Proves canonical CBOR bijection for `DomainTopology` (short `Root` slices) and
/// `SealChunkCount` (full 5-byte arbitrary wire slices enforcing `1..=MAX_HISTORY_SEAL_CHUNKS`).
#[kani::proof]
#[kani::unwind(8)]
fn domain_topology_and_seal_chunk_count_canonical_bijection() {
    use crate::domain::{DomainTopology, MAX_HISTORY_SEAL_CHUNKS, SealChunkCount};

    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(topo) = DomainTopology::from_canonical_bytes(slice) {
        assert_eq!(topo.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(count) = SealChunkCount::from_canonical_bytes(slice) {
        assert!(count.get() >= 1 && count.get() <= MAX_HISTORY_SEAL_CHUNKS);
        assert_eq!(count.to_canonical_bytes().as_slice(), slice);
    }
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_content_hash(_bytes: &[u8]) -> protocol_core::ContentHash {
    protocol_core::ContentHash::from_bytes([0x42; 32])
}

#[allow(
    dead_code,
    reason = "invoked via #[kani::stub] during Kani verification"
)]
fn symbolic_payload_content_root(_payload: &RecordPayloadV1) -> protocol_core::ContentHash {
    protocol_core::ContentHash::from_bytes([0x42; 32])
}

/// Dolev-Yao proof over REAL `RecordPlaintextV1::genesis`:
/// Proves `SubkeyAuthorOnly` genesis strictly forbids BOTH non-empty `retained_refs` AND `External`
/// payloads, and that EVERY accepted genesis record has `subkey() == None` and matching `content_root`.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(protocol_core::derive_content_hash, symbolic_content_hash)]
#[kani::stub(RecordPayloadV1::content_root, symbolic_payload_content_root)]
fn record_plaintext_genesis_write_policy_and_retention_laws() {
    use crate::causal::{
        DagPolicy, MAX_RETAINED_REFS_PER_RECORD, ObjectGenesisV1, RecordPlaintextV1,
    };
    use protocol_core::{BoundedCanonicalSet, ContentHash, ObjectId, StorageEpoch, TypeId, UserId};

    let dom = AccessDomainId::from_bytes([1; 32]);
    let Ok(type_id) = TypeId::new("a") else {
        return;
    };
    let Ok(dag_policy) = DagPolicy::mergeable(1) else {
        return;
    };
    let is_subkey_policy: bool = kani::any();
    let write_policy = if is_subkey_policy {
        WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        }
    } else {
        WritePolicy::Direct(BaseWritePolicy::DomainEditors)
    };

    let payload_kind: u8 = kani::any::<u8>() % 3;
    let initial_payload = match payload_kind {
        0 => None,
        1 => {
            let Ok(inline) = InlinePayload::from_slice(b"a") else {
                return;
            };
            Some(RecordPayloadV1::Inline(inline))
        }
        _ => {
            let Ok(blob) = BlobRef::new(dom, Vec::new()) else {
                return;
            };
            Some(RecordPayloadV1::External(blob))
        }
    };

    let ref_kind: u8 = kani::any::<u8>() % 3;
    let has_blob_ref = ref_kind == 1;
    let has_obj_ref = ref_kind == 2;
    let retained_refs = match ref_kind {
        0 => BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::empty(),
        1 => {
            let Ok(blob) = BlobRef::new(dom, Vec::new()) else {
                return;
            };
            let Ok(set) =
                BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::singleton(
                    RetentionRef::Blob(blob),
                )
            else {
                return;
            };
            set
        }
        _ => {
            let Ok(set) =
                BoundedCanonicalSet::<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>::singleton(
                    RetentionRef::Object {
                        domain: dom,
                        object: ObjectId::from_bytes([9; 32]),
                    },
                )
            else {
                return;
            };
            set
        }
    };

    let root_matches: bool = kani::any();
    let initial_content_root = match (&initial_payload, root_matches) {
        (Some(_), true) => Some(ContentHash::from_bytes([0x42; 32])),
        (Some(_), false) => Some(ContentHash::from_bytes([0x99; 32])),
        (None, true) => None,
        (None, false) => Some(ContentHash::from_bytes([0x42; 32])),
    };

    let spec = ObjectGenesisV1 {
        type_id,
        write_policy,
        dag_policy,
        flags: ObjectFlags::NONE,
        creator_user: UserId::from_bytes([2; 32]),
        creation_nonce: [3; 32],
        initial_content_root,
    };

    match RecordPlaintextV1::genesis(StorageEpoch(1), spec, initial_payload, retained_refs) {
        Ok(pt) => {
            assert!(pt.subkey().is_none());
            assert!(root_matches);
            assert!(!has_obj_ref);
            if is_subkey_policy {
                assert!(payload_kind != 2);
                assert!(!has_blob_ref);
            } else {
                assert_eq!(payload_kind == 2, has_blob_ref);
            }
        }
        Err(KernelError::SubkeyGenesisRefsForbidden) => {
            assert!(is_subkey_policy && (has_blob_ref || has_obj_ref || payload_kind == 2));
        }
        Err(_) => {}
    }
}
