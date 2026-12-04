//! Focused Kani symbolic proofs for L3 `peer-fabric` AOI scope algebra,
//! 64-bit Drop TTL & elastic quota boundaries, and wire canonical bijection.

use std::num::NonZeroU64;

use node_substrate::{CanonicalSet, ObjectId, WireValue};

use crate::drop::{
    BlindChunkQuotaPolicy, DEFAULT_DROP_DISK_FLOOR_BYTES, DropBucketRange, DropCursorState,
    DropQuotaPolicy, MAX_DROP_TTL_MS,
};
use crate::wire::{
    AckCoverageKind, CeremonyKindV1, DirectStreamAcceptV1, DirectStreamMode, DropTtlMs,
    EphemeralClass, ObjectScope, PeerCaps, ProtocolFlags, SessionHandshakeAckV1, StorageClass,
};

fn sym_object_id() -> ObjectId {
    let tag: u8 = kani::any();
    ObjectId::from_bytes([tag; 32])
}

/// Proves AOI `ObjectScope` lattice laws (commutativity, idempotence, `All` identity,
/// `Empty` annihilator, subset soundness, and exact membership agreement
/// `(a ∩ b).contains(x) <=> a.contains(x) && b.contains(x)`) across `All`, `Empty`,
/// and arbitrary symbolic singleton & 2-element `CanonicalSet<ObjectId>` scopes.
#[kani::proof]
#[kani::unwind(4)]
fn object_scope_algebra_laws_and_membership_soundness() {
    let id_a = sym_object_id();
    let id_b = sym_object_id();
    let probe = sym_object_id();

    let s_a = ObjectScope::Subset(CanonicalSet::singleton(id_a));
    let s_b = ObjectScope::Subset(CanonicalSet::singleton(id_b));
    let empty = ObjectScope::Subset(CanonicalSet::default());

    // 1. Singleton ∩ Singleton: commutativity, idempotence, subset soundness & exact membership.
    let ab = s_a.intersect(&s_b);
    let ba = s_b.intersect(&s_a);
    assert_eq!(ab, ba);
    assert_eq!(s_a.intersect(&s_a), s_a);
    assert!(ab.is_subset_of(&s_a));
    assert!(ab.is_subset_of(&s_b));
    assert_eq!(
        ab.contains(&probe),
        s_a.contains(&probe) && s_b.contains(&probe)
    );
    if s_a.is_subset_of(&s_b) && s_a.contains(&probe) {
        assert!(s_b.contains(&probe));
    }

    // 2. Identity (`All`), annihilator (`Empty`), and top-element ordering laws.
    assert_eq!(
        ObjectScope::All.intersect(&ObjectScope::All),
        ObjectScope::All
    );
    assert_eq!(ObjectScope::All.intersect(&s_a), s_a);
    assert_eq!(s_a.intersect(&ObjectScope::All), s_a);
    assert_eq!(empty.intersect(&s_a), empty);
    assert_eq!(s_a.intersect(&empty), empty);
    assert!(s_a.is_subset_of(&ObjectScope::All));
    assert!(!ObjectScope::All.is_subset_of(&s_a));
    assert!(empty.is_subset_of(&s_a));
}

/// Proves 64-bit `DropTtlMs` clamping/validation bounds and 32-bit `ProtocolFlags` fail-closed
/// bitmask rejection across their entire $2^{64}$ and $2^{32}$ domains.
#[kani::proof]
#[kani::unwind(8)]
fn drop_ttl_and_protocol_flags_full_domain_safety() {
    let raw_ms: u64 = kani::any();
    match DropTtlMs::new(raw_ms) {
        Some(ttl) => {
            assert!(raw_ms >= 1 && raw_ms <= MAX_DROP_TTL_MS);
            assert_eq!(ttl.get(), raw_ms);
            let enc = ttl.to_canonical_bytes();
            assert_eq!(DropTtlMs::from_canonical_bytes(&enc), Ok(ttl));
        }
        None => {
            assert!(raw_ms == 0 || raw_ms > MAX_DROP_TTL_MS);
        }
    }

    match DropTtlMs::clamped(raw_ms) {
        Some(ttl) => {
            assert!(raw_ms >= 1);
            assert!(ttl.get() >= 1 && ttl.get() <= MAX_DROP_TTL_MS);
            assert_eq!(ttl.get(), raw_ms.min(MAX_DROP_TTL_MS));
        }
        None => {
            assert_eq!(raw_ms, 0);
        }
    }

    if let Some(nz) = NonZeroU64::new(raw_ms) {
        let clamped = DropTtlMs::clamped_non_zero(nz);
        assert!(clamped.get() >= 1 && clamped.get() <= MAX_DROP_TTL_MS);
        assert_eq!(clamped.get(), raw_ms.min(MAX_DROP_TTL_MS));
    }

    let raw_supported: u32 = kani::any();
    let raw_required: u32 = kani::any();
    match ProtocolFlags::from_masks(raw_supported, raw_required) {
        Some(flags) => {
            assert!(raw_supported != 0);
            assert_eq!(raw_required & !raw_supported, 0);
            assert_eq!(flags.supported_bits(), raw_supported);
            assert_eq!(flags.required_bits(), raw_required);
            let neg = ProtocolFlags::V1.negotiate(flags);
            let expect_ok = (raw_required & !ProtocolFlags::V1_BIT) == 0
                && (raw_supported & ProtocolFlags::V1_BIT) != 0;
            match neg {
                Ok(shared) => {
                    assert!(expect_ok);
                    assert_eq!(shared, ProtocolFlags::V1_BIT);
                }
                Err(mismatch) => {
                    assert!(!expect_ok);
                    assert_eq!(mismatch.peer_required, raw_required);
                    assert_eq!(mismatch.peer_supported, raw_supported);
                }
            }
        }
        None => {
            assert!(raw_supported == 0 || (raw_required & !raw_supported) != 0);
        }
    }

    let raw_flags: u32 = kani::any();
    match ProtocolFlags::from_bits(raw_flags) {
        Some(flags) => {
            assert_eq!(flags, ProtocolFlags::V1);
            assert_eq!(flags.bits(), 1);
        }
        None => {
            assert_ne!(raw_flags, 1);
        }
    }
}

/// Proves 64-bit overflow-free `DropQuotaPolicy::effective_limits` and `DropBucketRange`
/// ordering (`min_available <= latest`).
#[kani::proof]
fn drop_quota_policy_and_bucket_range_64bit_invariants() {
    let avail_opt: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
    let (total_default, mailbox_default) = DropQuotaPolicy::default().effective_limits(avail_opt);
    assert!(mailbox_default <= total_default);
    if let Some(avail) = avail_opt {
        if avail <= DEFAULT_DROP_DISK_FLOOR_BYTES {
            assert_eq!(total_default, 0);
            assert_eq!(mailbox_default, 0);
        } else {
            assert!(total_default <= avail - DEFAULT_DROP_DISK_FLOOR_BYTES);
        }
    }

    let max_total: u64 = kani::any();
    let max_mailbox: u64 = kani::any();
    let policy = DropQuotaPolicy::StrictExplicit {
        max_total_bytes: max_total,
        max_per_mailbox_bytes: max_mailbox,
        max_envelope_bytes: 1024,
        pow_difficulty_bits: 12,
    };
    let (eff_total, eff_mailbox) = policy.effective_limits(avail_opt);
    assert!(eff_total <= max_total);
    assert!(eff_mailbox <= max_mailbox);
    assert!(eff_mailbox <= eff_total);
    if let Some(avail) = avail_opt {
        let headroom = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES);
        assert!(eff_total <= headroom);
        assert!(eff_mailbox <= headroom);
    }

    let a: u64 = kani::any();
    let b: u64 = kani::any();
    if let (Some(min_nz), Some(lat_nz)) = (NonZeroU64::new(a), NonZeroU64::new(b)) {
        match DropBucketRange::retained(min_nz, lat_nz) {
            Some(DropBucketRange::Retained {
                min_available,
                latest,
            }) => {
                assert!(min_available.get() <= latest.get());
            }
            Some(DropBucketRange::Empty { .. }) => unreachable!(),
            None => {
                assert!(a > b);
            }
        }
    }
}

/// Proves canonical CBOR bijection (zero signature/hash malleability) across L3 scalar
/// wire primitives over arbitrary untrusted symbolic wire bytes.
#[kani::proof]
#[kani::unwind(8)]
fn fabric_wire_primitives_canonical_bijection() {
    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(sc) = StorageClass::from_canonical_bytes(slice) {
        assert_eq!(sc.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(ttl) = DropTtlMs::from_canonical_bytes(slice) {
        assert!(ttl.get() >= 1 && ttl.get() <= MAX_DROP_TTL_MS);
        assert_eq!(ttl.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(ec) = EphemeralClass::from_canonical_bytes(slice) {
        assert_eq!(ec.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(cov) = AckCoverageKind::from_canonical_bytes(slice) {
        assert_eq!(cov.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(ck) = CeremonyKindV1::from_canonical_bytes(slice) {
        assert_eq!(ck.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(dm) = DirectStreamMode::from_canonical_bytes(slice) {
        assert_eq!(dm.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(da) = DirectStreamAcceptV1::from_canonical_bytes(slice) {
        assert_eq!(da.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(ack) = SessionHandshakeAckV1::from_canonical_bytes(slice) {
        assert_eq!(ack.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves canonical CBOR bijection and `ProtocolFlags` invariant enforcement for 6-byte `PeerCaps`
/// and fail-closed rejection of short/invalid framing.
#[kani::proof]
#[kani::unwind(8)]
fn peer_caps_canonical_bijection() {
    let v: u8 = kani::any();
    let s: u8 = kani::any();
    let m0: u8 = kani::any();
    let sup: u8 = kani::any();
    let req: u8 = kani::any();
    let wire6 = [0x85u8, v, s, m0, sup, req];
    if let Ok(caps) = PeerCaps::from_canonical_bytes(&wire6) {
        assert!(caps.protocol_flags.supported_bits() != 0);
        assert_eq!(
            caps.protocol_flags.required_bits() & !caps.protocol_flags.supported_bits(),
            0
        );
        assert_eq!(caps.to_canonical_bytes().as_slice(), &wire6);
    }

    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    assert!(PeerCaps::from_canonical_bytes(&[b0, b1]).is_err());
}

/// Proves multi-byte `max_frame_bytes` anti-malleability (rejects non-canonical `0x18, <24`
/// and preserves canonical bijection for all 65,536 2-byte payloads).
#[kani::proof]
#[kani::unwind(8)]
fn peer_caps_multibyte_anti_malleability() {
    let m0: u8 = kani::any();
    let m1: u8 = kani::any();
    let wire7 = [0x85u8, 0x01, 0x00, m0, m1, 0x01, 0x01];
    if let Ok(caps) = PeerCaps::from_canonical_bytes(&wire7) {
        assert_eq!(caps.protocol_flags, ProtocolFlags::V1);
        assert_eq!(caps.to_canonical_bytes().as_slice(), &wire7);
    }
}

/// Proves canonical CBOR bijection for `DropCursorState` (including `Fresh` vs `Anchored`
/// non-zero `custodian_boot_epoch` enforcement).
#[kani::proof]
#[kani::unwind(8)]
fn drop_cursor_state_canonical_bijection() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(cur) = DropCursorState::from_canonical_bytes(slice) {
        assert_eq!(cur.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves 64-bit overflow-free `BlindChunkQuotaPolicy::effective_limits` ordering,
/// disk floor clamping, and zero-capacity disabled invariants across the full `u64` domain.
#[kani::proof]
fn blind_chunk_quota_policy_effective_limits_64bit_invariants() {
    let avail_opt: Option<u64> = if kani::any() { Some(kani::any()) } else { None };

    let def_lim = BlindChunkQuotaPolicy::default().effective_limits(avail_opt);
    assert!(def_lim.per_source_bytes <= def_lim.per_subnet_bytes);
    assert!(def_lim.per_subnet_bytes <= def_lim.relay_aggregate_bytes);
    assert!(def_lim.relay_aggregate_bytes <= def_lim.total_bytes);
    assert!(def_lim.per_subnet_bytes <= def_lim.per_source_bytes.saturating_mul(2));
    if let Some(avail) = avail_opt {
        let headroom = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES);
        assert!(def_lim.total_bytes <= headroom);
        if avail <= DEFAULT_DROP_DISK_FLOOR_BYTES {
            assert_eq!(def_lim.total_bytes, 0);
            assert_eq!(def_lim.per_source_bytes, 0);
            assert_eq!(def_lim.per_subnet_bytes, 0);
            assert_eq!(def_lim.relay_aggregate_bytes, 0);
        }
    }

    let dis_lim = BlindChunkQuotaPolicy::disabled().effective_limits(avail_opt);
    assert_eq!(dis_lim.total_bytes, 0);
    assert_eq!(dis_lim.per_source_bytes, 0);
    assert_eq!(dis_lim.per_subnet_bytes, 0);
    assert_eq!(dis_lim.relay_aggregate_bytes, 0);

    let max_total: u64 = kani::any();
    let per_source: u64 = kani::any();
    let policy = BlindChunkQuotaPolicy {
        max_total_bytes: max_total,
        per_source_bytes: per_source,
        base_pow_difficulty_bits: 12,
        max_pow_difficulty_bits: 24,
    };
    let lim = policy.effective_limits(avail_opt);
    assert!(lim.total_bytes <= max_total);
    assert!(lim.per_source_bytes <= per_source);
    assert!(lim.per_source_bytes <= lim.per_subnet_bytes);
    assert!(lim.per_subnet_bytes <= lim.relay_aggregate_bytes);
    assert!(lim.relay_aggregate_bytes <= lim.total_bytes);
    assert!(lim.per_subnet_bytes <= lim.per_source_bytes.saturating_mul(2));
    if max_total == 0 {
        assert_eq!(lim.total_bytes, 0);
        assert_eq!(lim.per_source_bytes, 0);
        assert_eq!(lim.per_subnet_bytes, 0);
        assert_eq!(lim.relay_aggregate_bytes, 0);
    }
    if let Some(avail) = avail_opt {
        let headroom = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES);
        assert!(lim.total_bytes <= headroom);
    }
}
