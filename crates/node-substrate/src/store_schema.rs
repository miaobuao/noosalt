//! Fine-grained normalized ACID KV schema, row-level AEAD / MAC authentication,
//! and bounded LRU read caches over `RawStorePort` (`KvNamespace::Kernel`).
//!
//! Eliminates custom WAL, monolithic dual-slot checkpoints, and cold-record mirrors:
//! every object head (`NS_OBJECTS`) and admitted record (`NS_RECORDS`) is its own
//! independently authenticated KV row, lifting any global object-count ceiling.

use std::collections::BTreeMap;

use bytes::Bytes;
use replica_kernel::{
    AccessDomainId, AeadBox, BlobChunkId, BoundedCanonicalSet, ContentHash, Decoder,
    DeviceIdentity, DeviceRef, DomainControlId, Encoder, KernelError, KeyShardInclusionProofV1,
    KeyShardV1, LocalWorkEntry, LocalWorkReason, MAX_MERGEABLE_PARENTS,
    MAX_RETAINED_REFS_PER_RECORD, ManifestBranchRef, ObjectHeadCoreV1, ObjectId, ObjectNonce,
    PhaseSecret, RecordId, RecordMetaV1, RefScope, RetentionRef, SchemaVersion, SignedRecordV1,
    SubkeyId, SymmetricKey, UserId, WireValue, aead_decrypt, aead_encrypt, derive_content_hash,
    domain_separated_hash,
};
use zeroize::Zeroizing;

use crate::gc::{RetentionPin, decode_pin_payload, encode_pin_payload};
use crate::hal::{HalError, KvNamespace};
use crate::lifecycle::NodeError;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KernelBucket {
    Meta = 0,
    Users = 1,
    Domains = 2,
    PhaseSecrets = 3,
    Objects = 4,
    Records = 5,
    PhaseRecords = 6,
    RecordIndex = 7,
    BlobRefcounts = 8,
    PendingDeps = 9,
    LocalWorks = 10,
    RetentionPins = 11,
    KeyShards = 12,
    SealedLocalKv = 13,
    RejectedRecords = 14,
    ObjectGenesis = 15,
    ObjectTips = 16,
    ObjectActiveRefs = 17,
    TreeBlobOwners = 18,
    PendingManifestIndex = 19,
    RecordScopeIndex = 20,
    ScopeOriginIndex = 21,
    DeviceEndpoints = 22,
    ReconcileIndex = 23,
}

pub(crate) const NS_META: KvNamespace = KvNamespace::Kernel(KernelBucket::Meta as u8);
pub(crate) const NS_USERS: KvNamespace = KvNamespace::Kernel(KernelBucket::Users as u8);
pub(crate) const NS_DOMAINS: KvNamespace = KvNamespace::Kernel(KernelBucket::Domains as u8);
pub(crate) const NS_PHASE_SECRETS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::PhaseSecrets as u8);
pub(crate) const NS_OBJECTS: KvNamespace = KvNamespace::Kernel(KernelBucket::Objects as u8);
pub(crate) const NS_RECORDS: KvNamespace = KvNamespace::Kernel(KernelBucket::Records as u8);
pub(crate) const NS_PHASE_RECORDS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::PhaseRecords as u8);
pub(crate) const NS_RECORD_INDEX: KvNamespace =
    KvNamespace::Kernel(KernelBucket::RecordIndex as u8);
pub(crate) const NS_BLOB_REFCOUNTS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::BlobRefcounts as u8);
pub(crate) const NS_PENDING_DEPS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::PendingDeps as u8);
pub(crate) const NS_LOCAL_WORKS: KvNamespace = KvNamespace::Kernel(KernelBucket::LocalWorks as u8);
pub(crate) const NS_RETENTION_PINS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::RetentionPins as u8);
pub(crate) const NS_KEY_SHARDS: KvNamespace = KvNamespace::Kernel(KernelBucket::KeyShards as u8);
pub(crate) const NS_SEALED_LOCAL_KV: KvNamespace =
    KvNamespace::Kernel(KernelBucket::SealedLocalKv as u8);
pub(crate) const NS_REJECTED_RECORDS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::RejectedRecords as u8);
pub(crate) const NS_OBJECT_GENESIS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::ObjectGenesis as u8);
pub(crate) const NS_OBJECT_TIPS: KvNamespace = KvNamespace::Kernel(KernelBucket::ObjectTips as u8);
pub(crate) const NS_OBJECT_ACTIVE_REFS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::ObjectActiveRefs as u8);
pub(crate) const NS_TREE_BLOB_OWNERS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::TreeBlobOwners as u8);
pub(crate) const NS_PENDING_MANIFEST_INDEX: KvNamespace =
    KvNamespace::Kernel(KernelBucket::PendingManifestIndex as u8);
pub(crate) const NS_RECORD_SCOPE_INDEX: KvNamespace =
    KvNamespace::Kernel(KernelBucket::RecordScopeIndex as u8);
pub(crate) const NS_SCOPE_ORIGIN_INDEX: KvNamespace =
    KvNamespace::Kernel(KernelBucket::ScopeOriginIndex as u8);
pub(crate) const NS_DEVICE_ENDPOINTS: KvNamespace =
    KvNamespace::Kernel(KernelBucket::DeviceEndpoints as u8);
pub(crate) const NS_RECONCILE_INDEX: KvNamespace =
    KvNamespace::Kernel(KernelBucket::ReconcileIndex as u8);

/// Exhaustive list of every kernel KV namespace checked by empty-store detection.
pub(crate) const ALL_KERNEL_NAMESPACES: &[KvNamespace] = &[
    NS_META,
    NS_USERS,
    NS_DOMAINS,
    NS_PHASE_SECRETS,
    NS_OBJECTS,
    NS_RECORDS,
    NS_PHASE_RECORDS,
    NS_RECORD_INDEX,
    NS_BLOB_REFCOUNTS,
    NS_PENDING_DEPS,
    NS_LOCAL_WORKS,
    NS_RETENTION_PINS,
    NS_KEY_SHARDS,
    NS_SEALED_LOCAL_KV,
    NS_REJECTED_RECORDS,
    NS_OBJECT_GENESIS,
    NS_OBJECT_TIPS,
    NS_OBJECT_ACTIVE_REFS,
    NS_TREE_BLOB_OWNERS,
    NS_PENDING_MANIFEST_INDEX,
    NS_RECORD_SCOPE_INDEX,
    NS_SCOPE_ORIGIN_INDEX,
    NS_DEVICE_ENDPOINTS,
    NS_RECONCILE_INDEX,
];

pub(crate) const META_KEY_BOOT_EPOCH: &[u8] = b"boot_epoch";
pub(crate) const META_KEY_STORE_ID: &[u8] = b"store_id_v1";
pub(crate) const META_KEY_KERNEL_STORE_VERSION: &[u8] = b"kernel_store_version";
pub(crate) const META_KEY_SEALED_DEVICE: &[u8] = b"sealed_device_v1";
pub(crate) const META_KEY_SEALED_ROOT: &[u8] = b"sealed_root_v1";
pub(crate) const META_KEY_HANDOVER_PENDING_SEQ: &[u8] = b"handover_pending_seq_v1";
pub(crate) const META_KEY_RECOVERY_BACKUP_AT: &[u8] = b"recovery_backup_at_v1";
pub(crate) const META_KEY_PHYSICAL_QUOTA_BYTES: &[u8] = b"physical_quota_bytes_v1";
pub(crate) const META_KEY_PHYSICAL_BLOB_BYTES: &[u8] = b"physical_blob_bytes_v1";

const AAD_SEALED_DEVICE: &[u8] = b"spacekernel/substrate/sealed-device/v1";
const AAD_SEALED_ROOT: &[u8] = b"spacekernel/substrate/sealed-root/v1";
const AAD_SEALED_LOCAL_KV: &[u8] = b"spacekernel/substrate/local-kv/v1";
const AAD_SEALED_SERVICE_KV: &[u8] = b"spacekernel/substrate/service-kv/v1";
const AAD_PHASE_SECRET: &[u8] = b"spacekernel/substrate/phase-secret/v1";
const AAD_OBJECT_HEAD: &[u8] = b"spacekernel/substrate/object-head/v1";
const AAD_OBJECT_ACTIVE_REFS: &[u8] = b"spacekernel/substrate/object-active-refs/v1";
const AAD_PENDING_MANIFEST: &[u8] = b"spacekernel/substrate/pending-manifest/v1";
const MAC_RECORD_ROW: &[u8] = b"spacekernel/substrate/record-row-mac/v1";
const MAC_OBJECT_GENESIS: &[u8] = b"spacekernel/substrate/object-genesis-mac/v1";
const MAC_OBJECT_TIP: &[u8] = b"spacekernel/substrate/object-tip-mac/v1";
const MAC_SCOPE_ORIGIN: &[u8] = b"spacekernel/substrate/scope-origin-mac/v1";

pub(crate) const MAX_COALESCED_ADMIT_BATCH: usize = 64;
/// Bounded LRU capacity for per-node cross-Space chunk deduplication index.
pub(crate) const MAX_CACHED_DEDUP_ENTRIES: usize = 8_192;

/// Bounded LRU read cache policy for `LocalNode` (zero impact on durability or object capacity).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CachePolicy {
    pub max_cached_objects: usize,
    pub max_cached_records: usize,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            max_cached_objects: 4_096,
            max_cached_records: 16_384,
        }
    }
}

/// Pure deterministic bounded LRU cache backed by `BTreeMap` + monotonic touch tick.
#[derive(Clone, Debug)]
pub(crate) struct BoundedLruCache<K: Ord + Copy, V> {
    cap: usize,
    tick: u64,
    entries: BTreeMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
}

impl<K: Ord + Copy, V> BoundedLruCache<K, V> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub fn set_capacity(&mut self, cap: usize) {
        self.cap = cap;
        self.evict_excess();
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub fn peek(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, v)| v)
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        let old_tick = self.entries.get(key).map(|(t, _)| *t)?;
        self.order.remove(&old_tick);
        self.tick = self.tick.saturating_add(1);
        let new_tick = self.tick;
        if let Some((t, val)) = self.entries.get_mut(key) {
            *t = new_tick;
            self.order.insert(new_tick, *key);
            Some(val)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        if self.cap == 0 {
            return;
        }
        if let Some((old_tick, _)) = self.entries.remove(&key) {
            self.order.remove(&old_tick);
        }
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        self.entries.insert(key, (t, value));
        self.order.insert(t, key);
        self.evict_excess();
    }

    pub fn remove(&mut self, key: &K) {
        if let Some((old_tick, _)) = self.entries.remove(key) {
            self.order.remove(&old_tick);
        }
    }

    pub fn retain<F: FnMut(&K, &V) -> bool>(&mut self, mut keep: F) {
        let mut drop_keys = Vec::new();
        for (k, (_, v)) in &self.entries {
            if !keep(k, v) {
                drop_keys.push(*k);
            }
        }
        for k in drop_keys {
            self.remove(&k);
        }
    }

    fn evict_excess(&mut self) {
        while self.entries.len() > self.cap {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
    }
}

// ==================== Deterministic Fixed-Width Key Encoders ====================

pub(crate) fn user_control_key(user: UserId, seq: u64, record_hash: ContentHash) -> Vec<u8> {
    let mut k = Vec::with_capacity(72);
    k.extend_from_slice(user.as_bytes());
    k.extend_from_slice(&seq.to_be_bytes());
    k.extend_from_slice(record_hash.as_bytes());
    k
}

pub(crate) fn device_endpoint_key(device: DeviceRef) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(device.user.as_bytes());
    k.extend_from_slice(device.device.as_bytes());
    k
}

pub(crate) fn domain_control_key(
    domain: AccessDomainId,
    depth: u64,
    cid: DomainControlId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(72);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(&depth.to_be_bytes());
    k.extend_from_slice(cid.as_bytes());
    k
}

pub(crate) fn phase_secret_key(domain: AccessDomainId, phase: DomainControlId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(phase.as_bytes());
    k
}

pub(crate) fn object_head_key(domain: AccessDomainId, object: ObjectId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k
}

pub(crate) fn record_row_key(
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(96);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k.extend_from_slice(record_id.as_bytes());
    k
}

pub(crate) fn record_object_prefix(domain: AccessDomainId, object: ObjectId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k
}

pub(crate) fn phase_record_key(
    domain: AccessDomainId,
    phase: DomainControlId,
    object: ObjectId,
    record_id: RecordId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(128);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(phase.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k.extend_from_slice(record_id.as_bytes());
    k
}

pub(crate) fn phase_record_prefix(domain: AccessDomainId, phase: DomainControlId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(phase.as_bytes());
    k
}

pub(crate) fn parse_phase_record_key(
    key: &[u8],
) -> Result<(AccessDomainId, DomainControlId, ObjectId, RecordId), NodeError> {
    if key.len() != 128 {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt phase_record key length".into(),
        )));
    }
    let mut d = [0u8; 32];
    let mut p = [0u8; 32];
    let mut o = [0u8; 32];
    let mut r = [0u8; 32];
    d.copy_from_slice(&key[0..32]);
    p.copy_from_slice(&key[32..64]);
    o.copy_from_slice(&key[64..96]);
    r.copy_from_slice(&key[96..128]);
    Ok((
        AccessDomainId::from_bytes(d),
        DomainControlId::from_bytes(p),
        ObjectId::from_bytes(o),
        RecordId::from_bytes(r),
    ))
}

pub(crate) fn record_index_key(domain: AccessDomainId, record_id: RecordId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(record_id.as_bytes());
    k
}

pub(crate) fn blob_refcount_key(domain: AccessDomainId, chunk: BlobChunkId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(chunk.as_bytes());
    k
}

pub(crate) fn key_shard_key(
    domain: AccessDomainId,
    phase: DomainControlId,
    shard_index: u32,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(68);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(phase.as_bytes());
    k.extend_from_slice(&shard_index.to_be_bytes());
    k
}

pub(crate) fn key_shard_prefix(domain: AccessDomainId, phase: DomainControlId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(phase.as_bytes());
    k
}

pub(crate) fn object_active_ref_key(
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
    record_id: RecordId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(129);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    match scope {
        RefScope::Object => {
            k.push(0);
            k.extend_from_slice(&[0u8; 32]);
        }
        RefScope::Subkey(sid) => {
            k.push(1);
            k.extend_from_slice(sid.as_bytes());
        }
    }
    k.extend_from_slice(record_id.as_bytes());
    k
}

pub(crate) fn parse_object_active_ref_key(
    key: &[u8],
) -> Result<(AccessDomainId, ObjectId, RefScope, RecordId), NodeError> {
    if key.len() != 129 {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt object active ref key length".into(),
        )));
    }
    let mut d = [0u8; 32];
    let mut o = [0u8; 32];
    let mut s = [0u8; 32];
    let mut r = [0u8; 32];
    d.copy_from_slice(&key[0..32]);
    o.copy_from_slice(&key[32..64]);
    s.copy_from_slice(&key[65..97]);
    r.copy_from_slice(&key[97..129]);
    let scope = match key[64] {
        0 if s == [0u8; 32] => RefScope::Object,
        1 => RefScope::Subkey(SubkeyId::from_bytes(s)),
        _ => {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt object active ref scope tag".into(),
            )));
        }
    };
    Ok((
        AccessDomainId::from_bytes(d),
        ObjectId::from_bytes(o),
        scope,
        RecordId::from_bytes(r),
    ))
}

pub(crate) fn record_scope_prefix(
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(97);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    match scope {
        RefScope::Object => {
            k.push(0);
            k.extend_from_slice(&[0u8; 32]);
        }
        RefScope::Subkey(sid) => {
            k.push(1);
            k.extend_from_slice(sid.as_bytes());
        }
    }
    k
}

pub(crate) fn record_scope_index_key(
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
    causal_height: u64,
    record_id: RecordId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(137);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    match scope {
        RefScope::Object => {
            k.push(0);
            k.extend_from_slice(&[0u8; 32]);
        }
        RefScope::Subkey(sid) => {
            k.push(1);
            k.extend_from_slice(sid.as_bytes());
        }
    }
    k.extend_from_slice(&causal_height.to_be_bytes());
    k.extend_from_slice(record_id.as_bytes());
    k
}

pub(crate) fn parse_record_scope_index_key(
    key: &[u8],
) -> Result<(AccessDomainId, ObjectId, RefScope, u64, RecordId), NodeError> {
    if key.len() != 137 {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt record scope index key length".into(),
        )));
    }
    let mut d = [0u8; 32];
    let mut o = [0u8; 32];
    let mut s = [0u8; 32];
    let mut h = [0u8; 8];
    let mut r = [0u8; 32];
    d.copy_from_slice(&key[0..32]);
    o.copy_from_slice(&key[32..64]);
    s.copy_from_slice(&key[65..97]);
    h.copy_from_slice(&key[97..105]);
    r.copy_from_slice(&key[105..137]);
    let scope = match key[64] {
        0 if s == [0u8; 32] => RefScope::Object,
        1 => RefScope::Subkey(SubkeyId::from_bytes(s)),
        _ => {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt record scope index scope tag".into(),
            )));
        }
    };
    Ok((
        AccessDomainId::from_bytes(d),
        ObjectId::from_bytes(o),
        scope,
        u64::from_be_bytes(h),
        RecordId::from_bytes(r),
    ))
}

pub(crate) fn scope_origin_index_key(
    domain: AccessDomainId,
    object: ObjectId,
    origin_causal_height: u64,
    origin_record_id: RecordId,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(104);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k.extend_from_slice(&origin_causal_height.to_be_bytes());
    k.extend_from_slice(origin_record_id.as_bytes());
    k
}

pub(crate) fn parse_scope_origin_index_key(
    key: &[u8],
) -> Result<(AccessDomainId, ObjectId, u64, RecordId), NodeError> {
    if key.len() != 104 {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt scope origin index key length".into(),
        )));
    }
    let mut d = [0u8; 32];
    let mut o = [0u8; 32];
    let mut h = [0u8; 8];
    let mut r = [0u8; 32];
    d.copy_from_slice(&key[0..32]);
    o.copy_from_slice(&key[32..64]);
    h.copy_from_slice(&key[64..72]);
    r.copy_from_slice(&key[72..104]);
    Ok((
        AccessDomainId::from_bytes(d),
        ObjectId::from_bytes(o),
        u64::from_be_bytes(h),
        RecordId::from_bytes(r),
    ))
}

pub(crate) fn encode_scope_origin_value(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    origin_causal_height: u64,
    origin_record_id: RecordId,
    subkey_id: SubkeyId,
) -> Bytes {
    let h_be = origin_causal_height.to_be_bytes();
    let tag = domain_separated_hash(
        MAC_SCOPE_ORIGIN,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            &h_be,
            origin_record_id.as_bytes(),
            subkey_id.as_bytes(),
        ],
    );
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(subkey_id.as_bytes());
    out.extend_from_slice(&tag);
    Bytes::from(out)
}

pub(crate) fn decode_and_verify_scope_origin_value(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    origin_causal_height: u64,
    origin_record_id: RecordId,
    raw: &[u8],
) -> Result<SubkeyId, NodeError> {
    if raw.len() != 64 {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt scope origin row value length".into(),
        )));
    }
    let mut sid_bytes = [0u8; 32];
    let mut actual_mac = [0u8; 32];
    sid_bytes.copy_from_slice(&raw[0..32]);
    actual_mac.copy_from_slice(&raw[32..64]);
    let subkey_id = SubkeyId::from_bytes(sid_bytes);
    let h_be = origin_causal_height.to_be_bytes();
    let expected_mac = domain_separated_hash(
        MAC_SCOPE_ORIGIN,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            &h_be,
            origin_record_id.as_bytes(),
            subkey_id.as_bytes(),
        ],
    );
    if !ct_eq_32(&actual_mac, &expected_mac) {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt scope origin row mac mismatch".into(),
        )));
    }
    Ok(subkey_id)
}

pub(crate) fn tree_blob_owner_key(domain: AccessDomainId, chunk: BlobChunkId) -> Vec<u8> {
    blob_refcount_key(domain, chunk)
}

pub(crate) fn pending_manifest_key(domain: AccessDomainId, chunk: BlobChunkId) -> Vec<u8> {
    blob_refcount_key(domain, chunk)
}

// ==================== Row-Level AEAD & MAC Authentication ====================

pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub(crate) fn encode_u64_meta(val: u64) -> Bytes {
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(val);
    Bytes::from(enc.into_bytes())
}

pub(crate) fn decode_u64_meta(bytes: &[u8]) -> Result<u64, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let v = dec.unsigned().map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    Ok(v)
}

pub(crate) fn encode_retention_pin(pin: &RetentionPin) -> Vec<u8> {
    encode_pin_payload(pin)
}

pub(crate) fn decode_retention_pin(bytes: &[u8]) -> Result<RetentionPin, NodeError> {
    decode_pin_payload(bytes)
}

fn device_identity_aad(store_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Vec::with_capacity(AAD_SEALED_DEVICE.len() + 32);
    h.extend_from_slice(AAD_SEALED_DEVICE);
    h.extend_from_slice(store_id);
    *derive_content_hash(&h).as_bytes()
}

pub(crate) fn local_kv_aad(store_id: &[u8; 32], key: &[u8]) -> [u8; 32] {
    let mut h = Vec::with_capacity(AAD_SEALED_LOCAL_KV.len() + 32 + key.len());
    h.extend_from_slice(AAD_SEALED_LOCAL_KV);
    h.extend_from_slice(store_id);
    h.extend_from_slice(key);
    *derive_content_hash(&h).as_bytes()
}

pub(crate) fn service_kv_aad(store_id: &[u8; 32], bucket: u8, key: &[u8]) -> [u8; 32] {
    let mut h = Vec::with_capacity(AAD_SEALED_SERVICE_KV.len() + 33 + key.len());
    h.extend_from_slice(AAD_SEALED_SERVICE_KV);
    h.extend_from_slice(store_id);
    h.push(bucket);
    h.extend_from_slice(key);
    *derive_content_hash(&h).as_bytes()
}

pub(crate) fn seal_device_identity(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    nonce: [u8; 24],
    user_id: UserId,
    device_seed: &[u8; 32],
) -> Result<Vec<u8>, NodeError> {
    let mut pt = Zeroizing::new(Vec::with_capacity(64));
    pt.extend_from_slice(user_id.as_bytes());
    pt.extend_from_slice(device_seed);
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = device_identity_aad(store_id);
    let boxed =
        aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt).map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(enc.into_bytes())
}

pub(crate) fn unseal_device_identity(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    bytes: &[u8],
) -> Result<DeviceIdentity, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = device_identity_aad(store_id);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(KernelError::from)?);
    if pt.len() != 64 {
        return Err(KernelError::Decode(replica_kernel::DecodeError::InvalidValue).into());
    }
    let mut user_bytes = [0u8; 32];
    let mut seed_bytes = Zeroizing::new([0u8; 32]);
    user_bytes.copy_from_slice(&pt[..32]);
    seed_bytes.copy_from_slice(&pt[32..64]);
    Ok(DeviceIdentity::from_seed(
        UserId::from_bytes(user_bytes),
        *seed_bytes,
    ))
}

fn root_identity_aad(store_id: &[u8; 32], user_id: UserId) -> [u8; 32] {
    domain_separated_hash(AAD_SEALED_ROOT, &[store_id, user_id.as_bytes()])
}

pub(crate) fn seal_root_entropy(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    nonce: [u8; 24],
    user_id: UserId,
    root_entropy: &[u8; 32],
) -> Result<Vec<u8>, NodeError> {
    let phrase = replica_kernel::RecoveryPhrase::from_entropy(*root_entropy)
        .map_err(|_| KernelError::InvalidControlChain)?;
    if phrase.user_id() != user_id {
        return Err(KernelError::Unauthorized.into());
    }
    let mut pt = Zeroizing::new(Vec::with_capacity(64));
    pt.extend_from_slice(user_id.as_bytes());
    pt.extend_from_slice(root_entropy);
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = root_identity_aad(store_id, user_id);
    let boxed =
        aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt).map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(enc.into_bytes())
}

pub(crate) fn unseal_root_entropy(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    expected_user_id: UserId,
    bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = root_identity_aad(store_id, expected_user_id);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(KernelError::from)?);
    if pt.len() != 64 {
        return Err(KernelError::Decode(replica_kernel::DecodeError::InvalidValue).into());
    }
    let mut user_bytes = [0u8; 32];
    let mut entropy = Zeroizing::new([0u8; 32]);
    user_bytes.copy_from_slice(&pt[..32]);
    entropy.copy_from_slice(&pt[32..64]);
    if UserId::from_bytes(user_bytes) != expected_user_id {
        return Err(NodeError::Hal(HalError::Corrupt(
            "sealed root user binding mismatch".into(),
        )));
    }
    let phrase = replica_kernel::RecoveryPhrase::from_entropy(*entropy)
        .map_err(|_| NodeError::Hal(HalError::Corrupt("corrupt sealed root entropy".into())))?;
    if phrase.user_id() != expected_user_id {
        return Err(NodeError::Hal(HalError::Corrupt(
            "sealed root derived user mismatch".into(),
        )));
    }
    Ok(entropy)
}

fn phase_secret_aad(
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
) -> [u8; 32] {
    domain_separated_hash(
        AAD_PHASE_SECRET,
        &[store_id, domain.as_bytes(), phase.as_bytes()],
    )
}

pub(crate) fn seal_phase_secret_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
    nonce: [u8; 24],
    secret: &PhaseSecret,
) -> Result<Bytes, NodeError> {
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = phase_secret_aad(store_id, domain, phase);
    let boxed = aead_encrypt(
        &key,
        ObjectNonce::from_bytes(nonce),
        &aad,
        secret.expose_secret(),
    )
    .map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(Bytes::from(enc.into_bytes()))
}

pub(crate) fn unseal_phase_secret_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
    bytes: &[u8],
) -> Result<PhaseSecret, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = phase_secret_aad(store_id, domain, phase);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(KernelError::from)?);
    let raw: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| KernelError::Decode(replica_kernel::DecodeError::InvalidValue))?;
    Ok(PhaseSecret::from_bytes(raw))
}

fn object_head_aad(store_id: &[u8; 32], domain: AccessDomainId, object: ObjectId) -> [u8; 32] {
    domain_separated_hash(
        AAD_OBJECT_HEAD,
        &[store_id, domain.as_bytes(), object.as_bytes()],
    )
}

/// Seals one fixed-size `ObjectHeadCoreV1` row under `(master_key, store_id, domain, object)` AEAD.
pub(crate) fn seal_object_head_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    nonce: [u8; 24],
    head: &ObjectHeadCoreV1,
) -> Result<Bytes, NodeError> {
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = object_head_aad(store_id, head.domain, head.object);
    let pt = Zeroizing::new(head.to_canonical_bytes());
    let boxed =
        aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt).map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(Bytes::from(enc.into_bytes()))
}

/// Unseals and verifies row-key binding of one `NS_OBJECTS` row.
pub(crate) fn unseal_object_head_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    expected_domain: AccessDomainId,
    expected_object: ObjectId,
    bytes: &[u8],
) -> Result<ObjectHeadCoreV1, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = object_head_aad(store_id, expected_domain, expected_object);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(|_| {
        NodeError::Hal(HalError::Corrupt(
            "corrupt or transplanted object head row".into(),
        ))
    })?);
    let head = ObjectHeadCoreV1::from_canonical_bytes(&pt).map_err(KernelError::from)?;
    if head.domain != expected_domain || head.object != expected_object {
        return Err(NodeError::Hal(HalError::Corrupt(
            "object head row domain/object mismatch".into(),
        )));
    }
    Ok(head)
}

pub(crate) fn compute_object_genesis_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
) -> Bytes {
    let tag = domain_separated_hash(
        MAC_OBJECT_GENESIS,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            record_id.as_bytes(),
        ],
    );
    Bytes::copy_from_slice(&tag)
}

pub(crate) fn verify_object_genesis_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
    raw: &[u8],
) -> Result<(), NodeError> {
    let actual: [u8; 32] = raw.try_into().map_err(|_| {
        NodeError::Hal(HalError::Corrupt(
            "corrupt object genesis row mac length".into(),
        ))
    })?;
    let expected = domain_separated_hash(
        MAC_OBJECT_GENESIS,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            record_id.as_bytes(),
        ],
    );
    if !ct_eq_32(&actual, &expected) {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt object genesis row mac mismatch".into(),
        )));
    }
    Ok(())
}

pub(crate) fn compute_object_tip_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
) -> Bytes {
    let tag = domain_separated_hash(
        MAC_OBJECT_TIP,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            record_id.as_bytes(),
        ],
    );
    Bytes::copy_from_slice(&tag)
}

pub(crate) fn verify_object_tip_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
    raw: &[u8],
) -> Result<(), NodeError> {
    let actual: [u8; 32] = raw.try_into().map_err(|_| {
        NodeError::Hal(HalError::Corrupt(
            "corrupt object tip row mac length".into(),
        ))
    })?;
    let expected = domain_separated_hash(
        MAC_OBJECT_TIP,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            record_id.as_bytes(),
        ],
    );
    if !ct_eq_32(&actual, &expected) {
        return Err(NodeError::Hal(HalError::Corrupt(
            "corrupt object tip row mac mismatch".into(),
        )));
    }
    Ok(())
}

fn object_active_refs_aad(
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
    record_id: RecordId,
) -> [u8; 32] {
    let scope_bytes = scope.to_canonical_bytes();
    domain_separated_hash(
        AAD_OBJECT_ACTIVE_REFS,
        &[
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            &scope_bytes,
            record_id.as_bytes(),
        ],
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "row-level AEAD binds master_key, store_id, full composite key, nonce, and refs"
)]
pub(crate) fn seal_active_refs_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
    record_id: RecordId,
    nonce: [u8; 24],
    refs: &[RetentionRef],
) -> Result<Bytes, NodeError> {
    let mut pt_enc = Encoder::default();
    pt_enc.array(refs.len() as u64);
    for r in refs {
        r.encode(&mut pt_enc);
    }
    let pt = Zeroizing::new(pt_enc.into_bytes());
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = object_active_refs_aad(store_id, domain, object, scope, record_id);
    let boxed =
        aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt).map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(Bytes::from(enc.into_bytes()))
}

pub(crate) fn unseal_active_refs_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    scope: RefScope,
    record_id: RecordId,
    bytes: &[u8],
) -> Result<Vec<RetentionRef>, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = object_active_refs_aad(store_id, domain, object, scope, record_id);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(|_| {
        NodeError::Hal(HalError::Corrupt(
            "corrupt or transplanted object active refs row".into(),
        ))
    })?);
    let mut pt_dec = Decoder::new(&pt);
    let len = pt_dec
        .bounded_array_len_max(MAX_RETAINED_REFS_PER_RECORD)
        .map_err(KernelError::from)?;
    let mut out = Vec::new();
    for _ in 0..len {
        out.push(RetentionRef::decode(&mut pt_dec).map_err(KernelError::from)?);
    }
    pt_dec.finish().map_err(KernelError::from)?;
    Ok(out)
}

fn pending_manifest_aad(
    store_id: &[u8; 32],
    domain: AccessDomainId,
    chunk_id: BlobChunkId,
) -> [u8; 32] {
    domain_separated_hash(
        AAD_PENDING_MANIFEST,
        &[store_id, domain.as_bytes(), chunk_id.as_bytes()],
    )
}

pub(crate) fn seal_pending_manifest_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    nonce: [u8; 24],
    branch_ref: &ManifestBranchRef,
) -> Result<Bytes, NodeError> {
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = pending_manifest_aad(store_id, domain, branch_ref.chunk_id());
    let pt = Zeroizing::new(branch_ref.to_canonical_bytes());
    let boxed =
        aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt).map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(Bytes::from(enc.into_bytes()))
}

pub(crate) fn unseal_pending_manifest_row(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    expected_chunk_id: BlobChunkId,
    bytes: &[u8],
) -> Result<ManifestBranchRef, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = SymmetricKey::from_bytes(*master_key);
    let aad = pending_manifest_aad(store_id, domain, expected_chunk_id);
    let pt = Zeroizing::new(aead_decrypt(&key, &boxed, &aad).map_err(|_| {
        NodeError::Hal(HalError::Corrupt(
            "corrupt or transplanted pending manifest row".into(),
        ))
    })?);
    let branch_ref = ManifestBranchRef::from_canonical_bytes(&pt).map_err(KernelError::from)?;
    if branch_ref.chunk_id() != expected_chunk_id || branch_ref.domain_id() != domain {
        return Err(NodeError::Hal(HalError::Corrupt(
            "pending manifest row binding mismatch".into(),
        )));
    }
    Ok(branch_ref)
}

/// Authenticated row persisted in `NS_RECORDS[(domain, object, record_id)]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredRecordRowV1 {
    pub signed: SignedRecordV1,
    pub meta: RecordMetaV1,
    pub auth_tag: [u8; 32],
}

fn compute_record_row_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    object: ObjectId,
    record_id: RecordId,
    meta: &RecordMetaV1,
) -> [u8; 32] {
    let meta_bytes = meta.to_canonical_bytes();
    domain_separated_hash(
        MAC_RECORD_ROW,
        &[
            master_key,
            store_id,
            domain.as_bytes(),
            object.as_bytes(),
            record_id.as_bytes(),
            &meta_bytes,
        ],
    )
}

impl StoredRecordRowV1 {
    pub fn new_authenticated(
        master_key: &[u8; 32],
        store_id: &[u8; 32],
        signed: SignedRecordV1,
        meta: RecordMetaV1,
    ) -> Self {
        let auth_tag = compute_record_row_mac(
            master_key,
            store_id,
            meta.domain,
            meta.object,
            meta.record_id,
            &meta,
        );
        Self {
            signed,
            meta,
            auth_tag,
        }
    }

    pub fn verify_authenticated(
        &self,
        master_key: &[u8; 32],
        store_id: &[u8; 32],
        expected_domain: AccessDomainId,
        expected_object: ObjectId,
        expected_rid: RecordId,
    ) -> Result<(), NodeError> {
        let actual_rid = self.signed.record_id();
        if actual_rid != expected_rid
            || self.meta.record_id != expected_rid
            || self.signed.context.domain != expected_domain
            || self.meta.domain != expected_domain
            || self.signed.context.object != expected_object
            || self.meta.object != expected_object
            || self.meta.author != self.signed.context.author
            || self.meta.policy_phase != self.signed.context.policy_phase
        {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt record row binding mismatch".into(),
            )));
        }
        let expected_tag = compute_record_row_mac(
            master_key,
            store_id,
            expected_domain,
            expected_object,
            expected_rid,
            &self.meta,
        );
        if !ct_eq_32(&self.auth_tag, &expected_tag) {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt record row mac mismatch".into(),
            )));
        }
        Ok(())
    }
}

impl WireValue for StoredRecordRowV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.signed.encode(encoder);
        self.meta.encode(encoder);
        encoder.bytes(&self.auth_tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, replica_kernel::DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            signed: SignedRecordV1::decode(decoder)?,
            meta: RecordMetaV1::decode(decoder)?,
            auth_tag: decoder.fixed_bytes()?,
        })
    }
}

/// Persisted `NS_PENDING_DEPS[RecordId]` row enabling crash-safe GC gating & dependency cascades.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredPendingDepV1 {
    pub domain: AccessDomainId,
    pub policy_phase: DomainControlId,
    pub missing_parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
}

impl WireValue for StoredPendingDepV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.policy_phase.encode(encoder);
        self.missing_parents.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, replica_kernel::DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            policy_phase: DomainControlId::decode(decoder)?,
            missing_parents: BoundedCanonicalSet::decode(decoder)?,
        })
    }
}

pub(crate) fn encode_key_shard_bundle(
    shard: &KeyShardV1,
    proof: &KeyShardInclusionProofV1,
) -> Vec<u8> {
    let mut enc = Encoder::with_capacity(256);
    enc.array(3);
    SchemaVersion.encode(&mut enc);
    shard.encode(&mut enc);
    proof.encode(&mut enc);
    enc.into_bytes()
}

pub(crate) fn decode_key_shard_bundle(
    raw: &[u8],
) -> Result<(KeyShardV1, KeyShardInclusionProofV1), NodeError> {
    let mut dec = Decoder::new(raw);
    dec.array(3).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let shard = KeyShardV1::decode(&mut dec).map_err(KernelError::from)?;
    let proof = KeyShardInclusionProofV1::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    Ok((shard, proof))
}

pub(crate) fn encode_local_work(entry: &LocalWorkEntry) -> Bytes {
    let mut enc = Encoder::with_capacity(256);
    enc.array(3);
    SchemaVersion.encode(&mut enc);
    entry.reason.encode(&mut enc);
    entry.record.encode(&mut enc);
    Bytes::from(enc.into_bytes())
}

pub(crate) fn decode_local_work(raw: &[u8]) -> Result<LocalWorkEntry, NodeError> {
    let mut dec = Decoder::new(raw);
    dec.array(3).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let reason = LocalWorkReason::decode(&mut dec).map_err(KernelError::from)?;
    let record = SignedRecordV1::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    Ok(LocalWorkEntry { reason, record })
}

// ==================== Persisted Incremental Range-Fingerprint Index ====================

const RECONCILE_TAG_DOMAIN_TOTAL: u8 = 0x00;
const RECONCILE_TAG_PREFIX_BUCKET: u8 = 0x01;
const RECONCILE_TAG_OBJECT_ACC: u8 = 0x02;

pub(crate) fn reconcile_domain_total_key(domain: AccessDomainId) -> Vec<u8> {
    let mut k = Vec::with_capacity(33);
    k.extend_from_slice(domain.as_bytes());
    k.push(RECONCILE_TAG_DOMAIN_TOTAL);
    k
}

pub(crate) fn reconcile_bucket_prefix(domain: AccessDomainId) -> Vec<u8> {
    let mut k = Vec::with_capacity(33);
    k.extend_from_slice(domain.as_bytes());
    k.push(RECONCILE_TAG_PREFIX_BUCKET);
    k
}

pub(crate) fn reconcile_bucket_key(domain: AccessDomainId, bucket: u8) -> Vec<u8> {
    let mut k = Vec::with_capacity(34);
    k.extend_from_slice(domain.as_bytes());
    k.push(RECONCILE_TAG_PREFIX_BUCKET);
    k.push(bucket);
    k
}

pub(crate) fn reconcile_object_key(domain: AccessDomainId, object: ObjectId) -> Vec<u8> {
    let mut k = Vec::with_capacity(65);
    k.extend_from_slice(domain.as_bytes());
    k.push(RECONCILE_TAG_OBJECT_ACC);
    k.extend_from_slice(object.as_bytes());
    k
}

pub(crate) fn record_index_bucket_prefix(domain: AccessDomainId, bucket: u8) -> Vec<u8> {
    let mut k = Vec::with_capacity(33);
    k.extend_from_slice(domain.as_bytes());
    k.push(bucket);
    k
}

pub(crate) fn encode_reconcile_accumulator(acc: replica_kernel::ReconcileAccumulator) -> Bytes {
    let limbs = acc.sum_limbs();
    let mut enc = Encoder::with_capacity(48);
    enc.array(6);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(acc.count());
    for limb in limbs {
        enc.unsigned(limb);
    }
    Bytes::from(enc.into_bytes())
}

pub(crate) fn decode_reconcile_accumulator(
    raw: &[u8],
) -> Result<replica_kernel::ReconcileAccumulator, NodeError> {
    let mut dec = Decoder::new(raw);
    dec.array(6).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let count = dec.unsigned().map_err(KernelError::from)?;
    let mut limbs = [0u64; 4];
    for limb in &mut limbs {
        *limb = dec.unsigned().map_err(KernelError::from)?;
    }
    dec.finish().map_err(KernelError::from)?;
    Ok(replica_kernel::ReconcileAccumulator::from_parts(
        limbs, count,
    ))
}
