//! Single-node durable engine (`LocalNode`) — the sole L2 -> L3 contract.
//!
//! Guarantees:
//! - Async Write/Sweep Serialization Gate + Persist-Before-Commit ordering: all kernel mutations
//!   validate on a staged copy, execute `commit_batch` + `flush_durable` FIRST, and ONLY commit
//!   in-memory state after durable persistence succeeds (zero memory/disk divergence on I/O failure).
//! - Monotonic `commit_seq` WAL (`NS_KERNEL_LOG`) for exact causal crash/restart replay.
//! - Domain-agnostic `pin_retention` / `release_retention_pin` with Fail-Closed Monotonic Clock TTL
//!   (persisted `boot_epoch`, immune to wall-clock jumps and cross-crash wall-clock skew).
//! - Concurrent-safe Mark-Commit-Sweep GC with `ObjectLease` protecting `commit_blob_write -> admit_record`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BlobChunkId, BlobCompressionPolicy, BlobRef,
    CanonicalSet, ChunkDescriptor, ChunkFingerprint, CipherObjectV1, Decoder, DeviceId,
    DeviceIdentity, DomainControlId, DomainControlRecordV1, DomainIndexKey, DomainState, Encoder,
    GcStepOutcome, HandshakeAuth, HandshakeHello, HpkePublicKey, Kernel, KernelError, LeaseId,
    LocalWorkEntry, ObjectId, ObjectLease, ObjectNonce, PeerHandshakeInitiator,
    PeerHandshakeResponder, PhaseSecret, RecordId, RecordPlaintextV1, RefScope, RetentionPin, Role,
    SchemaVersion, SignedRecordV1, UserControlRecordV1, UserId, VerifiedPeerLink, WireValue,
    derive_content_hash, read_blob_range, seal_chunk,
};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::hal::{
    EnvPort, HalError, KeyPort, KeyRange, KvNamespace, KvWriteOp, PageCursor, RawNetPort,
    RawStorePort,
};

const NS_META: KvNamespace = KvNamespace::Kernel(0);
const NS_KERNEL_LOG: KvNamespace = KvNamespace::Kernel(1);
const NS_RETENTION_PIN: KvNamespace = KvNamespace::Kernel(2);

const META_KEY_BOOT_EPOCH: &[u8] = b"boot_epoch";
const META_KEY_STORE_ID: &[u8] = b"store_id_v1";
const META_KEY_SEALED_DEVICE: &[u8] = b"sealed_device_v1";
const AAD_SEALED_DEVICE: &[u8] = b"noosalt/substrate/sealed-device/v1";
const AAD_SEALED_LOCAL_KV: &[u8] = b"noosalt/substrate/local-kv/v1";
const FABRIC_BUCKET_LOCAL_KV: u8 = 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeError {
    Kernel(KernelError),
    Hal(HalError),
    Locked,
    SessionNotFound,
    QuotaExceeded,
}

impl From<KernelError> for NodeError {
    fn from(value: KernelError) -> Self {
        Self::Kernel(value)
    }
}

impl From<HalError> for NodeError {
    fn from(value: HalError) -> Self {
        Self::Hal(value)
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}

/// Restricted write operation scoped exclusively to `KvNamespace::Fabric(ns)`.
/// Prevents L3 from ever bypassing `Kernel::accept_record` to mutate `KvNamespace::Kernel`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricKvOp {
    Put {
        bucket: u8,
        key: Vec<u8>,
        value: Bytes,
    },
    Delete {
        bucket: u8,
        key: Vec<u8>,
    },
}

impl FabricKvOp {
    fn into_kv_op(self) -> KvWriteOp {
        match self {
            Self::Put { bucket, key, value } => KvWriteOp::Put {
                ns: KvNamespace::Fabric(bucket),
                key,
                value,
            },
            Self::Delete { bucket, key } => KvWriteOp::Delete {
                ns: KvNamespace::Fabric(bucket),
                key,
            },
        }
    }
}

/// Scoped L3 KV handle restricting reads and writes to `KvNamespace::Fabric`.
#[derive(Clone)]
pub struct FabricKv {
    store: Arc<dyn RawStorePort>,
}

impl FabricKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Fabric(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<FabricKvOp>) -> Result<(), NodeError> {
        let kv_ops = ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    pub async fn scan_prefix(
        &self,
        bucket: u8,
        prefix: Vec<u8>,
        cursor: Option<PageCursor>,
        limit: u32,
    ) -> Result<crate::hal::KvPage, NodeError> {
        Ok(self
            .store
            .scan_range(
                KvNamespace::Fabric(bucket),
                KeyRange { prefix },
                cursor,
                limit,
            )
            .await?)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobWriteSessionId(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobStorageStats {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

/// Domain-agnostic L3 -> L2 persistent retention request (P0-3 + P1-4.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPinRequest {
    pub pin_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    /// Strictly monotonic duration in milliseconds (never tied to untrusted wall-clock).
    pub ttl_ms: u64,
}

/// Receipt returned by `LocalNode::pin_retention` ONLY AFTER durable `commit_batch` + `flush_durable`.
/// L3 MUST hold this receipt before signing any `DurableAckV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPinReceipt {
    pub pin_id: RecordId,
    pub generation: u64,
    pub remaining_ttl_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipsQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub cursor: Option<RecordId>,
    pub limit: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummary {
    pub record_id: RecordId,
    pub causal_height: u64,
    pub scope: RefScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummaryPage {
    pub items: Vec<RecordSummary>,
    pub next_cursor: Option<RecordId>,
    pub snapshot_rev: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserDeviceSummary {
    pub device: DeviceId,
    pub endpoint: Option<replica_kernel::EndpointId>,
    pub is_management_host: bool,
    pub is_retired: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub causal_height: u64,
    pub scope: RefScope,
}

struct ActiveBlobSession {
    domain: AccessDomainId,
    policy: BlobCompressionPolicy,
    tail: Vec<u8>,
    chunks: Vec<ChunkDescriptor>,
    staged_new_chunks: Vec<(ChunkDescriptor, u64)>,
    staged_dedup: BTreeMap<(DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    total_logical: u64,
    total_physical: u64,
    pending_added_logical: u64,
    lease_id: LeaseId,
}

struct NodeKernelState {
    unlocked: bool,
    initialized: bool,
    store_id: [u8; 32],
    master_key: Option<Zeroizing<[u8; 32]>>,
    local_device: Option<DeviceIdentity>,
    boot_epoch: u64,
    next_commit_seq: u64,
    kernel: Kernel,
    snapshot_rev: u64,
    next_session_id: u64,
    blob_sessions: BTreeMap<BlobWriteSessionId, ActiveBlobSession>,
    /// Per-(domain, phase) plaintext fingerprint dedup index.
    dedup_index: BTreeMap<(AccessDomainId, DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    /// Tracks physical byte sizes of stored chunks for exact quota accounting & GC decrement.
    chunk_physical_sizes: BTreeMap<BlobChunkId, u64>,
    /// Physical storage quota limit in bytes (None = unlimited).
    physical_quota_bytes: Option<u64>,
    storage_stats: BlobStorageStats,
}

/// Chronological kernel WAL entry persisted in `NS_KERNEL_LOG` under BE `commit_seq: u64`.
/// S1: `PhaseSecret` is NEVER persisted in plaintext; it is AEAD-sealed under the `KeyPort`
/// master key with AAD bound to `(store_id, purpose, domain, phase)`.
enum KernelLogEntryV1 {
    UserControl(UserControlRecordV1),
    DomainControl(DomainControlRecordV1),
    PhaseSecret {
        domain: AccessDomainId,
        phase: DomainControlId,
        sealed: replica_kernel::AeadBox,
    },
    AdmittedRecord(SignedRecordV1),
    LocalWork(LocalWorkEntry),
}

impl KernelLogEntryV1 {
    fn encode_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::default();
        match self {
            Self::UserControl(r) => {
                enc.array(3);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(0);
                r.encode(&mut enc);
            }
            Self::DomainControl(r) => {
                enc.array(3);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(1);
                r.encode(&mut enc);
            }
            Self::PhaseSecret {
                domain,
                phase,
                sealed,
            } => {
                enc.array(5);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(2);
                domain.encode(&mut enc);
                phase.encode(&mut enc);
                sealed.encode(&mut enc);
            }
            Self::AdmittedRecord(r) => {
                enc.array(3);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(3);
                r.encode(&mut enc);
            }
            Self::LocalWork(w) => {
                enc.array(6);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(4);
                w.domain.encode(&mut enc);
                w.object.encode(&mut enc);
                enc.unsigned(local_work_reason_code(w.reason));
                w.record.encode(&mut enc);
            }
        }
        enc.into_bytes()
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, NodeError> {
        let mut dec = Decoder::new(bytes);
        let len = dec.bounded_array_len_max(6).map_err(KernelError::from)?;
        SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
        let tag = dec.unsigned().map_err(KernelError::from)?;
        let out = match (tag, len) {
            (0, 3) => {
                Self::UserControl(UserControlRecordV1::decode(&mut dec).map_err(KernelError::from)?)
            }
            (1, 3) => Self::DomainControl(
                DomainControlRecordV1::decode(&mut dec).map_err(KernelError::from)?,
            ),
            (2, 5) => {
                let domain = AccessDomainId::decode(&mut dec).map_err(KernelError::from)?;
                let phase = DomainControlId::decode(&mut dec).map_err(KernelError::from)?;
                let sealed =
                    replica_kernel::AeadBox::decode(&mut dec).map_err(KernelError::from)?;
                Self::PhaseSecret {
                    domain,
                    phase,
                    sealed,
                }
            }
            (3, 3) => {
                Self::AdmittedRecord(SignedRecordV1::decode(&mut dec).map_err(KernelError::from)?)
            }
            (4, 6) => {
                let domain = AccessDomainId::decode(&mut dec).map_err(KernelError::from)?;
                let object = ObjectId::decode(&mut dec).map_err(KernelError::from)?;
                let reason = decode_local_work_reason(dec.unsigned().map_err(KernelError::from)?);
                let record = SignedRecordV1::decode(&mut dec).map_err(KernelError::from)?;
                Self::LocalWork(LocalWorkEntry {
                    domain,
                    object,
                    reason,
                    record,
                })
            }
            _ => return Err(KernelError::Decode(replica_kernel::DecodeError::InvalidValue).into()),
        };
        dec.finish().map_err(KernelError::from)?;
        Ok(out)
    }
}

const fn local_work_reason_code(err: KernelError) -> u64 {
    match err {
        KernelError::DomainFrozen => 1,
        KernelError::PreRotationBarrierActive => 2,
        KernelError::ClosedPhase => 3,
        _ => 0,
    }
}

const fn decode_local_work_reason(code: u64) -> KernelError {
    match code {
        1 => KernelError::DomainFrozen,
        2 => KernelError::PreRotationBarrierActive,
        3 => KernelError::ClosedPhase,
        _ => KernelError::PreRotationBarrierActive,
    }
}

fn encode_u64_meta(val: u64) -> Bytes {
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(val);
    Bytes::from(enc.into_bytes())
}

fn decode_u64_meta(bytes: &[u8]) -> Result<u64, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let v = dec.unsigned().map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    Ok(v)
}

fn encode_retention_pin(pin: &RetentionPin) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(6);
    SchemaVersion.encode(&mut enc);
    pin.pin_id.encode(&mut enc);
    enc.unsigned(pin.remaining_ttl_ms);
    enc.unsigned(pin.checkpoint_boot_epoch);
    enc.unsigned(pin.checkpoint_mono_ms);
    enc.array(pin.protected_chunks.len() as u64);
    for id in &pin.protected_chunks {
        id.encode(&mut enc);
    }
    enc.into_bytes()
}

fn decode_retention_pin(bytes: &[u8]) -> Result<RetentionPin, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(6).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let pin_id = RecordId::decode(&mut dec).map_err(KernelError::from)?;
    let remaining_ttl_ms = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_boot_epoch = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_mono_ms = dec.unsigned().map_err(KernelError::from)?;
    let n = dec
        .bounded_array_len_max(16_384)
        .map_err(KernelError::from)?;
    let mut protected_chunks = BTreeSet::new();
    for _ in 0..n {
        protected_chunks.insert(BlobChunkId::decode(&mut dec).map_err(KernelError::from)?);
    }
    dec.finish().map_err(KernelError::from)?;
    Ok(RetentionPin {
        pin_id,
        protected_chunks,
        remaining_ttl_ms,
        checkpoint_boot_epoch,
        checkpoint_mono_ms,
    })
}

pub struct LocalNode {
    net: Arc<dyn RawNetPort>,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
    /// Single Async Write/Sweep Serialization Gate (P0-1 + P1-4.4).
    write_sweep_gate: AsyncMutex<()>,
    inner: Mutex<NodeKernelState>,
}

fn device_identity_aad(store_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Vec::with_capacity(AAD_SEALED_DEVICE.len() + 32);
    h.extend_from_slice(AAD_SEALED_DEVICE);
    h.extend_from_slice(store_id);
    *derive_content_hash(&h).as_bytes()
}

fn local_kv_aad(store_id: &[u8; 32], key: &[u8]) -> [u8; 32] {
    let mut h = Vec::with_capacity(AAD_SEALED_LOCAL_KV.len() + 32 + key.len());
    h.extend_from_slice(AAD_SEALED_LOCAL_KV);
    h.extend_from_slice(store_id);
    h.extend_from_slice(key);
    *derive_content_hash(&h).as_bytes()
}

fn seal_device_identity(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    nonce: [u8; 24],
    user_id: UserId,
    device_seed: &[u8; 32],
) -> Result<Vec<u8>, NodeError> {
    let mut pt = Zeroizing::new(Vec::with_capacity(64));
    pt.extend_from_slice(user_id.as_bytes());
    pt.extend_from_slice(device_seed);
    let key = replica_kernel::SymmetricKey::from_bytes(*master_key);
    let aad = device_identity_aad(store_id);
    let boxed = replica_kernel::aead_encrypt(&key, ObjectNonce::from_bytes(nonce), &aad, &pt)
        .map_err(KernelError::from)?;
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    boxed.encode(&mut enc);
    Ok(enc.into_bytes())
}

fn unseal_device_identity(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    bytes: &[u8],
) -> Result<DeviceIdentity, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let boxed = replica_kernel::AeadBox::decode(&mut dec).map_err(KernelError::from)?;
    dec.finish().map_err(KernelError::from)?;
    let key = replica_kernel::SymmetricKey::from_bytes(*master_key);
    let aad = device_identity_aad(store_id);
    let pt = Zeroizing::new(
        replica_kernel::aead_decrypt(&key, &boxed, &aad).map_err(KernelError::from)?,
    );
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

fn phase_secret_aad(
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
) -> [u8; 32] {
    replica_kernel::domain_separated_hash(
        b"noosalt/node-phase-secret/v1",
        &[store_id, domain.as_bytes(), phase.as_bytes()],
    )
}

fn seal_phase_secret(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
    nonce: [u8; 24],
    secret: &PhaseSecret,
) -> Result<replica_kernel::AeadBox, NodeError> {
    let key = replica_kernel::SymmetricKey::from_bytes(*master_key);
    let aad = phase_secret_aad(store_id, domain, phase);
    Ok(replica_kernel::aead_encrypt(
        &key,
        ObjectNonce::from_bytes(nonce),
        &aad,
        secret.expose_secret(),
    )
    .map_err(KernelError::from)?)
}

fn unseal_phase_secret(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    domain: AccessDomainId,
    phase: DomainControlId,
    sealed: &replica_kernel::AeadBox,
) -> Result<PhaseSecret, NodeError> {
    let key = replica_kernel::SymmetricKey::from_bytes(*master_key);
    let aad = phase_secret_aad(store_id, domain, phase);
    let pt = Zeroizing::new(
        replica_kernel::aead_decrypt(&key, sealed, &aad).map_err(KernelError::from)?,
    );
    let raw: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| KernelError::Decode(replica_kernel::DecodeError::InvalidValue))?;
    Ok(PhaseSecret::from_bytes(raw))
}

impl LocalNode {
    /// Boots a single-node durable engine with an explicit `DeviceIdentity` (tests & CLI/DST).
    pub async fn boot_from_store(
        local_device: DeviceIdentity,
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        Self::boot_internal(Some(local_device), net, store, key_port, env).await
    }

    /// Opens a single-node durable engine from `RawStorePort`, automatically unsealing any
    /// persisted `DeviceIdentity` under `KeyPort` or remaining uninitialized (`Locked`) until
    /// `initialize_identity` or `adopt_device_identity` is called.
    pub async fn open_store(
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        Self::boot_internal(None, net, store, key_port, env).await
    }

    async fn boot_internal(
        explicit_device: Option<DeviceIdentity>,
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        let master_key = key_port.load_or_create_master_key().await?;

        // 1. Advance monotonic boot_epoch & ensure durable store_id FIRST (so device AAD binds store_id)
        let prev_boot = match store.get(NS_META, META_KEY_BOOT_EPOCH).await? {
            Some(bytes) => decode_u64_meta(&bytes)?,
            None => 0,
        };
        let boot_epoch = prev_boot.saturating_add(1);
        let boot_mono = env.monotonic_ms();
        let (store_id, store_id_is_new) = match store.get(NS_META, META_KEY_STORE_ID).await? {
            Some(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                (arr, false)
            }
            _ => {
                let mut arr = [0u8; 32];
                env.fill_random(&mut arr);
                (arr, true)
            }
        };

        let persisted_sealed = store.get(NS_META, META_KEY_SEALED_DEVICE).await?;
        let initialized = explicit_device.is_some() || persisted_sealed.is_some();
        let local_device = match explicit_device {
            Some(dev) => Some(dev),
            None => match persisted_sealed {
                Some(bytes) => Some(unseal_device_identity(&master_key, &store_id, &bytes)?),
                None => None,
            },
        };
        let unlocked = local_device.is_some();

        // 2. Replay chronological kernel WAL in exact commit_seq order
        let mut kernel = Kernel::default();
        let mut max_seq: u64 = 0;
        let log_entries = Self::scan_all_ns(&store, NS_KERNEL_LOG).await?;
        for (key, val) in log_entries {
            if key.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&key);
                max_seq = max_seq.max(u64::from_be_bytes(arr));
            }
            match KernelLogEntryV1::decode_bytes(&val)? {
                KernelLogEntryV1::UserControl(r) => {
                    kernel.apply_user_control(r)?;
                }
                KernelLogEntryV1::DomainControl(r) => {
                    let _ = kernel.apply_domain_control(r)?;
                }
                KernelLogEntryV1::PhaseSecret {
                    domain,
                    phase,
                    sealed,
                } => {
                    if unlocked {
                        let secret =
                            unseal_phase_secret(&master_key, &store_id, domain, phase, &sealed)?;
                        kernel.register_phase_secret(domain, phase, secret)?;
                    }
                }
                KernelLogEntryV1::AdmittedRecord(r) => {
                    let _ = kernel.accept_record(r, AdmissionOrigin::Remote);
                }
                KernelLogEntryV1::LocalWork(w) => {
                    kernel.local_works.push(w);
                }
            }
        }

        // 3. Restore & re-anchor RetentionPins (Fail-Closed Monotonic Clock TTL: never advance across reboot!)
        let mut boot_ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_BOOT_EPOCH.to_vec(),
            value: encode_u64_meta(boot_epoch),
        }];
        if store_id_is_new {
            boot_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_STORE_ID.to_vec(),
                value: Bytes::copy_from_slice(&store_id),
            });
        }
        for (key, val) in Self::scan_all_ns(&store, NS_RETENTION_PIN).await? {
            let mut pin = decode_retention_pin(&val)?;
            if pin.remaining_ttl_ms > 0 {
                pin.reanchor(boot_epoch, boot_mono);
                boot_ops.push(KvWriteOp::Put {
                    ns: NS_RETENTION_PIN,
                    key,
                    value: Bytes::from(encode_retention_pin(&pin)),
                });
                kernel.register_retention_pin(pin);
            }
        }
        store.commit_batch(boot_ops).await?;
        store.flush_durable().await?;

        // 4. Reconstruct physical chunk accounting
        let mut chunk_physical_sizes = BTreeMap::new();
        let mut physical_bytes: u64 = 0;
        for cid in store.list_blob_chunk_ids().await? {
            if let Some(raw) = store.get_blob_chunk(cid).await? {
                let len = raw.len() as u64;
                chunk_physical_sizes.insert(cid, len);
                physical_bytes = physical_bytes.saturating_add(len);
            }
        }

        Ok(Arc::new(Self {
            net,
            store,
            key_port,
            env,
            write_sweep_gate: AsyncMutex::new(()),
            inner: Mutex::new(NodeKernelState {
                unlocked,
                initialized,
                store_id,
                master_key: Some(master_key),
                local_device,
                boot_epoch,
                next_commit_seq: max_seq.saturating_add(1),
                kernel,
                snapshot_rev: 1,
                next_session_id: 1,
                blob_sessions: BTreeMap::new(),
                dedup_index: BTreeMap::new(),
                chunk_physical_sizes,
                physical_quota_bytes: None,
                storage_stats: BlobStorageStats {
                    logical_bytes: 0,
                    physical_bytes,
                },
            }),
        }))
    }

    async fn scan_all_ns(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = store
                .scan_range(ns, KeyRange::default(), cursor, 256)
                .await?;
            out.extend(page.entries);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(out)
    }

    pub fn raw_net(&self) -> Arc<dyn RawNetPort> {
        Arc::clone(&self.net)
    }

    pub fn env(&self) -> Arc<dyn EnvPort> {
        Arc::clone(&self.env)
    }

    pub fn fabric_kv(&self) -> FabricKv {
        FabricKv {
            store: Arc::clone(&self.store),
        }
    }

    /// Queries the underlying storage driver for observable free storage bytes, if available.
    pub async fn available_storage_bytes(&self) -> Option<u64> {
        self.store.available_storage_bytes().await
    }

    /// Returns `true` if this store already has an active or persisted device identity (even while locked).
    pub async fn has_persisted_identity(&self) -> Result<bool, NodeError> {
        if self.local_user_opt().is_some() {
            return Ok(true);
        }
        Ok(self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some())
    }

    /// Evaluates object-level write authorization (`WritePolicy` + active `WriteGrant` + freeze barrier)
    /// for live `EphemeralClass::EditDelta` validation.
    pub fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(guard.kernel.can_user_edit_object(domain, object, user))
    }

    pub fn boot_epoch(&self) -> Result<u64, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.boot_epoch)
    }

    pub fn store_id_bytes(&self) -> [u8; 32] {
        self.inner.lock().map(|g| g.store_id).unwrap_or([0u8; 32])
    }

    /// Reads an AEAD-sealed local KV entry from `KvNamespace::Fabric(8)` using the node master key.
    pub async fn get_sealed_local_kv(&self, key: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (
                guard.master_key.clone().ok_or(NodeError::Locked)?,
                guard.store_id,
            )
        };
        let Some(raw) = self
            .store
            .get(KvNamespace::Fabric(FABRIC_BUCKET_LOCAL_KV), key)
            .await?
        else {
            return Ok(None);
        };
        let mut dec = Decoder::new(&raw);
        dec.array(2).map_err(KernelError::from)?;
        SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
        let boxed = replica_kernel::AeadBox::decode(&mut dec).map_err(KernelError::from)?;
        dec.finish().map_err(KernelError::from)?;
        let aad = local_kv_aad(&store_id, key);
        let sym = replica_kernel::SymmetricKey::from_bytes(*master_key);
        let pt = replica_kernel::aead_decrypt(&sym, &boxed, &aad).map_err(KernelError::from)?;
        Ok(Some(pt.to_vec()))
    }

    /// Seals and durably writes a local KV entry under the node master key in `KvNamespace::Fabric(8)`.
    pub async fn put_sealed_local_kv(&self, key: &[u8], value: &[u8]) -> Result<(), NodeError> {
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (
                guard.master_key.clone().ok_or(NodeError::Locked)?,
                guard.store_id,
            )
        };
        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let aad = local_kv_aad(&store_id, key);
        let sym = replica_kernel::SymmetricKey::from_bytes(*master_key);
        let boxed = replica_kernel::aead_encrypt(&sym, ObjectNonce::from_bytes(nonce), &aad, value)
            .map_err(KernelError::from)?;
        let mut enc = Encoder::default();
        enc.array(2);
        SchemaVersion.encode(&mut enc);
        boxed.encode(&mut enc);
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Fabric(FABRIC_BUCKET_LOCAL_KV),
                key: key.to_vec(),
                value: Bytes::from(enc.into_bytes()),
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    /// Deletes a local KV entry from `KvNamespace::Fabric(8)`.
    pub async fn delete_sealed_local_kv(&self, key: &[u8]) -> Result<(), NodeError> {
        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if guard.master_key.is_none() {
                return Err(NodeError::Locked);
            }
        }
        self.store
            .commit_batch(vec![KvWriteOp::Delete {
                ns: KvNamespace::Fabric(FABRIC_BUCKET_LOCAL_KV),
                key: key.to_vec(),
            }])
            .await?;
        self.store.flush_durable().await?;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.unlocked && g.local_device.is_some())
            .unwrap_or(false)
    }

    pub fn local_user_opt(&self) -> Option<UserId> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.local_device.as_ref().map(|d| d.user_id))
    }

    pub fn local_device_opt(&self) -> Option<DeviceId> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.local_device.as_ref().map(|d| d.device_id))
    }

    pub fn local_device(&self) -> Result<DeviceIdentity, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        guard.local_device.clone().ok_or(NodeError::Locked)
    }

    /// Initializes a brand-new user identity and first device on an uninitialized store,
    /// sealing the device seed under `KeyPort` and committing genesis `UserControlRecordV1`s.
    pub async fn initialize_identity(
        &self,
        user: &replica_kernel::UserIdentity,
        device_seed: [u8; 32],
    ) -> Result<DeviceIdentity, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        // P0-4: Refuse identity initialization on ANY already-initialized node (even while locked!).
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if guard.initialized || guard.local_device.is_some() {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            (guard.master_key.clone(), guard.store_id)
        };
        let master_key = match master_key {
            Some(k) => k,
            None => self.key_port.load_or_create_master_key().await?,
        };
        let device = DeviceIdentity::from_seed(user.user_id, device_seed);
        let endpoint = self.net.local_endpoint_id();

        let (mut staged, mut seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.next_commit_seq)
        };
        let r0 = UserControlRecordV1::sign(
            user,
            0,
            replica_kernel::UserControlOp::AuthorizeDevice {
                device: device.device_id,
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        let r1 = UserControlRecordV1::sign(
            user,
            1,
            replica_kernel::UserControlOp::SetDeviceEndpoint {
                device: device.device_id,
                endpoint,
            },
        );
        let r2 = UserControlRecordV1::sign(
            user,
            2,
            replica_kernel::UserControlOp::SetManagementHost {
                device: device.device_id,
            },
        );
        staged.apply_user_control(r0.clone())?;
        staged.apply_user_control(r1.clone())?;
        staged.apply_user_control(r2.clone())?;

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed =
            seal_device_identity(&master_key, &store_id, nonce, user.user_id, &device_seed)?;
        let mut ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_DEVICE.to_vec(),
            value: Bytes::from(sealed),
        }];
        for rec in [r0, r1, r2] {
            ops.push(KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: seq.to_be_bytes().to_vec(),
                value: Bytes::from(KernelLogEntryV1::UserControl(rec).encode_bytes()),
            });
            seq = seq.saturating_add(1);
        }
        self.store.commit_batch(ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.master_key = Some(master_key);
        guard.local_device = Some(device.clone());
        guard.initialized = true;
        guard.unlocked = true;
        guard.kernel = staged;
        guard.next_commit_seq = seq;
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(device)
    }

    /// Persists an enrolled/recovered `DeviceIdentity` and commits its user control chain
    /// (and optional bootstrapped domains/phase secrets) atomically to storage.
    pub async fn adopt_device_identity(
        &self,
        user_id: UserId,
        device_seed: [u8; 32],
        user_controls: Vec<UserControlRecordV1>,
        domains: Vec<replica_kernel::DomainBootstrapBundle>,
    ) -> Result<DeviceIdentity, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        // P0-4: Refuse adopting a new identity on ANY already-initialized node (even while locked!).
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if guard.initialized || guard.local_device.is_some() {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            (guard.master_key.clone(), guard.store_id)
        };
        let master_key = match master_key {
            Some(k) => k,
            None => self.key_port.load_or_create_master_key().await?,
        };
        let device = DeviceIdentity::from_seed(user_id, device_seed);

        let (mut staged, mut seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.next_commit_seq)
        };

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed = seal_device_identity(&master_key, &store_id, nonce, user_id, &device_seed)?;
        let mut ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_DEVICE.to_vec(),
            value: Bytes::from(sealed),
        }];

        for uc in user_controls {
            staged.apply_user_control(uc.clone())?;
            ops.push(KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: seq.to_be_bytes().to_vec(),
                value: Bytes::from(KernelLogEntryV1::UserControl(uc).encode_bytes()),
            });
            seq = seq.saturating_add(1);
        }
        // Verify that the adopted UserControl chain actually authorizes `device` (never seal an unauthorized identity!).
        if !staged
            .users
            .get(&user_id)
            .is_some_and(|u| u.is_device_active(device.device_id))
        {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }

        // P1-11: Sort root domains BEFORE managed child domains so child Genesis never fails with MissingParentControlAnchor.
        let mut root_bundles = Vec::new();
        let mut child_bundles = Vec::new();
        for bundle in domains {
            let is_child = bundle.0.first().is_some_and(|dc| {
                matches!(
                    &dc.op,
                    replica_kernel::DomainControlOp::Genesis { spec, .. } if spec.parent_domain.is_some()
                )
            });
            if is_child {
                child_bundles.push(bundle);
            } else {
                root_bundles.push(bundle);
            }
        }
        for (ctrls, secrets) in root_bundles.into_iter().chain(child_bundles) {
            let Some(expected_domain) = ctrls.first().map(|dc| dc.domain) else {
                continue;
            };
            for dc in ctrls {
                if dc.domain != expected_domain {
                    return Err(NodeError::Kernel(KernelError::InvalidControlChain));
                }
                let _ = staged.apply_domain_control(dc.clone())?;
                ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(KernelLogEntryV1::DomainControl(dc).encode_bytes()),
                });
                seq = seq.saturating_add(1);
            }
            for (phase, raw) in secrets {
                let secret = PhaseSecret::from_bytes(raw);
                staged.register_phase_secret(expected_domain, phase, secret.clone())?;
                let mut p_nonce = [0u8; 24];
                self.env.fill_random(&mut p_nonce);
                let sealed_phase = seal_phase_secret(
                    &master_key,
                    &store_id,
                    expected_domain,
                    phase,
                    p_nonce,
                    &secret,
                )?;
                ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(
                        KernelLogEntryV1::PhaseSecret {
                            domain: expected_domain,
                            phase,
                            sealed: sealed_phase,
                        }
                        .encode_bytes(),
                    ),
                });
                seq = seq.saturating_add(1);
            }
        }

        self.store.commit_batch(ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.master_key = Some(master_key);
        guard.local_device = Some(device.clone());
        guard.initialized = true;
        guard.unlocked = true;
        guard.kernel = staged;
        guard.next_commit_seq = seq;
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(device)
    }

    /// Signs and commits a `UserControlOp` by the local device (for management handover,
    /// pairing approval, endpoint update, or device retirement).
    pub async fn apply_local_user_control(
        &self,
        op: replica_kernel::UserControlOp,
    ) -> Result<UserControlRecordV1, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (device, mut staged, commit_seq, next_user_seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let dev = guard.local_device.clone().ok_or(NodeError::Locked)?;
            let next_u_seq = guard
                .kernel
                .users
                .get(&dev.user_id)
                .map_or(0, |st| st.records.len() as u64);
            (dev, guard.kernel.clone(), guard.next_commit_seq, next_u_seq)
        };
        let record = UserControlRecordV1::sign_by_device(&device, next_user_seq, op);
        staged.apply_user_control(record.clone())?;

        let value = Bytes::from(KernelLogEntryV1::UserControl(record.clone()).encode_bytes());
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: commit_seq.to_be_bytes().to_vec(),
                value,
            }])
            .await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.next_commit_seq = commit_seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(record)
    }

    pub fn user_devices(&self, user: UserId) -> Result<Vec<UserDeviceSummary>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(st) = guard.kernel.users.get(&user) else {
            return Ok(Vec::new());
        };
        Ok(st
            .active_devices
            .iter()
            .map(|(&device, &active)| UserDeviceSummary {
                device,
                endpoint: st.device_endpoints.get(&device).copied(),
                is_management_host: st.management_host == Some(device),
                is_retired: !active,
            })
            .collect())
    }

    pub fn user_control_records(
        &self,
        user: UserId,
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .users
            .get(&user)
            .map(|st| st.records.clone())
            .unwrap_or_default())
    }

    pub fn domain_all_phase_secrets(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<(DomainControlId, [u8; 32])>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(guard
            .kernel
            .phase_secrets
            .iter()
            .filter_map(|((d, cid), sec)| (*d == domain).then_some((*cid, *sec.expose_secret())))
            .collect())
    }

    /// Locks the node in-memory by zeroizing and dropping the master key, device signing key,
    /// active blob sessions, and domain phase secrets from RAM while keeping the persisted OS
    /// Keychain / Keystore entry intact so `unlock()` can restore the session.
    pub async fn lock(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.unlocked = false;
        guard.master_key = None;
        guard.local_device = None;
        let active_sessions = std::mem::take(&mut guard.blob_sessions);
        for (_, sess) in active_sessions {
            let _ = guard.kernel.release_object_lease(sess.lease_id);
        }
        guard.dedup_index.clear();
        guard.kernel.phase_secrets.clear();
        guard.kernel.objects.clear();
        guard.kernel.record_states.clear();
        guard.kernel.pending_dep_meta.clear();
        Ok(())
    }

    pub async fn unlock(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let key = self.key_port.load_or_create_master_key().await?;
        let store_id = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.store_id
        };
        let sealed = self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .ok_or(NodeError::Locked)?;
        let device = unseal_device_identity(&key, &store_id, &sealed)?;
        let log_entries = Self::scan_all_ns(&self.store, NS_KERNEL_LOG).await?;
        let mut restored_secrets = Vec::new();
        let mut restored_records = Vec::new();
        for (_, val) in log_entries {
            match KernelLogEntryV1::decode_bytes(&val)? {
                KernelLogEntryV1::PhaseSecret {
                    domain,
                    phase,
                    sealed,
                } => {
                    let secret = unseal_phase_secret(&key, &store_id, domain, phase, &sealed)?;
                    restored_secrets.push((domain, phase, secret));
                }
                KernelLogEntryV1::AdmittedRecord(r) => {
                    restored_records.push(r);
                }
                KernelLogEntryV1::UserControl(_)
                | KernelLogEntryV1::DomainControl(_)
                | KernelLogEntryV1::LocalWork(_) => {}
            }
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        for (domain, phase, secret) in restored_secrets {
            guard.kernel.register_phase_secret(domain, phase, secret)?;
        }
        for rec in restored_records {
            let _ = guard.kernel.accept_record(rec, AdmissionOrigin::Remote);
        }
        guard.master_key = Some(key);
        guard.local_device = Some(device);
        guard.initialized = true;
        guard.unlocked = true;
        Ok(())
    }

    pub fn set_physical_quota_bytes(&self, quota: Option<u64>) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.physical_quota_bytes = quota;
        Ok(())
    }

    pub fn storage_stats(&self) -> Result<BlobStorageStats, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.storage_stats)
    }

    // ==================== Handshake Verification Bridge (L2 -> L1) ====================

    pub fn start_handshake(
        &self,
        peer_meta: Vec<u8>,
    ) -> Result<(PeerHandshakeInitiator, HandshakeHello), NodeError> {
        let dev = self.local_device()?;
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeInitiator::start(&dev, nonce, peer_meta))
    }

    pub fn respond_handshake(
        &self,
        peer_meta: Vec<u8>,
        client_hello: HandshakeHello,
    ) -> Result<(PeerHandshakeResponder, HandshakeAuth), NodeError> {
        let dev = self.local_device()?;
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeResponder::respond(
            &dev,
            nonce,
            peer_meta,
            client_hello,
        ))
    }

    pub fn finish_initiator_handshake(
        &self,
        initiator: PeerHandshakeInitiator,
        server_auth: &HandshakeAuth,
    ) -> Result<(VerifiedPeerLink, replica_kernel::Ed25519Signature), NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let Some(ref local_device) = guard.local_device else {
            return Err(NodeError::Locked);
        };
        Ok(initiator.verify_server_and_finish(local_device, server_auth, &guard.kernel.users)?)
    }

    pub fn finish_responder_handshake(
        &self,
        responder: PeerHandshakeResponder,
        client_sig: &replica_kernel::Ed25519Signature,
    ) -> Result<VerifiedPeerLink, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(responder.verify_client_finish(client_sig, &guard.kernel.users)?)
    }

    // ==================== Persist-Before-Commit Control & Atomic Admission (P1-4.4) ====================

    pub async fn apply_user_control(&self, record: UserControlRecordV1) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (mut staged, seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.next_commit_seq)
        };
        staged.apply_user_control(record.clone())?;

        let value = Bytes::from(KernelLogEntryV1::UserControl(record).encode_bytes());
        self.store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: seq.to_be_bytes().to_vec(),
                value,
            }])
            .await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.next_commit_seq = seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    pub async fn apply_domain_control(
        &self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_control_with_fabric_ops(record, Vec::new())
            .await
    }

    pub async fn apply_domain_control_with_fabric_ops(
        &self,
        record: DomainControlRecordV1,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<DomainControlId, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (mut staged, seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.next_commit_seq)
        };
        let cid = staged.apply_domain_control(record.clone())?;

        let value = Bytes::from(KernelLogEntryV1::DomainControl(record).encode_bytes());
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: seq.to_be_bytes().to_vec(),
            value,
        });
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.next_commit_seq = seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(cid)
    }

    /// Pure read-only dry-run applying `controls` against a cloned kernel snapshot without
    /// mutating `LocalNode` or `RawStorePort`, returning `user`'s resulting effective role in `domain`.
    pub fn preview_domain_controls_effective_role(
        &self,
        domain: AccessDomainId,
        controls: &[DomainControlRecordV1],
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let mut staged = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            guard.kernel.clone()
        };
        for dc in controls {
            let _ = staged.apply_domain_control(dc.clone())?;
        }
        let Some(dom) = staged.domains.get(&domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis
            .parent_domain
            .and_then(|pid| staged.domains.get(&pid));
        Ok(dom.effective_role(user, parent))
    }

    pub async fn register_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<(), NodeError> {
        self.register_phase_secret_with_fabric_ops(domain, phase, secret, Vec::new())
            .await
    }

    pub async fn register_phase_secret_with_fabric_ops(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (mut staged, seq, master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let mk = guard.master_key.clone().ok_or(NodeError::Locked)?;
            (
                guard.kernel.clone(),
                guard.next_commit_seq,
                mk,
                guard.store_id,
            )
        };
        staged.register_phase_secret(domain, phase, secret.clone())?;

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed = seal_phase_secret(&master_key, &store_id, domain, phase, nonce, &secret)?;
        let value = Bytes::from(
            KernelLogEntryV1::PhaseSecret {
                domain,
                phase,
                sealed,
            }
            .encode_bytes(),
        );
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: seq.to_be_bytes().to_vec(),
            value,
        });
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.next_commit_seq = seq.saturating_add(1);
        Ok(())
    }

    /// Single ACID Persist-Before-Commit transaction combining `L1::Kernel::accept_record`,
    /// same-scope ref index update, and caller's restricted `FabricKvOp`s.
    pub async fn admit_record_with_fabric_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        fabric_ops_on_admit: Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        self.admit_record_with_outcome_ops(record, origin, |outcome| {
            if matches!(outcome, AcceptOutcome::Admitted { .. }) {
                fabric_ops_on_admit
            } else {
                Vec::new()
            }
        })
        .await
    }

    /// Generalized single ACID Persist-Before-Commit admission allowing L3 to bind outcome-dependent
    /// `FabricKvOp`s (e.g. atomic cursor advance + durable pending-dependency staging) to any
    /// `AcceptOutcome` inside the exact same `commit_batch` + `flush_durable` transaction.
    pub async fn admit_record_with_outcome_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        ops_for_outcome: impl FnOnce(&AcceptOutcome) -> Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (mut staged, seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            (guard.kernel.clone(), guard.next_commit_seq)
        };

        let outcome = staged.accept_record(record.clone(), origin);
        let mut kv_ops: Vec<KvWriteOp> = ops_for_outcome(&outcome)
            .into_iter()
            .map(FabricKvOp::into_kv_op)
            .collect();
        let mut advance_seq = false;

        match &outcome {
            AcceptOutcome::Admitted { .. } => {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(KernelLogEntryV1::AdmittedRecord(record).encode_bytes()),
                });
                advance_seq = true;
            }
            AcceptOutcome::RoutedToLocalWork(entry) => {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(
                        KernelLogEntryV1::LocalWork((**entry).clone()).encode_bytes(),
                    ),
                });
                advance_seq = true;
            }
            AcceptOutcome::PendingDependency { .. }
            | AcceptOutcome::DeterministicallyRejected(_) => {}
        }

        if !kv_ops.is_empty() {
            self.store.commit_batch(kv_ops).await?;
            self.store.flush_durable().await?;
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        if advance_seq {
            guard.next_commit_seq = seq.saturating_add(1);
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(outcome)
    }

    // ==================== Domain-Agnostic RetentionPin Contract (P0-3 + P1-4.2) ====================

    /// Registers a durable `RetentionPin` under the Async Write/Sweep Gate:
    /// 1. Validates `ttl_ms > 0`, physical existence of every chunk in `RawStorePort`, and quota;
    /// 2. Atomically commits `NS_RETENTION_PIN` + `fabric_ops` and calls `flush_durable` FIRST;
    /// 3. Commits in-memory `RetentionPinRoot`, bumps `retention_root_generation`, and returns receipt.
    pub async fn pin_retention(
        &self,
        req: RetentionPinRequest,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<RetentionPinReceipt, NodeError> {
        if req.ttl_ms == 0 {
            return Err(KernelError::InvalidRetentionPin.into());
        }
        let _gate = self.write_sweep_gate.lock().await;

        // Verify ALL requested chunks physically exist in RawStorePort!
        let chunk_list: Vec<BlobChunkId> = req.protected_chunks.iter().copied().collect();
        if !chunk_list.is_empty() {
            let present = self.store.has_blob_chunks(&chunk_list).await?;
            if !present.into_iter().all(|ok| ok) {
                return Err(KernelError::MissingBlobChunk.into());
            }
        }

        let (mut staged, boot_epoch) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            if let Some(quota) = guard.physical_quota_bytes
                && guard.storage_stats.physical_bytes > quota
            {
                return Err(NodeError::QuotaExceeded);
            }
            (guard.kernel.clone(), guard.boot_epoch)
        };

        let now_mono = self.env.monotonic_ms();
        let incoming = RetentionPin {
            pin_id: req.pin_id,
            protected_chunks: req.protected_chunks,
            remaining_ttl_ms: req.ttl_ms,
            checkpoint_boot_epoch: boot_epoch,
            checkpoint_mono_ms: now_mono,
        };
        let (merged_pin, generation) = staged.upsert_retention_pin(incoming, boot_epoch, now_mono);
        let encoded = Bytes::from(encode_retention_pin(&merged_pin));

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PIN,
            key: req.pin_id.as_bytes().to_vec(),
            value: encoded,
        });
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok(RetentionPinReceipt {
            pin_id: req.pin_id,
            generation,
            remaining_ttl_ms: merged_pin.remaining_ttl_ms,
        })
    }

    /// Explicitly releases a `RetentionPin` (Persist-Before-Commit inside Write/Sweep Gate).
    pub async fn release_retention_pin(
        &self,
        pin_id: RecordId,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mut staged = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.kernel.clone()
        };
        staged.release_retention_pin(pin_id);

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Delete {
            ns: NS_RETENTION_PIN,
            key: pin_id.as_bytes().to_vec(),
        });
        self.store.commit_batch(kv_ops).await?;
        self.store.flush_durable().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    /// Releases ONLY provably expired `RetentionPin`s from both `NS_RETENTION_PIN` and in-memory
    /// `RetentionPinRoot` alongside caller `fabric_ops` (Persist-Before-Commit; NEVER deletes
    /// active pins, prevents unbounded pin leaks and reboot resurrection).
    pub async fn release_expired_retention_pins(
        &self,
        pin_ids: &[RecordId],
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<usize, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let now_mono = self.env.monotonic_ms();
        let (mut staged, boot_epoch) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.boot_epoch)
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        let mut released_count: usize = 0;
        for &pin_id in pin_ids {
            let is_expired = staged
                .retention_pins
                .get(&pin_id)
                .is_some_and(|p| !p.is_active(boot_epoch, now_mono));
            if is_expired {
                staged.release_retention_pin(pin_id);
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_RETENTION_PIN,
                    key: pin_id.as_bytes().to_vec(),
                });
                released_count = released_count.saturating_add(1);
            }
        }

        if !kv_ops.is_empty() {
            self.store.commit_batch(kv_ops).await?;
            self.store.flush_durable().await?;
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        if released_count > 0 {
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(released_count)
    }

    /// Periodically persists monotonically elapsed TTL checkpoints for active `RetentionPin`s.
    pub async fn checkpoint_retention_pins(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let now_mono = self.env.monotonic_ms();
        let (mut staged, boot_epoch) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (guard.kernel.clone(), guard.boot_epoch)
        };
        let mut kv_ops = Vec::new();
        for pin in staged.retention_pins.values_mut() {
            pin.reanchor(boot_epoch, now_mono);
            kv_ops.push(KvWriteOp::Put {
                ns: NS_RETENTION_PIN,
                key: pin.pin_id.as_bytes().to_vec(),
                value: Bytes::from(encode_retention_pin(pin)),
            });
        }
        if !kv_ops.is_empty() {
            self.store.commit_batch(kv_ops).await?;
            self.store.flush_durable().await?;
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        Ok(())
    }

    /// Atomically persists a content-addressed opaque chunk alongside a fail-closed monotonic
    /// `RetentionPin` (monotonically extended if already active; NEVER truncated) and caller
    /// `FabricKvOp`s inside the Async Write/Sweep Gate (Persist-Before-Commit).
    /// Rejects with `NodeError::QuotaExceeded` without evicting any active `RetentionPin`.
    pub async fn put_pinned_opaque_chunk(
        &self,
        bytes: Bytes,
        pin_id: RecordId,
        ttl_ms: u64,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(BlobChunkId, RetentionPinReceipt), NodeError> {
        if ttl_ms == 0 {
            return Err(KernelError::InvalidRetentionPin.into());
        }
        let _gate = self.write_sweep_gate.lock().await;
        let chunk_id = BlobChunkId::from_bytes(*derive_content_hash(&bytes).as_bytes());
        let added_physical = bytes.len() as u64;

        let (mut staged, boot_epoch, is_new_chunk) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let is_new = !guard.chunk_physical_sizes.contains_key(&chunk_id);
            let projected = if is_new {
                guard
                    .storage_stats
                    .physical_bytes
                    .saturating_add(added_physical)
            } else {
                guard.storage_stats.physical_bytes
            };
            if let Some(quota) = guard.physical_quota_bytes
                && projected > quota
            {
                return Err(NodeError::QuotaExceeded);
            }
            (guard.kernel.clone(), guard.boot_epoch, is_new)
        };

        let now_mono = self.env.monotonic_ms();
        let mut protected_chunks = BTreeSet::new();
        protected_chunks.insert(chunk_id);
        let incoming = RetentionPin {
            pin_id,
            protected_chunks,
            remaining_ttl_ms: ttl_ms,
            checkpoint_boot_epoch: boot_epoch,
            checkpoint_mono_ms: now_mono,
        };
        let (merged_pin, generation) = staged.upsert_retention_pin(incoming, boot_epoch, now_mono);
        let encoded_pin = Bytes::from(encode_retention_pin(&merged_pin));

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PIN,
            key: pin_id.as_bytes().to_vec(),
            value: encoded_pin,
        });

        // Persist opaque chunk + RetentionPin + FabricKv + flush_durable FIRST; rollback new chunk on error!
        if is_new_chunk {
            self.store.put_blob_chunk(chunk_id, bytes).await?;
        }
        if let Err(err) = self.store.commit_batch(kv_ops).await {
            if is_new_chunk {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback of unreferenced new chunk on failed commit_batch"
                )]
                let _ = self.store.delete_blob_chunks(&[chunk_id]).await;
            }
            return Err(err.into());
        }
        if let Err(err) = self.store.flush_durable().await {
            if is_new_chunk {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback of unreferenced new chunk on failed flush_durable"
                )]
                let _ = self.store.delete_blob_chunks(&[chunk_id]).await;
            }
            return Err(err.into());
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        if is_new_chunk {
            guard.chunk_physical_sizes.insert(chunk_id, added_physical);
            guard.storage_stats.physical_bytes = guard
                .storage_stats
                .physical_bytes
                .saturating_add(added_physical);
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok((
            chunk_id,
            RetentionPinReceipt {
                pin_id,
                generation,
                remaining_ttl_ms: merged_pin.remaining_ttl_ms,
            },
        ))
    }

    /// Returns whether `pin_id` is currently active under the Fail-Closed Monotonic Clock TTL.
    pub fn is_retention_pin_active(&self, pin_id: RecordId) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let now_mono = self.env.monotonic_ms();
        Ok(guard
            .kernel
            .retention_pins
            .get(&pin_id)
            .is_some_and(|p| p.is_active(guard.boot_epoch, now_mono)))
    }

    /// Returns remaining monotonic TTL in ms for `pin_id` (0 if absent or expired).
    pub fn retention_pin_remaining_ms(&self, pin_id: RecordId) -> Result<u64, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let now_mono = self.env.monotonic_ms();
        Ok(guard
            .kernel
            .retention_pins
            .get(&pin_id)
            .map_or(0, |p| p.remaining_at(guard.boot_epoch, now_mono)))
    }

    /// Returns whether `device` is currently authorized and active (non-retired) in `UserControl`.
    pub fn is_device_active(&self, device: replica_kernel::DeviceRef) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .users
            .get(&device.user)
            .is_some_and(|u| u.is_device_active(device.device)))
    }

    /// Returns all currently active device HPKE receiving public keys for `user`.
    pub fn user_active_device_hpke_keys(
        &self,
        user: UserId,
    ) -> Result<Vec<(DeviceId, HpkePublicKey)>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .users
            .get(&user)
            .map(|u| u.active_device_hpke_keys())
            .unwrap_or_default())
    }

    // ==================== Runtime Object Leases (P0-1) ====================

    pub fn acquire_object_lease(&self, lease: ObjectLease) -> Result<LeaseId, NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let (id, _) = guard.kernel.acquire_object_lease(lease);
        Ok(id)
    }

    pub fn release_object_lease(&self, id: LeaseId) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.kernel.release_object_lease(id);
        Ok(())
    }

    // ==================== Streaming Blob Write / Read + Transparent Compression ====================

    /// Walks `dom.control_records` backward from HEAD to locate the latest key-bearing phase
    /// and derives a domain-separated `DomainIndexKey` (works identically across `include_history=false`
    /// members, phase rotations, and non-rotation control ops like `SetDomainMeta`!).
    fn latest_index_key(
        &self,
        domain: AccessDomainId,
    ) -> Result<(DomainControlId, DomainIndexKey), NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let dom = guard
            .kernel
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        for ctrl in dom.control_records.iter().rev() {
            let cid = ctrl.control_id();
            if let Some(secret) = guard.kernel.phase_secrets.get(&(domain, cid)) {
                return Ok((
                    cid,
                    DomainIndexKey::derive_from_phase_secret(domain, secret),
                ));
            }
        }
        Err(KernelError::MissingPhaseSecret.into())
    }

    pub fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> Result<BlobWriteSessionId, NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let id = BlobWriteSessionId(guard.next_session_id);
        guard.next_session_id = guard.next_session_id.saturating_add(1);
        let (lease_id, _) = guard.kernel.acquire_object_lease(ObjectLease {
            objects: BTreeSet::new(),
            chunks: BTreeSet::new(),
        });
        guard.blob_sessions.insert(
            id,
            ActiveBlobSession {
                domain,
                policy,
                tail: Vec::new(),
                chunks: Vec::new(),
                staged_new_chunks: Vec::new(),
                staged_dedup: BTreeMap::new(),
                total_logical: 0,
                total_physical: 0,
                pending_added_logical: 0,
                lease_id,
            },
        );
        Ok(id)
    }

    /// Streams plaintext bytes into an active Blob write session, incrementally cutting, sealing,
    /// and persisting finalized FastCDC chunks once the rolling tail reaches `MAX_CHUNK_BYTES`
    /// (4 MiB) so peak RAM stays `O(MAX_CHUNK_BYTES)` regardless of total file size.
    pub async fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        data: &[u8],
    ) -> Result<(), NodeError> {
        if data.is_empty() {
            return Ok(());
        }
        let max_chunk_usize = usize::try_from(replica_kernel::MAX_CHUNK_BYTES)
            .map_err(|_| NodeError::Hal(HalError::Store("MAX_CHUNK_BYTES overflow".into())))?;

        for slice in data.chunks(max_chunk_usize) {
            let (prev_tail_len, needs_flush) = {
                let mut guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                if !guard.unlocked {
                    return Err(NodeError::Locked);
                }
                let active = guard
                    .blob_sessions
                    .get_mut(&session)
                    .ok_or(NodeError::SessionNotFound)?;
                let prev_len = active.tail.len();
                active.tail.extend_from_slice(slice);
                (prev_len, active.tail.len() >= max_chunk_usize)
            };

            if needs_flush
                && let Err(err) = self
                    .flush_finalized_blob_chunks(session, max_chunk_usize)
                    .await
            {
                // P1-9: Roll back the failing slice from `tail` so partial flush failure never
                // corrupts or duplicates session state.
                if let Ok(mut guard) = self.inner.lock()
                    && let Some(active) = guard.blob_sessions.get_mut(&session)
                    && active.tail.len() >= prev_tail_len
                {
                    active.tail.truncate(prev_tail_len);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    async fn flush_finalized_blob_chunks(
        &self,
        session: BlobWriteSessionId,
        max_chunk_usize: usize,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let domain = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            guard
                .blob_sessions
                .get(&session)
                .ok_or(NodeError::SessionNotFound)?
                .domain
        };
        let (index_phase, index) = self.latest_index_key(domain)?;

        // Seal every finalized FastCDC chunk from the prefix of `active.tail` without draining
        // until `put_blob_chunk` succeeds.
        let mut batch_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut batch_new_writes: Vec<(ChunkDescriptor, Bytes)> = Vec::new();
        let mut batch_logical: u64 = 0;
        let mut batch_physical: u64 = 0;
        let mut batch_added_physical: u64 = 0;
        let mut batch_added_logical: u64 = 0;
        let mut consumed_bytes: usize = 0;

        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let active = guard
                .blob_sessions
                .get(&session)
                .ok_or(NodeError::SessionNotFound)?;
            if active.tail.len() < max_chunk_usize {
                return Ok(());
            }
            let splits = replica_kernel::split_fastcdc(&active.tail);
            let mut batch_dedup: BTreeMap<(DomainControlId, ChunkFingerprint), ChunkDescriptor> =
                BTreeMap::new();

            for split in splits {
                let split_end = split.offset.saturating_add(split.length);
                let is_finalized = split_end < active.tail.len() || split.length == max_chunk_usize;
                if !is_finalized {
                    break;
                }
                let slice = &active.tail[split.offset..split_end];
                let mut dek = [0u8; 32];
                let mut nonce_raw = [0u8; 24];
                self.env.fill_random(&mut dek);
                self.env.fill_random(&mut nonce_raw);

                let sealed = seal_chunk(
                    &index,
                    index_phase,
                    slice,
                    active.policy,
                    |fp| {
                        batch_dedup
                            .get(&(index_phase, fp))
                            .or_else(|| active.staged_dedup.get(&(index_phase, fp)))
                            .or_else(|| guard.dedup_index.get(&(active.domain, index_phase, fp)))
                            .cloned()
                    },
                    dek,
                    ObjectNonce::from_bytes(nonce_raw),
                )?;

                if let Some(obj) = sealed.new_object {
                    let raw = Bytes::from(obj.to_canonical_bytes());
                    let added_physical = raw.len() as u64;
                    if let Some(quota) = guard.physical_quota_bytes
                        && guard
                            .storage_stats
                            .physical_bytes
                            .saturating_add(batch_added_physical)
                            .saturating_add(added_physical)
                            > quota
                    {
                        return Err(NodeError::QuotaExceeded);
                    }
                    batch_added_physical = batch_added_physical.saturating_add(added_physical);
                    batch_added_logical =
                        batch_added_logical.saturating_add(sealed.descriptor.logical_length);
                    batch_dedup.insert(
                        (index_phase, sealed.descriptor.fingerprint),
                        sealed.descriptor.clone(),
                    );
                    batch_new_writes.push((sealed.descriptor.clone(), raw));
                }
                batch_logical = batch_logical.saturating_add(sealed.descriptor.logical_length);
                batch_physical = batch_physical
                    .saturating_add(sealed.descriptor.encoded_length.saturating_add(16));
                batch_descs.push(sealed.descriptor);
                consumed_bytes = split_end;
            }
        }

        if consumed_bytes == 0 {
            return Ok(());
        }

        // Persist newly sealed chunks to `RawStorePort` immediately to free RAM.
        let mut written_ids: Vec<BlobChunkId> = Vec::new();
        for (desc, raw) in &batch_new_writes {
            if let Err(err) = self.store.put_blob_chunk(desc.chunk_id, raw.clone()).await {
                if !written_ids.is_empty() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of partially staged chunks after put_blob_chunk failure"
                    )]
                    let _ = self.store.delete_blob_chunks(&written_ids).await;
                }
                return Err(err.into());
            }
            written_ids.push(desc.chunk_id);
        }

        let commit_err: Option<NodeError> = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                Some(NodeError::Locked)
            } else if let Some(lease_id) = guard.blob_sessions.get(&session).map(|s| s.lease_id) {
                if let Some(lease) = guard.kernel.object_leases.get_mut(&lease_id) {
                    for desc in &batch_descs {
                        lease.chunks.insert(desc.chunk_id);
                    }
                    guard.kernel.retention_root_generation =
                        guard.kernel.retention_root_generation.saturating_add(1);
                }
                // P1-8: Immediately account newly persisted disk chunks in `chunk_physical_sizes`
                // and `storage_stats.physical_bytes` so concurrent uploads / `put_raw_blob_chunk`
                // / aborts can never bypass `physical_quota_bytes` (GC decrements cleanly if aborted).
                let mut newly_recorded: Vec<(ChunkDescriptor, u64)> = Vec::new();
                for (desc, raw) in batch_new_writes {
                    let phys_len = raw.len() as u64;
                    if guard
                        .chunk_physical_sizes
                        .insert(desc.chunk_id, phys_len)
                        .is_none()
                    {
                        guard.storage_stats.physical_bytes =
                            guard.storage_stats.physical_bytes.saturating_add(phys_len);
                    }
                    newly_recorded.push((desc, phys_len));
                }
                if let Some(active) = guard.blob_sessions.get_mut(&session) {
                    active.tail.drain(..consumed_bytes);
                    active.chunks.extend(batch_descs);
                    for (desc, phys_len) in newly_recorded {
                        active
                            .staged_dedup
                            .insert((desc.index_phase, desc.fingerprint), desc.clone());
                        active.staged_new_chunks.push((desc, phys_len));
                    }
                    active.total_logical = active.total_logical.saturating_add(batch_logical);
                    active.total_physical = active.total_physical.saturating_add(batch_physical);
                    active.pending_added_logical = active
                        .pending_added_logical
                        .saturating_add(batch_added_logical);
                }
                None
            } else {
                Some(NodeError::SessionNotFound)
            }
        };
        if let Some(err) = commit_err {
            if !written_ids.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staged chunks after session invalidated mid-stream"
                )]
                let _ = self.store.delete_blob_chunks(&written_ids).await;
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn abort_blob_write(&self, session: BlobWriteSessionId) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if let Some(active) = guard.blob_sessions.remove(&session) {
            let _ = guard.kernel.release_object_lease(active.lease_id);
        }
        Ok(())
    }

    /// Commits a streaming Blob write under `write_sweep_gate` (Persist-Before-Commit) and
    /// transfers the session's runtime `ObjectLease` covering every chunk in the returned `BlobRef`,
    /// closing the `commit_blob_write -> admit_record` concurrent GC window (P0-1).
    pub async fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> Result<(BlobRef, LeaseId), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mut active = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            guard
                .blob_sessions
                .remove(&session)
                .ok_or(NodeError::SessionNotFound)?
        };
        let lease_id = active.lease_id;
        let release_lease = |this: &Self| {
            if let Ok(mut guard) = this.inner.lock() {
                let _ = guard.kernel.release_object_lease(lease_id);
            }
        };

        let (index_phase, index) = match self.latest_index_key(active.domain) {
            Ok(pair) => pair,
            Err(err) => {
                release_lease(self);
                return Err(err);
            }
        };
        let splits = replica_kernel::split_fastcdc(&active.tail);

        let mut final_new_writes: Vec<(ChunkDescriptor, Bytes)> = Vec::new();
        let mut final_added_physical: u64 = 0;
        let mut final_added_logical: u64 = 0;

        let seal_res: Result<(), NodeError> = (|| {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            for split in splits {
                let slice = &active.tail[split.offset..split.offset + split.length];
                let mut dek = [0u8; 32];
                let mut nonce_raw = [0u8; 24];
                self.env.fill_random(&mut dek);
                self.env.fill_random(&mut nonce_raw);

                let sealed = seal_chunk(
                    &index,
                    index_phase,
                    slice,
                    active.policy,
                    |fp| {
                        active
                            .staged_dedup
                            .get(&(index_phase, fp))
                            .or_else(|| guard.dedup_index.get(&(active.domain, index_phase, fp)))
                            .cloned()
                    },
                    dek,
                    ObjectNonce::from_bytes(nonce_raw),
                )?;

                if let Some(obj) = sealed.new_object {
                    let raw = Bytes::from(obj.to_canonical_bytes());
                    let added_physical = raw.len() as u64;
                    if let Some(quota) = guard.physical_quota_bytes
                        && guard
                            .storage_stats
                            .physical_bytes
                            .saturating_add(final_added_physical)
                            .saturating_add(added_physical)
                            > quota
                    {
                        return Err(NodeError::QuotaExceeded);
                    }
                    final_added_physical = final_added_physical.saturating_add(added_physical);
                    final_added_logical =
                        final_added_logical.saturating_add(sealed.descriptor.logical_length);
                    active.staged_dedup.insert(
                        (index_phase, sealed.descriptor.fingerprint),
                        sealed.descriptor.clone(),
                    );
                    final_new_writes.push((sealed.descriptor.clone(), raw));
                }
                active.total_logical = active
                    .total_logical
                    .saturating_add(sealed.descriptor.logical_length);
                active.total_physical = active
                    .total_physical
                    .saturating_add(sealed.descriptor.encoded_length.saturating_add(16));
                active.chunks.push(sealed.descriptor);
            }
            Ok(())
        })();
        if let Err(err) = seal_res {
            release_lease(self);
            return Err(err);
        }

        // Persist final tail chunks + durability barrier covering all chunks FIRST!
        for (desc, raw) in &final_new_writes {
            if let Err(err) = self.store.put_blob_chunk(desc.chunk_id, raw.clone()).await {
                release_lease(self);
                return Err(err.into());
            }
        }
        if let Err(err) = self.store.flush_durable().await {
            release_lease(self);
            return Err(err.into());
        }

        // Only AFTER flush_durable succeeds: commit in-memory dedup, stats, AND finalize ObjectLease!
        let blob_ref = BlobRef {
            domain: active.domain,
            total_logical_length: active.total_logical,
            total_physical_length: active.total_physical,
            chunks: active.chunks,
        };
        let lease_chunks: BTreeSet<BlobChunkId> = blob_ref.chunk_ids().into_iter().collect();
        let total_added_logical = active
            .pending_added_logical
            .saturating_add(final_added_logical);
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.storage_stats.logical_bytes = guard
                .storage_stats
                .logical_bytes
                .saturating_add(total_added_logical);
            for (desc, _) in active.staged_new_chunks {
                guard
                    .dedup_index
                    .insert((active.domain, desc.index_phase, desc.fingerprint), desc);
            }
            for (desc, raw) in final_new_writes {
                let phys_len = raw.len() as u64;
                if guard
                    .chunk_physical_sizes
                    .insert(desc.chunk_id, phys_len)
                    .is_none()
                {
                    guard.storage_stats.physical_bytes =
                        guard.storage_stats.physical_bytes.saturating_add(phys_len);
                }
                guard
                    .dedup_index
                    .insert((active.domain, desc.index_phase, desc.fingerprint), desc);
            }
            if let Some(lease) = guard.kernel.object_leases.get_mut(&lease_id) {
                lease.chunks = lease_chunks;
                guard.kernel.retention_root_generation =
                    guard.kernel.retention_root_generation.saturating_add(1);
            } else {
                let (lid, _) = guard.kernel.acquire_object_lease(ObjectLease {
                    objects: BTreeSet::new(),
                    chunks: lease_chunks,
                });
                return Ok((blob_ref, lid));
            }
        }
        Ok((blob_ref, lease_id))
    }

    /// Reads an arbitrary logical byte range `[offset, offset + len)` by fetching, verifying, and
    /// decrypting ONLY the FastCDC chunks intersecting the requested range, deriving each chunk's
    /// exact `DomainIndexKey` from its recorded `chunk.index_phase`.
    pub async fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, NodeError> {
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }
        blob.validate()?;
        let end = offset
            .checked_add(len)
            .ok_or(KernelError::InvalidBlobRange)?;
        if end > blob.total_logical_length {
            return Err(KernelError::InvalidBlobRange.into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut fetched = BTreeMap::new();
        let mut needed_phases = BTreeSet::new();
        let mut cursor: u64 = 0;
        for chunk in &blob.chunks {
            let chunk_start = cursor;
            let chunk_end = chunk_start
                .checked_add(chunk.logical_length)
                .ok_or(KernelError::InvalidBlobRange)?;
            cursor = chunk_end;

            if chunk_start >= end {
                break;
            }
            let overlap_start = chunk_start.max(offset);
            let overlap_end = chunk_end.min(end);
            if overlap_start < overlap_end {
                needed_phases.insert(chunk.index_phase);
                if !fetched.contains_key(&chunk.chunk_id)
                    && let Some(bytes) = self.store.get_blob_chunk(chunk.chunk_id).await?
                {
                    let obj =
                        CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
                    fetched.insert(chunk.chunk_id, obj);
                }
            }
        }
        let index_keys: BTreeMap<DomainControlId, DomainIndexKey> = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mut map = BTreeMap::new();
            for phase in needed_phases {
                if let Some(secret) = guard.kernel.phase_secrets.get(&(blob.domain, phase)) {
                    map.insert(
                        phase,
                        DomainIndexKey::derive_from_phase_secret(blob.domain, secret),
                    );
                }
            }
            map
        };
        Ok(read_blob_range(
            blob,
            offset,
            len,
            |phase| index_keys.get(&phase).cloned(),
            |id| fetched.get(&id).cloned(),
        )?)
    }

    pub async fn get_raw_blob_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get_blob_chunk(id).await?)
    }

    pub async fn put_raw_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
        if obj.id() != id {
            return Err(KernelError::Core(replica_kernel::CoreError::AeadDecryptFailed).into());
        }
        let added_physical = bytes.len() as u64;
        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.chunk_physical_sizes.contains_key(&id)
                && let Some(quota) = guard.physical_quota_bytes
                && guard
                    .storage_stats
                    .physical_bytes
                    .saturating_add(added_physical)
                    > quota
            {
                return Err(NodeError::QuotaExceeded);
            }
        }
        self.store.put_blob_chunk(id, bytes).await?;
        self.store.flush_durable().await?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if guard
            .chunk_physical_sizes
            .insert(id, added_physical)
            .is_none()
        {
            guard.storage_stats.physical_bytes = guard
                .storage_stats
                .physical_bytes
                .saturating_add(added_physical);
        }
        Ok(())
    }

    pub async fn has_blob_chunks(&self, ids: &[BlobChunkId]) -> Result<Vec<bool>, NodeError> {
        Ok(self.store.has_blob_chunks(ids).await?)
    }

    // ==================== Bounded Paginated Kernel Queries & Concurrent-Safe GC ====================

    pub fn domain_state(&self, domain: AccessDomainId) -> Result<Option<DomainState>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domains.get(&domain).cloned())
    }

    pub fn list_domains(&self) -> Result<Vec<AccessDomainId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domains.keys().copied().collect())
    }

    pub fn domain_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<Option<PhaseSecret>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        Ok(guard.kernel.phase_secrets.get(&(domain, phase)).cloned())
    }

    pub fn effective_role(
        &self,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(dom) = guard.kernel.domains.get(&domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis
            .parent_domain
            .and_then(|pid| guard.kernel.domains.get(&pid));
        Ok(dom.effective_role(user, parent))
    }

    pub fn is_publish_blocked_by_barrier(&self, domain: AccessDomainId) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.is_publish_blocked_by_barrier(domain))
    }

    pub fn admitted_records_in_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<CanonicalSet<RecordId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.admitted_records_in_phase(domain, phase))
    }

    pub fn admitted_records_in_unsealed_phases(
        &self,
        domain: AccessDomainId,
        up_to_control: Option<DomainControlId>,
    ) -> Result<Vec<RecordId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .admitted_records_in_unsealed_phases(domain, up_to_control))
    }

    pub fn active_device_hpke_key(
        &self,
        dev: replica_kernel::DeviceRef,
    ) -> Result<Option<replica_kernel::HpkePublicKey>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(st) = guard.kernel.users.get(&dev.user) else {
            return Ok(None);
        };
        if !st.is_device_active(dev.device) {
            return Ok(None);
        }
        Ok(st.device_hpke_keys.get(&dev.device).copied())
    }

    pub fn all_user_controls(&self) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut out = Vec::new();
        for st in guard.kernel.users.values() {
            out.extend(st.records.iter().cloned());
        }
        Ok(out)
    }

    pub fn domain_control_records(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard
            .kernel
            .domains
            .get(&domain)
            .map(|d| d.control_records.clone())
            .unwrap_or_default())
    }

    pub fn domain_records(&self, domain: AccessDomainId) -> Result<Vec<SignedRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let mut recs = Vec::new();
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain {
                for (rid, (rec, _, _)) in &obj.admitted_records {
                    let h = obj.causal_height.get(rid).copied().unwrap_or(0);
                    recs.push((h, *rid, rec.clone()));
                }
            }
        }
        recs.sort_by_key(|(h, rid, _)| (*h, *rid));
        Ok(recs.into_iter().map(|(_, _, r)| r).collect())
    }

    /// Returns `true` iff `chunk` is referenced by at least one live admitted record
    /// scoped to `domain`, preventing cross-domain chunk-existence oracles.
    pub fn domain_owns_blob_chunk(
        &self,
        domain: AccessDomainId,
        chunk: BlobChunkId,
    ) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain && obj.live_blob_chunks().contains(&chunk) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns `UserControlRecordV1` chains strictly scoped to members of `domain` (plus the
    /// local user) so cross-Space social-graph / endpoint metadata is never leaked in Sync.
    pub fn domain_member_user_controls(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let mut users = BTreeSet::new();
        if let Some(dev) = &guard.local_device {
            users.insert(dev.user_id);
        }
        if let Some(dom) = guard.kernel.domains.get(&domain) {
            users.insert(dom.genesis.founder);
            users.insert(dom.current_owner);
            for &u in dom.members.keys() {
                users.insert(u);
            }
            for rec in &dom.control_records {
                users.insert(rec.author.user);
            }
        }
        let mut out = Vec::new();
        for u in users {
            if let Some(st) = guard.kernel.users.get(&u) {
                out.extend(st.records.iter().cloned());
            }
        }
        Ok(out)
    }

    pub fn domain_live_blob_chunks(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let mut out = BTreeSet::new();
        for ((d, obj_id), obj) in &guard.kernel.objects {
            if *d != domain {
                continue;
            }
            if scope_objects.is_some_and(|set| !set.contains(obj_id)) {
                continue;
            }
            for cid in obj.live_blob_chunks() {
                out.insert(cid);
            }
        }
        Ok(out)
    }

    pub fn domain_record_ids(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let mut ids = BTreeSet::new();
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain {
                for rid in obj.admitted_records.keys() {
                    ids.insert(*rid);
                }
            }
        }
        Ok(ids)
    }

    pub fn get_record(
        &self,
        domain: AccessDomainId,
        record_id: RecordId,
    ) -> Result<Option<(SignedRecordV1, RecordPlaintextV1, RefScope, u64)>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        for ((d, _), obj) in &guard.kernel.objects {
            if *d == domain
                && let Some((signed, pt, scope)) = obj.admitted_records.get(&record_id)
            {
                let h = obj.causal_height.get(&record_id).copied().unwrap_or(0);
                return Ok(Some((signed.clone(), pt.clone(), *scope, h)));
            }
        }
        Ok(None)
    }

    pub fn object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Vec<AdmittedObjectRecord>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let Some(obj) = guard.kernel.objects.get(&(domain, object)) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<AdmittedObjectRecord> = obj
            .admitted_records
            .iter()
            .map(|(rid, (rec, pt, scope))| {
                let h = obj.causal_height.get(rid).copied().unwrap_or(0);
                AdmittedObjectRecord {
                    record_id: *rid,
                    signed: rec.clone(),
                    plaintext: pt.clone(),
                    causal_height: h,
                    scope: *scope,
                }
            })
            .collect();
        out.sort_by_key(|r| (r.causal_height, r.record_id));
        Ok(out)
    }

    /// Bounded paginated `read_tips` (default 64 / hard cap 256 + `snapshot_rev`, LayeredKernel ).
    pub fn read_tips(&self, query: TipsQuery) -> Result<RecordSummaryPage, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let limit = usize::from(query.limit.clamp(1, 256));
        let Some(obj) = guard.kernel.objects.get(&(query.domain, query.object)) else {
            return Ok(RecordSummaryPage {
                items: Vec::new(),
                next_cursor: None,
                snapshot_rev: guard.snapshot_rev,
            });
        };
        let mut items = Vec::new();
        let mut has_more = false;
        for &rid in &obj.tips {
            if let Some(cur) = query.cursor
                && rid <= cur
            {
                continue;
            }
            if items.len() == limit {
                has_more = true;
                break;
            }
            let height = obj.causal_height.get(&rid).copied().unwrap_or(0);
            let scope = obj
                .admitted_records
                .get(&rid)
                .map_or(RefScope::Object, |(_, _, s)| *s);
            items.push(RecordSummary {
                record_id: rid,
                causal_height: height,
                scope,
            });
        }
        let next_cursor = if has_more {
            items.last().map(|s| s.record_id)
        } else {
            None
        };
        Ok(RecordSummaryPage {
            items,
            next_cursor,
            snapshot_rev: guard.snapshot_rev,
        })
    }

    pub fn list_local_works(&self) -> Result<Vec<LocalWorkEntry>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.local_works.clone())
    }

    /// Executes ONLY the lock-free resumable Mark step (no physical deletion).
    /// Call `finish_gc_sweep` with the returned candidates to perform generation-gated deletion.
    pub async fn step_gc_mark_only(&self, step_budget: usize) -> Result<GcStepOutcome, NodeError> {
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }
        let stored_vec = self.store.list_blob_chunk_ids().await?;
        let stored: BTreeSet<BlobChunkId> = stored_vec.into_iter().collect();
        let mono_ms = self.env.monotonic_ms();

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if !guard.unlocked {
            return Err(NodeError::Locked);
        }
        let boot_epoch = guard.boot_epoch;
        Ok(guard
            .kernel
            .step_conservative_gc(&stored, boot_epoch, mono_ms, step_budget))
    }

    /// Executes the linearized Sweep phase inside `write_sweep_gate` (P0-1):
    /// re-verifies ALL 5 kernel retention roots (including `ObjectLease` and any commits that
    /// occurred after Mark finished), deletes only genuinely unprotected chunks, flushes durable,
    /// and prunes deleted chunk IDs from `dedup_index` & `storage_stats`.
    pub async fn finish_gc_sweep(
        &self,
        candidates: &[BlobChunkId],
    ) -> Result<GcStepOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mono_ms = self.env.monotonic_ms();
        let (final_reclaimable, verified_gen) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !guard.unlocked {
                return Err(NodeError::Locked);
            }
            let Some(filtered) =
                guard
                    .kernel
                    .filter_still_reclaimable(candidates, guard.boot_epoch, mono_ms)
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            (filtered, guard.kernel.retention_root_generation)
        };

        if !final_reclaimable.is_empty() {
            self.store.delete_blob_chunks(&final_reclaimable).await?;
            self.store.flush_durable().await?;

            let deleted_set: BTreeSet<BlobChunkId> = final_reclaimable.iter().copied().collect();
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard
                .dedup_index
                .retain(|_, desc| !deleted_set.contains(&desc.chunk_id));
            for cid in &deleted_set {
                if let Some(sz) = guard.chunk_physical_sizes.remove(cid) {
                    guard.storage_stats.physical_bytes =
                        guard.storage_stats.physical_bytes.saturating_sub(sz);
                }
            }
        }
        Ok(GcStepOutcome::Complete {
            reclaimable: final_reclaimable,
            verified_generation: verified_gen,
        })
    }

    /// Steps resumable conservative GC and performs linearized gated sweep once marking completes.
    pub async fn step_conservative_gc(
        &self,
        step_budget: usize,
    ) -> Result<GcStepOutcome, NodeError> {
        let mark_out = self.step_gc_mark_only(step_budget).await?;
        match mark_out {
            GcStepOutcome::Complete { reclaimable, .. } => self.finish_gc_sweep(&reclaimable).await,
            other => Ok(other),
        }
    }
}
