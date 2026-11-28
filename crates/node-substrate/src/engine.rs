//! Single-node durable engine (`LocalNode`) — the sole L2 -> L3 contract.
//!
//! Guarantees:
//! - Async Write/Sweep Serialization Gate + Persist-Before-Commit ordering: all kernel mutations
//!   validate on a staged copy, execute `commit_batch` + `flush_durable` FIRST, and ONLY commit
//!   in-memory state after durable persistence succeeds (zero memory/disk divergence on I/O failure).
//! - Monotonic `commit_seq` WAL (`NS_KERNEL_LOG`) for exact causal crash/restart replay.
//! - Domain-agnostic `pin_retention` / `release_retention_pin` with Fail-Closed Monotonic Clock TTL
//!   (persisted `boot_epoch`, immune to wall-clock jumps and cross-crash wall-clock skew).
//! - Concurrent-safe Mark-Commit-Sweep GC with RAII `ObjectLease` protection across
//!   `commit_blob_write -> admit_record`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BatchPrepareOutcome, BlobChunkId,
    BlobCompressionPolicy, BlobManifestV1, BlobRef, CanonicalSet, ChunkDescriptor,
    ChunkFingerprint, CipherObjectV1, ColdLookupRequest, ColdRecordMeta, ColdSealRecordMeta,
    ContentHash, Decoder, DeviceId, DeviceIdentity, DeviceRef, DeviceStatus, DomainControlId,
    DomainControlRecordV1, DomainIndexKey, DomainState, Encoder, GcStepOutcome, HandshakeAuth,
    HandshakeHello, HpkePublicKey, Kernel, KernelCheckpointV1, KernelError,
    KeyShardInclusionProofV1, KeyShardV1, LeaseId, LocalWorkEntry, LocalWorkReason,
    MANIFEST_BRANCH_FANOUT, MAX_MANIFEST_DEPTH, MAX_READ_BLOB_BRANCH_VISITS,
    MAX_READ_BLOB_PLAN_CHUNKS, MAX_READ_BLOB_RANGE_BYTES, ManifestBranchNodeV1, ManifestBranchRef,
    ObjectId, ObjectLease, ObjectNonce, PeerHandshakeInitiator, PeerHandshakeResponder,
    PhaseSecret, RecordId, RecordPlaintextV1, RefScope, RetentionPin, Role, SchemaVersion,
    SealedChunk, SignedRecordV1, UserControlRecordV1, UserId, VerifiedPeerLink, WireValue,
    derive_content_hash, open_chunk, open_manifest_branch, seal_chunk, seal_manifest_branch,
};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use zeroize::Zeroizing;

use crate::hal::{
    EnvPort, HalError, KeyPort, KeyRange, KvNamespace, KvWriteOp, PageCursor, RawNetPort,
    RawStorePort, STORAGE_VERSION_V1, StorageGateAction, encode_storage_version,
    evaluate_storage_gate, storage_gate_error_to_hal,
};

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KernelBucket {
    Meta = 0,
    KernelLog = 1,
    RetentionPin = 2,
    SealedLocalKv = 3,
    CheckpointSlot = 4,
    ColdRecords = 5,
    KeyShards = 6,
}

const NS_META: KvNamespace = KvNamespace::Kernel(KernelBucket::Meta as u8);
const NS_KERNEL_LOG: KvNamespace = KvNamespace::Kernel(KernelBucket::KernelLog as u8);
const NS_RETENTION_PIN: KvNamespace = KvNamespace::Kernel(KernelBucket::RetentionPin as u8);
const NS_SEALED_LOCAL_KV: KvNamespace = KvNamespace::Kernel(KernelBucket::SealedLocalKv as u8);
const NS_CHECKPOINT_SLOT: KvNamespace = KvNamespace::Kernel(KernelBucket::CheckpointSlot as u8);
const NS_COLD_RECORDS: KvNamespace = KvNamespace::Kernel(KernelBucket::ColdRecords as u8);
const NS_KEY_SHARDS: KvNamespace = KvNamespace::Kernel(KernelBucket::KeyShards as u8);

const META_KEY_BOOT_EPOCH: &[u8] = b"boot_epoch";
const META_KEY_STORE_ID: &[u8] = b"store_id_v1";
const META_KEY_KERNEL_STORE_VERSION: &[u8] = b"kernel_store_version";
const META_KEY_SEALED_DEVICE: &[u8] = b"sealed_device_v1";
const META_KEY_CHECKPOINT_POINTER: &[u8] = b"checkpoint_ptr_v1";
const AAD_SEALED_DEVICE: &[u8] = b"spacekernel/substrate/sealed-device/v1";
const AAD_SEALED_LOCAL_KV: &[u8] = b"spacekernel/substrate/local-kv/v1";
const AAD_CHECKPOINT_SLOT: &[u8] = b"spacekernel/substrate/checkpoint-slot/v1";
const MAC_COLD_RECORD: &[u8] = b"spacekernel/substrate/cold-record-mac/v1";
const MAX_COALESCED_ADMIT_BATCH: usize = 64;
const MAX_CHECKPOINT_PHASE_SECRETS: usize = 65_536;

/// Policy controlling automatic WAL checkpoint compaction and per-object hot RAM eviction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactionPolicy {
    /// Compact checkpoint and truncate WAL after this many committed WAL entries (0 disables auto-compaction).
    pub wal_compaction_interval: u64,
    /// Maximum number of admitted records kept hot in RAM per object (`usize::MAX` disables eviction).
    pub hot_record_cap: usize,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            wal_compaction_interval: 512,
            hot_record_cap: 512,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeError {
    Kernel(KernelError),
    Hal(HalError),
    Locked,
    SessionNotFound,
    QuotaExceeded,
    /// Storage write or `flush_durable` returned an error after a commit may have reached disk.
    /// All further state writes and GC sweeps are hard-blocked until
    /// `LocalNode::recover_from_store()` reconciles memory against `RawStorePort`.
    IndeterminateCommit(String),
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
/// Shares `LocalNode`'s `commit_latch` so indeterminate commit state blocks all `FabricKv` writes too.
#[derive(Clone)]
pub struct FabricKv {
    store: Arc<dyn RawStorePort>,
    commit_latch: Arc<Mutex<Option<String>>>,
}

impl FabricKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Fabric(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<FabricKvOp>) -> Result<(), NodeError> {
        if let Ok(guard) = self.commit_latch.lock()
            && let Some(reason) = guard.as_ref()
        {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }
        let kv_ops = ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        if let Err(err) = self.store.commit_batch(kv_ops).await {
            let msg = format!("fabric commit_batch indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        if let Err(err) = self.store.flush_durable().await {
            let msg = format!("fabric flush_durable indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        Ok(())
    }

    pub async fn scan_prefix(
        &self,
        bucket: u8,
        prefix: Vec<u8>,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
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

/// Domain-agnostic L3 -> L2 persistent retention request.
/// `ttl_ms` is non-zero by type, making zero-TTL retention pins unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPinRequest {
    pub pin_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    /// Strictly monotonic positive duration in milliseconds (never tied to untrusted wall-clock).
    pub ttl_ms: NonZeroU64,
}

/// Receipt returned by `LocalNode::pin_retention` ONLY AFTER durable `commit_batch` + `flush_durable`.
/// L3 MUST hold this receipt before signing any `DurableAckV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPinReceipt {
    pub pin_id: RecordId,
    pub generation: u64,
    pub remaining_ttl_ms: u64,
}

/// Bounded pagination limit (`1..=256`, default `64`) for `LocalNode::read_tips`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TipsPageLimit(NonZeroU16);

impl TipsPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for TipsPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TipsQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub cursor: Option<RecordId>,
    pub limit: TipsPageLimit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummary {
    pub record_id: RecordId,
    pub causal_height: u64,
    pub scope: RefScope,
}

/// Bounded page of object tips: `next_cursor` is derived exclusively from `items.last()` when
/// `has_more`, making empty pages with dangling cursors unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSummaryPage {
    items: Vec<RecordSummary>,
    next_cursor: Option<RecordId>,
    snapshot_rev: u64,
}

impl RecordSummaryPage {
    pub fn new(items: Vec<RecordSummary>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|s| s.record_id)
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[RecordSummary] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<RecordId> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<RecordSummary>, Option<RecordId>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

/// Hard-capped page limit for `query_object_records_async` (`1..=256`, default `64`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObjectRecordPageLimit(NonZeroU16);

impl ObjectRecordPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for ObjectRecordPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ObjectRecordCursor {
    pub causal_height: u64,
    pub record_id: RecordId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectRecordQuery {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub cursor: Option<ObjectRecordCursor>,
    pub limit: ObjectRecordPageLimit,
}

/// Bounded page of admitted object records sorted by `(causal_height, record_id)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecordPage {
    items: Vec<AdmittedObjectRecord>,
    next_cursor: Option<ObjectRecordCursor>,
    snapshot_rev: u64,
}

impl AdmittedObjectRecordPage {
    pub fn new(items: Vec<AdmittedObjectRecord>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|r| ObjectRecordCursor {
                causal_height: r.causal_height,
                record_id: r.record_id,
            })
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[AdmittedObjectRecord] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<ObjectRecordCursor> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<AdmittedObjectRecord>, Option<ObjectRecordCursor>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

/// Hard-capped page limit for `query_domain_members` (`1..=256`, default `64`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RosterPageLimit(NonZeroU16);

impl RosterPageLimit {
    pub const MAX: u16 = 256;
    pub const DEFAULT: Self = Self(NonZeroU16::MIN.saturating_add(63));

    pub const fn new(raw: u16) -> Option<Self> {
        let Some(nz) = NonZeroU16::new(raw) else {
            return None;
        };
        if nz.get() > Self::MAX {
            return None;
        }
        Some(Self(nz))
    }

    pub const fn clamped(raw: u16) -> Self {
        let clamped = if raw == 0 {
            1
        } else if raw > Self::MAX {
            Self::MAX
        } else {
            raw
        };
        match NonZeroU16::new(clamped) {
            Some(nz) => Self(nz),
            None => Self::DEFAULT,
        }
    }

    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for RosterPageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RosterPageQuery {
    pub domain: AccessDomainId,
    pub cursor: Option<UserId>,
    pub limit: RosterPageLimit,
}

/// Bounded page of effective domain members sorted by `UserId`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainRosterPage {
    items: Vec<(UserId, Role)>,
    next_cursor: Option<UserId>,
    snapshot_rev: u64,
}

impl DomainRosterPage {
    pub fn new(items: Vec<(UserId, Role)>, has_more: bool, snapshot_rev: u64) -> Self {
        let next_cursor = if has_more {
            items.last().map(|(u, _)| *u)
        } else {
            None
        };
        Self {
            items,
            next_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[(UserId, Role)] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<UserId> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<(UserId, Role)>, Option<UserId>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

/// Exhaustive lifecycle state of a user device (makes retired management host unrepresentable).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserDeviceStatus {
    ManagementHost,
    Active,
    Retired,
}

impl UserDeviceStatus {
    pub const fn is_management_host(self) -> bool {
        matches!(self, Self::ManagementHost)
    }

    pub const fn is_retired(self) -> bool {
        matches!(self, Self::Retired)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserDeviceSummary {
    pub device: DeviceId,
    pub endpoint: Option<replica_kernel::EndpointId>,
    pub status: UserDeviceStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedObjectRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub causal_height: u64,
    pub scope: RefScope,
}

/// Constant-memory streaming Merkle B-tree manifest builder (`O(log_128 N)` RAM).
/// Keeps blobs with `<= MANIFEST_BRANCH_FANOUT` chunks inline (zero extra hops) and promotes
/// larger blobs into a balanced, uniform-height encrypted `CipherKind::ManifestBranch` tree
/// (`1..=MAX_MANIFEST_DEPTH`).
struct StreamingManifestBuilder {
    domain: AccessDomainId,
    leaf_buf: Vec<ChunkDescriptor>,
    /// `levels[0]` = height-1 `Leaf` refs, `levels[1]` = height-2 `Internal` refs, `levels[2]` = height-3 `Internal` refs.
    levels: [Vec<ManifestBranchRef>; (MAX_MANIFEST_DEPTH as usize) - 1],
}

impl StreamingManifestBuilder {
    fn new(domain: AccessDomainId) -> Self {
        Self {
            domain,
            leaf_buf: Vec::new(),
            levels: [Vec::new(), Vec::new(), Vec::new()],
        }
    }

    /// Appends finalized data chunk descriptors and seals any full `MANIFEST_BRANCH_FANOUT`-sized
    /// branch nodes into `out_branch_writes` (never sealing the last `<= 128` chunks prematurely so
    /// small blobs stay `BlobManifestV1::Inline`).
    fn push_chunks<F>(
        &mut self,
        chunks: Vec<ChunkDescriptor>,
        out_branch_writes: &mut Vec<(BlobChunkId, Bytes)>,
        mut seal_node: F,
    ) -> Result<(), NodeError>
    where
        F: FnMut(
            AccessDomainId,
            &ManifestBranchNodeV1,
        ) -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError>,
    {
        for desc in chunks {
            self.leaf_buf.push(desc);
            if self.leaf_buf.len() > MANIFEST_BRANCH_FANOUT {
                let batch: Vec<ChunkDescriptor> =
                    self.leaf_buf.drain(..MANIFEST_BRANCH_FANOUT).collect();
                let (cid, raw, branch_ref) =
                    seal_node(self.domain, &ManifestBranchNodeV1::Leaf(batch))?;
                out_branch_writes.push((cid, raw));
                self.levels[0].push(branch_ref);

                for lvl in 0..self.levels.len() {
                    if self.levels[lvl].len() > MANIFEST_BRANCH_FANOUT {
                        let parent_batch: Vec<ManifestBranchRef> =
                            self.levels[lvl].drain(..MANIFEST_BRANCH_FANOUT).collect();
                        if lvl + 1 >= self.levels.len() {
                            return Err(KernelError::InvalidBlobRange.into());
                        }
                        let (pcid, praw, pref) =
                            seal_node(self.domain, &ManifestBranchNodeV1::Internal(parent_batch))?;
                        out_branch_writes.push((pcid, praw));
                        self.levels[lvl + 1].push(pref);
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Finalizes the streaming manifest into either `BlobManifestV1::Inline` (`<= 128` chunks) or
    /// a balanced uniform-height `BlobManifestV1::Tree`, emitting any remaining branch chunks.
    fn finish<F>(
        mut self,
        out_branch_writes: &mut Vec<(BlobChunkId, Bytes)>,
        mut seal_node: F,
    ) -> Result<BlobRef, NodeError>
    where
        F: FnMut(
            AccessDomainId,
            &ManifestBranchNodeV1,
        ) -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError>,
    {
        let has_tree = self.levels.iter().any(|lvl| !lvl.is_empty());
        if !has_tree {
            return Ok(BlobRef::new(self.domain, self.leaf_buf)?);
        }
        if !self.leaf_buf.is_empty() {
            let batch = std::mem::take(&mut self.leaf_buf);
            let (cid, raw, branch_ref) =
                seal_node(self.domain, &ManifestBranchNodeV1::Leaf(batch))?;
            out_branch_writes.push((cid, raw));
            self.levels[0].push(branch_ref);
        }

        let mut root: Option<ManifestBranchRef> = None;
        for lvl in 0..self.levels.len() {
            if self.levels[lvl].is_empty() {
                continue;
            }
            let higher_non_empty = self.levels[(lvl + 1)..].iter().any(|h| !h.is_empty());
            if !higher_non_empty && self.levels[lvl].len() == 1 {
                root = self.levels[lvl].pop();
                break;
            }
            while !self.levels[lvl].is_empty() {
                let take = self.levels[lvl].len().min(MANIFEST_BRANCH_FANOUT);
                let batch: Vec<ManifestBranchRef> = self.levels[lvl].drain(..take).collect();
                let (pcid, praw, pref) =
                    seal_node(self.domain, &ManifestBranchNodeV1::Internal(batch))?;
                out_branch_writes.push((pcid, praw));
                if lvl + 1 < self.levels.len() {
                    self.levels[lvl + 1].push(pref);
                } else {
                    if !self.levels[lvl].is_empty() || root.is_some() {
                        return Err(KernelError::InvalidBlobRange.into());
                    }
                    root = Some(pref);
                }
            }
        }
        let root = root.ok_or(KernelError::InvalidBlobRange)?;
        Ok(BlobRef::from_tree(self.domain, root)?)
    }
}

struct ActiveBlobSession {
    domain: AccessDomainId,
    policy: BlobCompressionPolicy,
    tail: Vec<u8>,
    manifest: StreamingManifestBuilder,
    staged_new_chunks: Vec<ChunkDescriptor>,
    staged_dedup: BTreeMap<(DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    pending_added_logical: u64,
    lease_id: LeaseId,
    /// Prevents concurrent overlapping `write_blob_chunk` calls from racing/truncating `tail`.
    write_in_progress: bool,
}

/// Pure 64-bit quota accounting update: maintains `physical_bytes == sum(chunk sizes)`
/// across insert (`prev == None`), overwrite (`prev == Some(old)`), and remove (`next == None`).
fn update_physical_bytes(current: u64, prev_len: Option<u64>, next_len: Option<u64>) -> u64 {
    let without_prev = match prev_len {
        Some(old) => current.saturating_sub(old),
        None => current,
    };
    match next_len {
        Some(new_len) => without_prev.saturating_add(new_len),
        None => without_prev,
    }
}

/// Pure 64-bit fail-closed quota check (rejects overflow and over-quota additions).
const fn check_quota_limit(current: u64, additional: u64, quota: Option<u64>) -> bool {
    match quota {
        Some(limit) => match current.checked_add(additional) {
            Some(total) => total <= limit,
            None => false,
        },
        None => true,
    }
}

/// Encapsulates physical chunk size tracking, quota limits, and aggregate `BlobStorageStats`
/// so `storage_stats.physical_bytes` always equals the sum of `chunk_physical_sizes`.
#[derive(Default)]
struct ChunkQuotaLedger {
    chunk_physical_sizes: BTreeMap<BlobChunkId, u64>,
    physical_quota_bytes: Option<u64>,
    stats: BlobStorageStats,
}

impl ChunkQuotaLedger {
    fn from_existing(chunk_physical_sizes: BTreeMap<BlobChunkId, u64>) -> Self {
        let physical_bytes = chunk_physical_sizes
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        Self {
            chunk_physical_sizes,
            physical_quota_bytes: None,
            stats: BlobStorageStats {
                logical_bytes: 0,
                physical_bytes,
            },
        }
    }

    fn contains(&self, id: &BlobChunkId) -> bool {
        self.chunk_physical_sizes.contains_key(id)
    }

    fn check_current_quota(&self) -> Result<(), NodeError> {
        if !check_quota_limit(self.stats.physical_bytes, 0, self.physical_quota_bytes) {
            return Err(NodeError::QuotaExceeded);
        }
        Ok(())
    }

    fn check_additional_bytes(&self, additional_physical: u64) -> Result<(), NodeError> {
        if !check_quota_limit(
            self.stats.physical_bytes,
            additional_physical,
            self.physical_quota_bytes,
        ) {
            return Err(NodeError::QuotaExceeded);
        }
        Ok(())
    }

    fn record_chunk(&mut self, id: BlobChunkId, physical_len: u64) {
        let prev = self.chunk_physical_sizes.insert(id, physical_len);
        self.stats.physical_bytes =
            update_physical_bytes(self.stats.physical_bytes, prev, Some(physical_len));
    }

    fn remove_chunk(&mut self, id: &BlobChunkId) {
        if let Some(sz) = self.chunk_physical_sizes.remove(id) {
            self.stats.physical_bytes =
                update_physical_bytes(self.stats.physical_bytes, Some(sz), None);
        }
    }

    fn add_logical_bytes(&mut self, logical: u64) {
        self.stats.logical_bytes = self.stats.logical_bytes.saturating_add(logical);
    }

    fn set_quota(&mut self, quota: Option<u64>) {
        self.physical_quota_bytes = quota;
    }

    fn stats(&self) -> BlobStorageStats {
        self.stats
    }
}

/// Per-(domain, phase) sorted `(first_user, last_user, shard_index)` index for O(log S)
/// sharded HPKE key lookup without scanning `NS_KEY_SHARDS`.
type KeyShardRangeIndex = BTreeMap<(AccessDomainId, DomainControlId), Vec<(UserId, UserId, u32)>>;

/// Active unlocked session state: holds keys, local device identity, active streaming sessions,
/// and plaintext-fingerprint dedup index. Dropping this struct on `lock()` automatically zeroizes
/// `master_key` and clears all ephemeral session material.
struct UnlockedNodeState {
    master_key: Zeroizing<[u8; 32]>,
    local_device: DeviceIdentity,
    next_session_id: u64,
    blob_sessions: BTreeMap<BlobWriteSessionId, ActiveBlobSession>,
    /// Per-(domain, phase) plaintext fingerprint dedup index.
    dedup_index: BTreeMap<(AccessDomainId, DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    key_shard_ranges: KeyShardRangeIndex,
}

/// Observable node lifecycle state (preserves the distinction between an uninitialized store
/// ready for onboarding and an initialized store that is currently locked).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeLifecycleStatus {
    Uninitialized,
    Locked,
    Unlocked { user: UserId, device: DeviceId },
}

/// Strict node lifecycle state machine: makes `(unlocked=true, local_device=None)`,
/// `(unlocked=true, master_key=None)`, and `(initialized=false, unlocked=true)` unrepresentable.
enum NodeLifecycle {
    Uninitialized,
    Locked,
    Unlocked(Box<UnlockedNodeState>),
}

struct NodeKernelState {
    lifecycle: NodeLifecycle,
    store_id: [u8; 32],
    boot_epoch: u64,
    next_commit_seq: u64,
    last_checkpoint_seq: u64,
    active_checkpoint_slot: u8,
    compaction_policy: CompactionPolicy,
    kernel: Kernel,
    snapshot_rev: u64,
    quota: ChunkQuotaLedger,
}

impl NodeKernelState {
    fn unlocked(&self) -> Result<&UnlockedNodeState, NodeError> {
        match &self.lifecycle {
            NodeLifecycle::Unlocked(st) => Ok(st),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Err(NodeError::Locked),
        }
    }

    fn unlocked_mut(&mut self) -> Result<&mut UnlockedNodeState, NodeError> {
        match &mut self.lifecycle {
            NodeLifecycle::Unlocked(st) => Ok(st),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Err(NodeError::Locked),
        }
    }
}

/// RAII drop guard releasing a runtime `ObjectLease` if an async workflow fails or is cancelled
/// before transferring lease ownership to the caller.
struct LeaseReleaseGuard<'a> {
    node: &'a LocalNode,
    lease_id: Option<LeaseId>,
}

impl<'a> LeaseReleaseGuard<'a> {
    fn new(node: &'a LocalNode, lease_id: LeaseId) -> Self {
        Self {
            node,
            lease_id: Some(lease_id),
        }
    }

    fn disarm(&mut self) -> Option<LeaseId> {
        self.lease_id.take()
    }
}

impl Drop for LeaseReleaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.lease_id.take()
            && let Ok(mut guard) = self.node.inner.lock()
        {
            let _ = guard.kernel.release_object_lease(id);
        }
    }
}

/// RAII guard resetting `ActiveBlobSession::write_in_progress` even on async cancellation.
struct SessionWriteGuard<'a> {
    node: &'a LocalNode,
    session: BlobWriteSessionId,
    rollback_tail_len: Option<usize>,
}

impl<'a> SessionWriteGuard<'a> {
    fn commit(&mut self) {
        self.rollback_tail_len = None;
    }
}

impl Drop for SessionWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.node.inner.lock()
            && let Ok(unlocked) = guard.unlocked_mut()
            && let Some(active) = unlocked.blob_sessions.get_mut(&self.session)
        {
            if let Some(prev_len) = self.rollback_tail_len
                && active.tail.len() >= prev_len
            {
                active.tail.truncate(prev_len);
            }
            active.write_in_progress = false;
        }
    }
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
    ForgetDomain(AccessDomainId),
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
                enc.array(4);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(4);
                w.reason.encode(&mut enc);
                w.record.encode(&mut enc);
            }
            Self::ForgetDomain(domain) => {
                enc.array(3);
                SchemaVersion.encode(&mut enc);
                enc.unsigned(5);
                domain.encode(&mut enc);
            }
        }
        enc.into_bytes()
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, NodeError> {
        let mut dec = Decoder::new(bytes);
        let len = dec.bounded_array_len_max(5).map_err(KernelError::from)?;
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
            (4, 4) => {
                let reason = LocalWorkReason::decode(&mut dec).map_err(KernelError::from)?;
                let record = SignedRecordV1::decode(&mut dec).map_err(KernelError::from)?;
                Self::LocalWork(LocalWorkEntry { reason, record })
            }
            (5, 3) => {
                let domain = AccessDomainId::decode(&mut dec).map_err(KernelError::from)?;
                Self::ForgetDomain(domain)
            }
            _ => return Err(KernelError::Decode(replica_kernel::DecodeError::InvalidValue).into()),
        };
        dec.finish().map_err(KernelError::from)?;
        Ok(out)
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
    let mut prev_cid: Option<BlobChunkId> = None;
    for _ in 0..n {
        let cid = BlobChunkId::decode(&mut dec).map_err(KernelError::from)?;
        if prev_cid.is_some_and(|prev| cid <= prev) {
            return Err(KernelError::Decode(replica_kernel::DecodeError::NonCanonical).into());
        }
        prev_cid = Some(cid);
        protected_chunks.insert(cid);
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

struct QueuedAdmitItem {
    record: SignedRecordV1,
    origin: AdmissionOrigin,
    fabric_ops_on_admit: Vec<FabricKvOp>,
    reply: oneshot::Sender<Result<AcceptOutcome, NodeError>>,
}

/// Atomic pointer persisted in `NS_META[META_KEY_CHECKPOINT_POINTER]` selecting the active A/B slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CheckpointPointerV1 {
    active_slot: u8,
    commit_seq: u64,
    ciphertext_hash: ContentHash,
}

impl CheckpointPointerV1 {
    fn new(
        active_slot: u8,
        commit_seq: u64,
        ciphertext_hash: ContentHash,
    ) -> Result<Self, replica_kernel::DecodeError> {
        if active_slot > 1 {
            return Err(replica_kernel::DecodeError::InvalidValue);
        }
        Ok(Self {
            active_slot,
            commit_seq,
            ciphertext_hash,
        })
    }
}

impl WireValue for CheckpointPointerV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.active_slot));
        encoder.unsigned(self.commit_seq);
        self.ciphertext_hash.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, replica_kernel::DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let raw_slot = u8::try_from(decoder.unsigned()?)
            .map_err(|_| replica_kernel::DecodeError::InvalidValue)?;
        let commit_seq = decoder.unsigned()?;
        let ciphertext_hash = ContentHash::decode(decoder)?;
        Self::new(raw_slot, commit_seq, ciphertext_hash)
    }
}

/// Complete AEAD-sealed checkpoint envelope stored in `NS_CHECKPOINT_SLOT[0 | 1]`.
struct NodeCheckpointEnvelopeV1 {
    checkpoint: KernelCheckpointV1,
    sealed_phase_secrets: Vec<(AccessDomainId, DomainControlId, replica_kernel::AeadBox)>,
}

impl WireValue for NodeCheckpointEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.checkpoint.encode(encoder);
        encoder.array(self.sealed_phase_secrets.len() as u64);
        for (domain, phase, sealed) in &self.sealed_phase_secrets {
            encoder.array(3);
            domain.encode(encoder);
            phase.encode(encoder);
            sealed.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, replica_kernel::DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let checkpoint = KernelCheckpointV1::decode(decoder)?;
        let count = decoder.bounded_array_len_max(MAX_CHECKPOINT_PHASE_SECRETS)?;
        let mut sealed_phase_secrets = Vec::new();
        for _ in 0..count {
            decoder.array(3)?;
            let domain = AccessDomainId::decode(decoder)?;
            let phase = DomainControlId::decode(decoder)?;
            let sealed = replica_kernel::AeadBox::decode(decoder)?;
            sealed_phase_secrets.push((domain, phase, sealed));
        }
        Ok(Self {
            checkpoint,
            sealed_phase_secrets,
        })
    }
}

/// Immutable, MAC-authenticated cold-tier record entry stored in `NS_COLD_RECORDS`.
/// Binds `commit_seq`, `(domain, object, record_id)`, and `meta` to `(master_key, store_id)` so
/// any offline tampering, metadata forgery, or cross-store replay fails closed on read.
struct ColdRecordEntryV1 {
    commit_seq: u64,
    signed: SignedRecordV1,
    meta: ColdRecordMeta,
    auth_tag: [u8; 32],
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn compute_cold_record_mac(
    master_key: &[u8; 32],
    store_id: &[u8; 32],
    commit_seq: u64,
    domain: AccessDomainId,
    object: ObjectId,
    signed_rid: RecordId,
    meta: &ColdRecordMeta,
) -> [u8; 32] {
    let seq_b = commit_seq.to_be_bytes();
    let meta_bytes = meta.to_canonical_bytes();
    replica_kernel::domain_separated_hash(
        MAC_COLD_RECORD,
        &[
            master_key,
            store_id,
            &seq_b,
            domain.as_bytes(),
            object.as_bytes(),
            signed_rid.as_bytes(),
            &meta_bytes,
        ],
    )
}

impl ColdRecordEntryV1 {
    fn new_authenticated(
        master_key: &[u8; 32],
        store_id: &[u8; 32],
        commit_seq: u64,
        signed: SignedRecordV1,
        meta: ColdRecordMeta,
    ) -> Self {
        let auth_tag = compute_cold_record_mac(
            master_key,
            store_id,
            commit_seq,
            signed.context.domain,
            signed.context.object,
            meta.record_id,
            &meta,
        );
        Self {
            commit_seq,
            signed,
            meta,
            auth_tag,
        }
    }

    fn verify_authenticated(
        &self,
        master_key: &[u8; 32],
        store_id: &[u8; 32],
        expected_domain: AccessDomainId,
        expected_object: Option<ObjectId>,
        expected_rid: Option<RecordId>,
    ) -> Result<(), NodeError> {
        let actual_rid = self.signed.record_id();
        if self.meta.record_id != actual_rid
            || self.signed.context.domain != expected_domain
            || self.meta.author != self.signed.context.author
            || self.meta.policy_phase != self.signed.context.policy_phase
        {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt cold record binding mismatch".into(),
            )));
        }
        if let Some(obj) = expected_object
            && self.signed.context.object != obj
        {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt cold record object mismatch".into(),
            )));
        }
        if let Some(rid) = expected_rid
            && actual_rid != rid
        {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt cold record id mismatch".into(),
            )));
        }
        let expected_tag = compute_cold_record_mac(
            master_key,
            store_id,
            self.commit_seq,
            self.signed.context.domain,
            self.signed.context.object,
            actual_rid,
            &self.meta,
        );
        if !ct_eq_32(&self.auth_tag, &expected_tag) {
            return Err(NodeError::Hal(HalError::Corrupt(
                "corrupt cold record mac mismatch".into(),
            )));
        }
        Ok(())
    }
}

impl WireValue for ColdRecordEntryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.commit_seq);
        self.signed.encode(encoder);
        self.meta.encode(encoder);
        encoder.bytes(&self.auth_tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, replica_kernel::DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let commit_seq = decoder.unsigned()?;
        let signed = SignedRecordV1::decode(decoder)?;
        let meta = ColdRecordMeta::decode(decoder)?;
        let auth_tag: [u8; 32] = decoder.fixed_bytes()?;
        Ok(Self {
            commit_seq,
            signed,
            meta,
            auth_tag,
        })
    }
}

fn cold_record_key(domain: AccessDomainId, object: ObjectId, record_id: RecordId) -> Vec<u8> {
    let mut k = Vec::with_capacity(96);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k.extend_from_slice(record_id.as_bytes());
    k
}

fn cold_object_prefix(domain: AccessDomainId, object: ObjectId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(domain.as_bytes());
    k.extend_from_slice(object.as_bytes());
    k
}

fn checkpoint_slot_aad(store_id: &[u8; 32], slot: u8, commit_seq: u64) -> [u8; 32] {
    let slot_b = [slot];
    let seq_b = commit_seq.to_be_bytes();
    replica_kernel::domain_separated_hash(AAD_CHECKPOINT_SLOT, &[store_id, &slot_b, &seq_b])
}

/// Pure fail-closed checkpoint pointer verification law (shared with Kani symbolic proofs).
const fn verify_checkpoint_pointer_match(
    ptr: CheckpointPointerV1,
    observed_ciphertext_hash: ContentHash,
    decoded_commit_seq: u64,
) -> bool {
    if ptr.active_slot > 1 || ptr.commit_seq != decoded_commit_seq {
        return false;
    }
    let a = ptr.ciphertext_hash.as_bytes();
    let b = observed_ciphertext_hash.as_bytes();
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub struct LocalNode {
    net: Arc<dyn RawNetPort>,
    store: Arc<dyn RawStorePort>,
    key_port: Arc<dyn KeyPort>,
    env: Arc<dyn EnvPort>,
    /// Single Async Write/Sweep Serialization Gate.
    write_sweep_gate: AsyncMutex<()>,
    /// Concurrent Group Commit queue drained by whichever writer acquires `write_sweep_gate`.
    admit_queue: Mutex<VecDeque<QueuedAdmitItem>>,
    /// `IndeterminateCommit` fault latch: when `Some(reason)`, all writes and GC sweeps are
    /// hard-rejected until `recover_from_store()` reconciles memory against `RawStorePort`.
    commit_latch: Arc<Mutex<Option<String>>>,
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
        b"spacekernel/node-phase-secret/v1",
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

        // 0. Check monotonic kernel-layer storage format version BEFORE replaying WAL/checkpoint.
        let stored_kernel_ver = store.get(NS_META, META_KEY_KERNEL_STORE_VERSION).await?;
        let is_kernel_store_empty = if stored_kernel_ver.is_none() {
            let one = NonZeroU32::MIN;
            let meta_empty = store
                .scan_range(NS_META, KeyRange { prefix: Vec::new() }, None, one)
                .await?
                .entries()
                .is_empty();
            let wal_empty = store
                .scan_range(NS_KERNEL_LOG, KeyRange { prefix: Vec::new() }, None, one)
                .await?
                .entries()
                .is_empty();
            meta_empty && wal_empty
        } else {
            false
        };
        let kernel_store_version_to_stamp = match evaluate_storage_gate(
            stored_kernel_ver.as_deref(),
            is_kernel_store_empty,
            STORAGE_VERSION_V1,
        )
        .map_err(|err| NodeError::Hal(storage_gate_error_to_hal("kernel store", err)))?
        {
            StorageGateAction::Bootstrap(ver) => Some(ver),
            StorageGateAction::Ready => None,
            StorageGateAction::Upgrade { from, to } => {
                return Err(NodeError::Hal(HalError::Store(format!(
                    "unsupported kernel store version {from} (expected {to})"
                ))));
            }
        };

        // 1. Advance monotonic boot_epoch & ensure durable store_id FIRST (fail closed on corrupt store_id!)
        let prev_boot = match store.get(NS_META, META_KEY_BOOT_EPOCH).await? {
            Some(bytes) => decode_u64_meta(&bytes)?,
            None => 0,
        };
        let boot_epoch = prev_boot.saturating_add(1);
        let boot_mono = env.monotonic_ms();
        let (store_id, store_id_is_new) = match store.get(NS_META, META_KEY_STORE_ID).await? {
            Some(bytes) => {
                let arr: [u8; 32] = bytes.as_ref().try_into().map_err(|_| {
                    HalError::Corrupt(format!(
                        "corrupt META_KEY_STORE_ID length {} (expected 32)",
                        bytes.len()
                    ))
                })?;
                (arr, false)
            }
            None => {
                let mut arr = [0u8; 32];
                env.fill_random(&mut arr);
                (arr, true)
            }
        };

        let persisted_sealed = store.get(NS_META, META_KEY_SEALED_DEVICE).await?;
        let local_device = match explicit_device {
            Some(dev) => Some(dev),
            None => match persisted_sealed {
                Some(bytes) => Some(unseal_device_identity(&master_key, &store_id, &bytes)?),
                None => None,
            },
        };
        let is_unlocked = local_device.is_some();

        // 2. Restore verified checkpoint (if any) and replay only the WAL tail strictly after it.
        let (mut kernel, max_seq, last_checkpoint_seq, active_checkpoint_slot) =
            Self::replay_kernel_from_store(&store, &store_id, &master_key, is_unlocked).await?;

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
        if let Some(ver) = kernel_store_version_to_stamp {
            boot_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_KERNEL_STORE_VERSION.to_vec(),
                value: Bytes::copy_from_slice(&encode_storage_version(ver)),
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
                let _ = kernel.restore_retention_pin(pin);
            }
        }
        store.commit_batch(boot_ops).await?;
        store.flush_durable().await?;

        // 4. Reconstruct physical chunk accounting (metadata-only scan, zero payload reads)
        let chunk_physical_sizes: BTreeMap<BlobChunkId, u64> =
            store.list_blob_chunk_sizes().await?.into_iter().collect();

        let lifecycle = match local_device {
            Some(dev) => NodeLifecycle::Unlocked(Box::new(UnlockedNodeState {
                master_key,
                local_device: dev,
                next_session_id: 1,
                blob_sessions: BTreeMap::new(),
                dedup_index: BTreeMap::new(),
                key_shard_ranges: BTreeMap::new(),
            })),
            None => NodeLifecycle::Uninitialized,
        };

        Ok(Arc::new(Self {
            net,
            store,
            key_port,
            env,
            write_sweep_gate: AsyncMutex::new(()),
            admit_queue: Mutex::new(VecDeque::new()),
            commit_latch: Arc::new(Mutex::new(None)),
            inner: Mutex::new(NodeKernelState {
                lifecycle,
                store_id,
                boot_epoch,
                next_commit_seq: max_seq.saturating_add(1),
                last_checkpoint_seq,
                active_checkpoint_slot,
                compaction_policy: CompactionPolicy::default(),
                kernel,
                snapshot_rev: 1,
                quota: ChunkQuotaLedger::from_existing(chunk_physical_sizes),
            }),
        }))
    }

    /// Single unified authenticated cold-row reader for one `(domain, object)` prefix:
    /// verifies CBOR decode, exact 96-byte key binding, constant-time MAC against `(master_key, store_id)`,
    /// skips hot and `DeterministicallyRejected` rows, and enforces exact `(cold_record_count, cold_records_digest)`
    /// parity so NO cold reader can silently drop, resurrect, or accept tampered/transplanted rows.
    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative cold-row verification requires exact store, key, object, and digest snapshot"
    )]
    async fn load_verified_cold_rows_for_object(
        store: &Arc<dyn RawStorePort>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        domain: AccessDomainId,
        object: ObjectId,
        hot_ids: &BTreeSet<RecordId>,
        rejected_ids: &BTreeSet<RecordId>,
        expected_cold_count: u64,
        expected_cold_digest: [u8; 32],
    ) -> Result<Vec<ColdRecordEntryV1>, NodeError> {
        let rows =
            Self::scan_prefix_all(store, NS_COLD_RECORDS, cold_object_prefix(domain, object))
                .await?;
        let mut observed_cold_count: u64 = 0;
        let mut observed_cold_digest = [0u8; 32];
        let mut out = Vec::new();
        for (key, raw) in rows {
            let entry = ColdRecordEntryV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            if key != cold_record_key(domain, object, entry.meta.record_id) {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt cold record key mismatch".into(),
                )));
            }
            entry.verify_authenticated(
                master_key,
                store_id,
                domain,
                Some(object),
                Some(entry.meta.record_id),
            )?;
            if hot_ids.contains(&entry.meta.record_id)
                || rejected_ids.contains(&entry.meta.record_id)
            {
                continue;
            }
            observed_cold_count = observed_cold_count.saturating_add(1);
            let fp = replica_kernel::cold_record_fingerprint(entry.meta.record_id);
            replica_kernel::xor_digest_in_place(&mut observed_cold_digest, &fp);
            out.push(entry);
        }
        if observed_cold_count != expected_cold_count
            || !ct_eq_32(&observed_cold_digest, &expected_cold_digest)
        {
            return Err(NodeError::Hal(HalError::Corrupt(
                "cold record set digest mismatch (missing or injected cold row)".into(),
            )));
        }
        Ok(out)
    }

    async fn load_cold_seal_metas_for_domain(
        store: &Arc<dyn RawStorePort>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        domain: AccessDomainId,
        cold_objects: &[(ObjectId, BTreeSet<RecordId>, u64, [u8; 32])],
        rejected_ids: &BTreeSet<RecordId>,
    ) -> Result<Vec<ColdSealRecordMeta>, NodeError> {
        let mut metas = Vec::new();
        for (obj_id, hot_ids, cold_count, cold_digest) in cold_objects {
            let entries = Self::load_verified_cold_rows_for_object(
                store,
                store_id,
                master_key,
                domain,
                *obj_id,
                hot_ids,
                rejected_ids,
                *cold_count,
                *cold_digest,
            )
            .await?;
            for entry in entries {
                metas.push(ColdSealRecordMeta {
                    object: *obj_id,
                    record_id: entry.meta.record_id,
                    policy_phase: entry.meta.policy_phase,
                    parents: entry.signed.context.parents.as_slice().to_vec(),
                });
            }
        }
        Ok(metas)
    }

    async fn load_cold_meta_map_from_store(
        store: &Arc<dyn RawStorePort>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        requests: &[ColdLookupRequest],
        max_commit_seq: u64,
    ) -> Result<BTreeMap<RecordId, Option<ColdRecordMeta>>, NodeError> {
        if requests.is_empty() {
            return Ok(BTreeMap::new());
        }
        let keys: Vec<Vec<u8>> = requests
            .iter()
            .map(|r| cold_record_key(r.domain, r.object, r.record_id))
            .collect();
        let vals = store.multi_get(NS_COLD_RECORDS, &keys).await?;
        let mut out = BTreeMap::new();
        for (req, val_opt) in requests.iter().zip(vals) {
            match val_opt {
                Some(raw) => {
                    let entry =
                        ColdRecordEntryV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    entry.verify_authenticated(
                        master_key,
                        store_id,
                        req.domain,
                        Some(req.object),
                        Some(req.record_id),
                    )?;
                    if entry.commit_seq <= max_commit_seq {
                        out.insert(req.record_id, Some(entry.meta));
                    } else {
                        out.insert(req.record_id, None);
                    }
                }
                None => {
                    out.insert(req.record_id, None);
                }
            }
        }
        Ok(out)
    }

    async fn replay_kernel_from_store(
        store: &Arc<dyn RawStorePort>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        unlock_objects: bool,
    ) -> Result<(Kernel, u64, u64, u8), NodeError> {
        let mut checkpoint_seq: u64 = 0;
        let mut active_slot: u8 = 0;
        let mut kernel = if let Some(ptr_bytes) =
            store.get(NS_META, META_KEY_CHECKPOINT_POINTER).await?
        {
            let ptr =
                CheckpointPointerV1::from_canonical_bytes(&ptr_bytes).map_err(KernelError::from)?;
            let slot_raw = store
                .get(NS_CHECKPOINT_SLOT, &[ptr.active_slot])
                .await?
                .ok_or_else(|| {
                    NodeError::Hal(HalError::Corrupt("missing active checkpoint slot".into()))
                })?;
            let observed_hash = derive_content_hash(&slot_raw);
            if observed_hash != ptr.ciphertext_hash {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "checkpoint ciphertext hash mismatch".into(),
                )));
            }
            let boxed = replica_kernel::AeadBox::from_canonical_bytes(&slot_raw)
                .map_err(KernelError::from)?;
            let aad = checkpoint_slot_aad(store_id, ptr.active_slot, ptr.commit_seq);
            let sym = replica_kernel::SymmetricKey::from_bytes(*master_key);
            let plain = Zeroizing::new(
                replica_kernel::aead_decrypt(&sym, &boxed, &aad).map_err(KernelError::from)?,
            );
            let envelope = NodeCheckpointEnvelopeV1::from_canonical_bytes(&plain)
                .map_err(KernelError::from)?;
            if !verify_checkpoint_pointer_match(ptr, observed_hash, envelope.checkpoint.commit_seq)
            {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "checkpoint pointer/commit_seq mismatch".into(),
                )));
            }
            let mut phase_secrets = BTreeMap::new();
            if unlock_objects {
                for (domain, phase, sealed) in &envelope.sealed_phase_secrets {
                    let sec = unseal_phase_secret(master_key, store_id, *domain, *phase, sealed)?;
                    phase_secrets.insert((*domain, *phase), sec);
                }
            }
            checkpoint_seq = ptr.commit_seq;
            active_slot = ptr.active_slot;
            Kernel::restore_from_checkpoint(envelope.checkpoint, phase_secrets, unlock_objects)?
        } else {
            Kernel::default()
        };

        let mut max_seq: u64 = checkpoint_seq;
        let start_cursor =
            (checkpoint_seq > 0).then(|| PageCursor(checkpoint_seq.to_be_bytes().to_vec()));
        let log_entries = Self::scan_ns_after(store, NS_KERNEL_LOG, start_cursor).await?;
        for (key, val) in log_entries {
            let mut entry_seq = max_seq;
            if key.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&key);
                let seq = u64::from_be_bytes(arr);
                if seq <= checkpoint_seq {
                    continue;
                }
                entry_seq = seq;
                max_seq = max_seq.max(seq);
            }
            match KernelLogEntryV1::decode_bytes(&val)? {
                KernelLogEntryV1::UserControl(r) => {
                    kernel.apply_user_control(r)?;
                }
                KernelLogEntryV1::DomainControl(r) => {
                    let (_, seals_phases) = kernel.preview_domain_control_seal_info(&r)?;
                    if unlock_objects && seals_phases {
                        let dom = r.domain;
                        let start = (dom, ObjectId::from_bytes([0u8; 32]));
                        let end = (dom, ObjectId::from_bytes([0xFF; 32]));
                        let cold_objects: Vec<(ObjectId, BTreeSet<RecordId>, u64, [u8; 32])> =
                            kernel
                                .objects()
                                .range(start..=end)
                                .filter(|(_, obj)| obj.has_cold_records())
                                .map(|(&(_, obj_id), obj)| {
                                    (
                                        obj_id,
                                        obj.admitted_records().keys().copied().collect(),
                                        obj.cold_record_count(),
                                        obj.cold_records_digest(),
                                    )
                                })
                                .collect();
                        if !cold_objects.is_empty() {
                            let rejected_ids: BTreeSet<RecordId> = kernel
                                .pending_cold_deletes()
                                .iter()
                                .filter(|(d, _, _)| *d == dom)
                                .map(|(_, _, rid)| *rid)
                                .collect();
                            let cold_metas = Self::load_cold_seal_metas_for_domain(
                                store,
                                store_id,
                                master_key,
                                dom,
                                &cold_objects,
                                &rejected_ids,
                            )
                            .await?;
                            let _ =
                                kernel.apply_domain_control_with_cold_mode(r, &cold_metas, true)?;
                        } else {
                            let _ = kernel.apply_domain_control_replay(r)?;
                        }
                    } else {
                        let _ = kernel.apply_domain_control_replay(r)?;
                    }
                }
                KernelLogEntryV1::PhaseSecret {
                    domain,
                    phase,
                    sealed,
                } => {
                    if unlock_objects {
                        let secret =
                            unseal_phase_secret(master_key, store_id, domain, phase, &sealed)?;
                        kernel.register_phase_secret(domain, phase, secret)?;
                    }
                }
                KernelLogEntryV1::AdmittedRecord(r) => {
                    if unlock_objects {
                        let prepared = kernel.prepare_accept_record_with_cold_ctx(
                            r.clone(),
                            AdmissionOrigin::Remote,
                            None,
                        );
                        if let Some(reqs) = prepared.cold_lookup_requests() {
                            let visible_floor = entry_seq.saturating_sub(1);
                            let cold_map = Self::load_cold_meta_map_from_store(
                                store,
                                store_id,
                                master_key,
                                reqs,
                                visible_floor,
                            )
                            .await?;
                            let resolved = kernel.prepare_accept_record_with_cold_ctx(
                                r,
                                AdmissionOrigin::Remote,
                                Some(&cold_map),
                            );
                            let _ = kernel.commit_prepared_accept(resolved);
                        } else {
                            let _ = kernel.commit_prepared_accept(prepared);
                        }
                    }
                }
                KernelLogEntryV1::LocalWork(w) => {
                    kernel.restore_local_work(w);
                }
                KernelLogEntryV1::ForgetDomain(domain) => {
                    let _ = kernel.forget_domain(domain);
                }
            }
        }
        Ok((kernel, max_seq, checkpoint_seq, active_slot))
    }

    /// Returns `true` when a prior persistence write/flush failed with an indeterminate outcome
    /// and `recover_from_store()` must be called before any further writes or GC sweeps.
    pub fn is_commit_indeterminate(&self) -> bool {
        self.commit_latch
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(true)
    }

    fn check_commit_healthy(&self) -> Result<(), NodeError> {
        let guard = self
            .commit_latch
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("commit latch poisoned".into())))?;
        if let Some(reason) = guard.as_ref() {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }
        Ok(())
    }

    fn latch_indeterminate(&self, reason: String) -> NodeError {
        if let Ok(mut guard) = self.commit_latch.lock() {
            *guard = Some(reason.clone());
        }
        NodeError::IndeterminateCommit(reason)
    }

    async fn persist_batch_durable(&self, ops: Vec<KvWriteOp>) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if ops.is_empty() {
            return Ok(());
        }
        if let Err(err) = self.store.commit_batch(ops).await {
            return Err(self.latch_indeterminate(format!("commit_batch failed: {err}")));
        }
        if let Err(err) = self.store.flush_durable().await {
            return Err(
                self.latch_indeterminate(format!("flush_durable failed after commit_batch: {err}"))
            );
        }
        Ok(())
    }

    async fn flush_durable_guarded(&self) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if let Err(err) = self.store.flush_durable().await {
            return Err(self.latch_indeterminate(format!("flush_durable failed: {err}")));
        }
        Ok(())
    }

    async fn put_blob_chunks_guarded(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if chunks.is_empty() {
            return Ok(());
        }
        if let Err(err) = self.store.put_blob_chunks(chunks).await {
            return Err(self.latch_indeterminate(format!("put_blob_chunks failed: {err}")));
        }
        Ok(())
    }

    async fn put_blob_chunk_guarded(&self, id: BlobChunkId, bytes: Bytes) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if let Err(err) = self.store.put_blob_chunk(id, bytes).await {
            return Err(self.latch_indeterminate(format!("put_blob_chunk failed: {err}")));
        }
        Ok(())
    }

    /// Reconciles in-memory `Kernel`, `next_commit_seq`, `RetentionPinRoot`, and physical chunk
    /// accounting against the authoritative state in `RawStorePort` after an `IndeterminateCommit`
    /// error. Clears the indeterminate latch ONLY after a fresh `flush_durable`
    /// and complete deterministic replay succeed.
    pub async fn recover_from_store(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        // 1. Establish a durable barrier on whatever is currently persisted in RawStorePort.
        self.store.flush_durable().await?;

        let (store_id, boot_epoch, master_key_opt, prev_quota_limit) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = match &guard.lifecycle {
                NodeLifecycle::Unlocked(st) => Some(st.master_key.clone()),
                NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
            };
            (
                guard.store_id,
                guard.boot_epoch,
                mk,
                guard.quota.physical_quota_bytes,
            )
        };

        // 2. Restore verified checkpoint (if present) and replay WAL tail in exact monotonic commit_seq order.
        let unlock_objects = master_key_opt.is_some();
        let master_key = match master_key_opt {
            Some(mk) => mk,
            None => self.key_port.load_or_create_master_key().await?,
        };
        let (mut kernel, max_seq, last_checkpoint_seq, active_checkpoint_slot) =
            Self::replay_kernel_from_store(&self.store, &store_id, &master_key, unlock_objects)
                .await?;

        // 3. Reconstruct durable RetentionPinRoot from NS_RETENTION_PIN.
        let now_mono = self.env.monotonic_ms();
        for (_key, val) in Self::scan_all_ns(&self.store, NS_RETENTION_PIN).await? {
            let mut pin = decode_retention_pin(&val)?;
            if pin.remaining_ttl_ms > 0 {
                if pin.checkpoint_boot_epoch != boot_epoch {
                    pin.reanchor(boot_epoch, now_mono);
                }
                let _ = kernel.restore_retention_pin(pin);
            }
        }

        // 4. Reconstruct physical chunk accounting & preserve configured quota ceiling.
        let chunk_physical_sizes: BTreeMap<BlobChunkId, u64> = self
            .store
            .list_blob_chunk_sizes()
            .await?
            .into_iter()
            .collect();
        let mut rebuilt_quota = ChunkQuotaLedger::from_existing(chunk_physical_sizes);
        rebuilt_quota.set_quota(prev_quota_limit);

        // 5. Commit reconciled state and release indeterminate latch atomically.
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if let NodeLifecycle::Unlocked(st) = &mut guard.lifecycle {
                st.blob_sessions.clear();
                st.dedup_index.clear();
            }
            guard.kernel = kernel;
            guard.next_commit_seq = max_seq.saturating_add(1);
            guard.last_checkpoint_seq = last_checkpoint_seq;
            guard.active_checkpoint_slot = active_checkpoint_slot;
            guard.quota = rebuilt_quota;
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        if let Ok(mut latch) = self.commit_latch.lock() {
            *latch = None;
        }
        Ok(())
    }

    async fn scan_all_ns(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        Self::scan_ns_after(store, ns, None).await
    }

    async fn scan_ns_after(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
        initial_cursor: Option<PageCursor>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        let mut out = Vec::new();
        let mut cursor = initial_cursor;
        let page_limit = NonZeroU32::MIN.saturating_add(255);
        loop {
            let page = store
                .scan_range(ns, KeyRange::default(), cursor, page_limit)
                .await?;
            let (entries, next_cursor) = page.into_parts();
            out.extend(entries);
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(out)
    }

    async fn scan_prefix_all(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
        prefix: Vec<u8>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        let mut out = Vec::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(255);
        loop {
            let page = store
                .scan_range(
                    ns,
                    KeyRange {
                        prefix: prefix.clone(),
                    },
                    cursor,
                    page_limit,
                )
                .await?;
            let (entries, next_cursor) = page.into_parts();
            out.extend(entries);
            match next_cursor {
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
            commit_latch: Arc::clone(&self.commit_latch),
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
        let _ = guard.unlocked()?;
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

    /// Reads an AEAD-sealed local KV entry from kernel-private `NS_SEALED_LOCAL_KV` using the node master key.
    pub async fn get_sealed_local_kv(&self, key: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
        };
        let Some(raw) = self.store.get(NS_SEALED_LOCAL_KV, key).await? else {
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

    /// Seals and durably writes a local KV entry under the node master key in kernel-private `NS_SEALED_LOCAL_KV`.
    pub async fn put_sealed_local_kv(&self, key: &[u8], value: &[u8]) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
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
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_SEALED_LOCAL_KV,
            key: key.to_vec(),
            value: Bytes::from(enc.into_bytes()),
        }])
        .await?;
        Ok(())
    }

    /// Deletes a local KV entry from kernel-private `NS_SEALED_LOCAL_KV`.
    pub async fn delete_sealed_local_kv(&self, key: &[u8]) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
        }
        self.persist_batch_durable(vec![KvWriteOp::Delete {
            ns: NS_SEALED_LOCAL_KV,
            key: key.to_vec(),
        }])
        .await?;
        Ok(())
    }

    pub fn lifecycle_status(&self) -> NodeLifecycleStatus {
        self.inner
            .lock()
            .map(|g| match &g.lifecycle {
                NodeLifecycle::Uninitialized => NodeLifecycleStatus::Uninitialized,
                NodeLifecycle::Locked => NodeLifecycleStatus::Locked,
                NodeLifecycle::Unlocked(st) => NodeLifecycleStatus::Unlocked {
                    user: st.local_device.user_id(),
                    device: st.local_device.device_id(),
                },
            })
            .unwrap_or(NodeLifecycleStatus::Locked)
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner
            .lock()
            .map(|g| matches!(g.lifecycle, NodeLifecycle::Unlocked(_)))
            .unwrap_or(false)
    }

    pub fn local_user_opt(&self) -> Option<UserId> {
        self.inner.lock().ok().and_then(|g| match &g.lifecycle {
            NodeLifecycle::Unlocked(st) => Some(st.local_device.user_id()),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
        })
    }

    pub fn local_device_opt(&self) -> Option<DeviceId> {
        self.inner.lock().ok().and_then(|g| match &g.lifecycle {
            NodeLifecycle::Unlocked(st) => Some(st.local_device.device_id()),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
        })
    }

    pub fn local_device(&self) -> Result<DeviceIdentity, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.unlocked()?.local_device.clone())
    }

    /// Initializes a brand-new user identity and first device on an uninitialized store,
    /// sealing the device seed under `KeyPort` and committing genesis `UserControlRecordV1`s.
    pub async fn initialize_identity(
        &self,
        user: &replica_kernel::UserIdentity,
        device_seed: [u8; 32],
    ) -> Result<DeviceIdentity, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        // Refuse identity initialization on ANY already-initialized node (even while locked!).
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let store_id = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !matches!(guard.lifecycle, NodeLifecycle::Uninitialized) {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            guard.store_id
        };
        let master_key = self.key_port.load_or_create_master_key().await?;
        let device = DeviceIdentity::from_seed(user.user_id(), device_seed);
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
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        let r1 = UserControlRecordV1::sign(
            user,
            1,
            replica_kernel::UserControlOp::SetDeviceEndpoint {
                device: device.device_id(),
                endpoint,
            },
        );
        let r2 = UserControlRecordV1::sign(
            user,
            2,
            replica_kernel::UserControlOp::SetManagementHost {
                device: device.device_id(),
            },
        );
        staged.apply_user_control(r0.clone())?;
        staged.apply_user_control(r1.clone())?;
        staged.apply_user_control(r2.clone())?;

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed =
            seal_device_identity(&master_key, &store_id, nonce, user.user_id(), &device_seed)?;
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
        self.persist_batch_durable(ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.lifecycle = NodeLifecycle::Unlocked(Box::new(UnlockedNodeState {
            master_key,
            local_device: device.clone(),
            next_session_id: 1,
            blob_sessions: BTreeMap::new(),
            dedup_index: BTreeMap::new(),
            key_shard_ranges: BTreeMap::new(),
        }));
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
        self.check_commit_healthy()?;
        // Refuse adopting a new identity on ANY already-initialized node (even while locked!).
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let store_id = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !matches!(guard.lifecycle, NodeLifecycle::Uninitialized) {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            guard.store_id
        };
        let master_key = self.key_port.load_or_create_master_key().await?;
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
            .user(user_id)
            .is_some_and(|u| u.is_device_active(device.device_id()))
        {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }

        // Sort root domains BEFORE managed child domains so child Genesis never fails with MissingParentControlAnchor.
        let mut root_bundles = Vec::new();
        let mut child_bundles = Vec::new();
        for bundle in domains {
            let is_child = bundle.controls().first().is_some_and(|dc| {
                matches!(
                    &dc.op,
                    replica_kernel::DomainControlOp::Genesis { spec, .. } if spec.is_managed_child()
                )
            });
            if is_child {
                child_bundles.push(bundle);
            } else {
                root_bundles.push(bundle);
            }
        }
        for bundle in root_bundles.into_iter().chain(child_bundles) {
            let (controls, phase_secrets) = bundle.into_parts();
            let Some(expected_domain) = controls.first().map(|dc| dc.domain) else {
                continue;
            };
            for dc in controls {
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
            for (phase, secret) in phase_secrets {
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

        self.persist_batch_durable(ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.lifecycle = NodeLifecycle::Unlocked(Box::new(UnlockedNodeState {
            master_key,
            local_device: device.clone(),
            next_session_id: 1,
            blob_sessions: BTreeMap::new(),
            dedup_index: BTreeMap::new(),
            key_shard_ranges: BTreeMap::new(),
        }));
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
        self.check_commit_healthy()?;
        let (record, commit_seq) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let dev = &guard.unlocked()?.local_device;
            let next_u_seq = guard
                .kernel
                .user(dev.user_id())
                .map_or(0, |st| st.records().len() as u64);
            let record = UserControlRecordV1::sign_by_device(dev, next_u_seq, op);
            guard.kernel.validate_user_control(&record)?;
            (record, guard.next_commit_seq)
        };

        let value = Bytes::from(KernelLogEntryV1::UserControl(record.clone()).encode_bytes());
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: commit_seq.to_be_bytes().to_vec(),
            value,
        }])
        .await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel.apply_user_control(record.clone())?;
        guard.next_commit_seq = commit_seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(record)
    }

    pub fn user_devices(&self, user: UserId) -> Result<Vec<UserDeviceSummary>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(st) = guard.kernel.user(user) else {
            return Ok(Vec::new());
        };
        let mgmt_host = st.management_host();
        Ok(st
            .devices()
            .iter()
            .map(|(&device, dev_status)| match dev_status {
                DeviceStatus::Active { endpoint, .. } => UserDeviceSummary {
                    device,
                    endpoint: *endpoint,
                    status: if mgmt_host == Some(device) {
                        UserDeviceStatus::ManagementHost
                    } else {
                        UserDeviceStatus::Active
                    },
                },
                DeviceStatus::Retired => UserDeviceSummary {
                    device,
                    endpoint: None,
                    status: UserDeviceStatus::Retired,
                },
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
            .user(user)
            .map(|st| st.records().to_vec())
            .unwrap_or_default())
    }

    pub fn domain_all_phase_secrets(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeMap<DomainControlId, PhaseSecret>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let start = (domain, DomainControlId::from_bytes([0u8; 32]));
        let end = (domain, DomainControlId::from_bytes([0xFF; 32]));
        Ok(guard
            .kernel
            .phase_secrets()
            .range(start..=end)
            .map(|(&(_, cid), sec)| (cid, sec.clone()))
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
        let prev = std::mem::replace(&mut guard.lifecycle, NodeLifecycle::Locked);
        match prev {
            NodeLifecycle::Unlocked(unlocked) => {
                for (_, sess) in unlocked.blob_sessions {
                    let _ = guard.kernel.release_object_lease(sess.lease_id);
                }
                guard.kernel.clear_session_state();
            }
            NodeLifecycle::Uninitialized => {
                // Remain Uninitialized; do not falsely promote to Locked when no identity exists.
                guard.lifecycle = NodeLifecycle::Uninitialized;
            }
            NodeLifecycle::Locked => {}
        }
        Ok(())
    }

    pub async fn unlock(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (already_unlocked, store_id, existing_pins) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            (
                matches!(guard.lifecycle, NodeLifecycle::Unlocked(_)),
                guard.store_id,
                guard
                    .kernel
                    .retention_pins()
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        if already_unlocked {
            return Ok(());
        }
        let key = self.key_port.load_or_create_master_key().await?;
        let sealed = self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .ok_or(NodeError::Locked)?;
        let device = unseal_device_identity(&key, &store_id, &sealed)?;
        let (mut staged, max_seq, last_checkpoint_seq, active_checkpoint_slot) =
            Self::replay_kernel_from_store(&self.store, &store_id, &key, true).await?;
        for pin in existing_pins {
            let _ = staged.restore_retention_pin(pin);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel = staged;
        guard.next_commit_seq = max_seq.saturating_add(1);
        guard.last_checkpoint_seq = last_checkpoint_seq;
        guard.active_checkpoint_slot = active_checkpoint_slot;
        guard.lifecycle = NodeLifecycle::Unlocked(Box::new(UnlockedNodeState {
            master_key: key,
            local_device: device,
            next_session_id: 1,
            blob_sessions: BTreeMap::new(),
            dedup_index: BTreeMap::new(),
            key_shard_ranges: BTreeMap::new(),
        }));
        Ok(())
    }

    pub fn set_physical_quota_bytes(&self, quota: Option<u64>) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.quota.set_quota(quota);
        Ok(())
    }

    pub fn storage_stats(&self) -> Result<BlobStorageStats, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.quota.stats())
    }

    // ==================== Handshake Verification Bridge ====================

    pub fn start_handshake(
        &self,
        expected_server_endpoint: crate::EndpointId,
        peer_meta: Vec<u8>,
    ) -> Result<(PeerHandshakeInitiator, HandshakeHello), NodeError> {
        let dev = self.local_device()?;
        let local_ep = self.net.local_endpoint_id();
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeInitiator::start(
            &dev,
            local_ep,
            expected_server_endpoint,
            nonce,
            peer_meta,
        )?)
    }

    pub fn respond_handshake(
        &self,
        expected_client_endpoint: crate::EndpointId,
        peer_meta: Vec<u8>,
        client_hello: HandshakeHello,
    ) -> Result<(PeerHandshakeResponder, HandshakeAuth), NodeError> {
        let dev = self.local_device()?;
        let local_ep = self.net.local_endpoint_id();
        let mut nonce = [0u8; 32];
        self.env.fill_random(&mut nonce);
        Ok(PeerHandshakeResponder::respond(
            &dev,
            local_ep,
            expected_client_endpoint,
            nonce,
            peer_meta,
            client_hello,
        )?)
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
        let local_device = &guard.unlocked()?.local_device;
        Ok(initiator.verify_server_and_finish(local_device, server_auth, guard.kernel.users())?)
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
        let _ = guard.unlocked()?;
        Ok(responder.verify_client_finish(client_sig, guard.kernel.users())?)
    }

    // ==================== Persist-Before-Commit Control & Atomic Admission ====================

    pub async fn apply_user_control(&self, record: UserControlRecordV1) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let seq = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.kernel.validate_user_control(&record)?;
            guard.next_commit_seq
        };

        let value = Bytes::from(KernelLogEntryV1::UserControl(record.clone()).encode_bytes());
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: seq.to_be_bytes().to_vec(),
            value,
        }])
        .await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel.apply_user_control(record)?;
        guard.next_commit_seq = seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    pub async fn apply_domain_control(
        &self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_control_with_fabric_ops_mode(record, Vec::new(), false)
            .await
    }

    pub async fn apply_domain_control_with_fabric_ops(
        &self,
        record: DomainControlRecordV1,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_control_with_fabric_ops_mode(record, fabric_ops, false)
            .await
    }

    pub async fn apply_domain_control_with_fabric_ops_mode(
        &self,
        record: DomainControlRecordV1,
        fabric_ops: Vec<FabricKvOp>,
        replay_prefix: bool,
    ) -> Result<DomainControlId, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (seq, cold_scan_ctx) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let (_, seals_phases) = guard
                .kernel
                .preview_domain_control_seal_info_mode(&record, replay_prefix)?;
            let scan_ctx = if seals_phases && let Ok(unlocked) = guard.unlocked() {
                let dom = record.domain;
                let start = (dom, ObjectId::from_bytes([0u8; 32]));
                let end = (dom, ObjectId::from_bytes([0xFF; 32]));
                let cold_objects: Vec<(ObjectId, BTreeSet<RecordId>, u64, [u8; 32])> = guard
                    .kernel
                    .objects()
                    .range(start..=end)
                    .filter(|(_, obj)| obj.has_cold_records())
                    .map(|(&(_, obj_id), obj)| {
                        (
                            obj_id,
                            obj.admitted_records().keys().copied().collect(),
                            obj.cold_record_count(),
                            obj.cold_records_digest(),
                        )
                    })
                    .collect();
                if cold_objects.is_empty() {
                    None
                } else {
                    let rejected_ids: BTreeSet<RecordId> = guard
                        .kernel
                        .pending_cold_deletes()
                        .iter()
                        .filter(|(d, _, _)| *d == dom)
                        .map(|(_, _, rid)| *rid)
                        .collect();
                    Some((
                        guard.store_id,
                        unlocked.master_key.clone(),
                        cold_objects,
                        rejected_ids,
                    ))
                }
            } else {
                None
            };
            (guard.next_commit_seq, scan_ctx)
        };

        let cold_metas =
            if let Some((store_id, master_key, cold_objects, rejected_ids)) = cold_scan_ctx {
                Self::load_cold_seal_metas_for_domain(
                    &self.store,
                    &store_id,
                    &master_key,
                    record.domain,
                    &cold_objects,
                    &rejected_ids,
                )
                .await?
            } else {
                Vec::new()
            };

        let value = Bytes::from(KernelLogEntryV1::DomainControl(record.clone()).encode_bytes());
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: seq.to_be_bytes().to_vec(),
            value,
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let cid =
            guard
                .kernel
                .apply_domain_control_with_cold_mode(record, &cold_metas, replay_prefix)?;
        guard.next_commit_seq = seq.saturating_add(1);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(cid)
    }

    pub fn certified_replay_prefix_ids(
        &self,
        records: &[DomainControlRecordV1],
    ) -> Result<BTreeSet<DomainControlId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.certified_replay_prefix_ids(records))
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
            let _ = guard.unlocked()?;
            guard.kernel.clone()
        };
        let certified = staged.certified_replay_prefix_ids(controls);
        for dc in controls {
            let replay = certified.contains(&dc.control_id());
            let _ = staged.apply_domain_control_with_cold_mode(dc.clone(), &[], replay)?;
        }
        let Some(dom) = staged.domain(domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| staged.domain(pid));
        Ok(dom.effective_role(user, parent))
    }

    /// Pure read-only dry-run verifying an invitation admission response BEFORE mutating local
    /// state: checks that `domain_controls` contains `expected_grant` issued by
    /// `expected_grant.issuer`, that `expected_grant.issuer.user` holds authority in `domain`,
    /// and that `claimer` is admitted with an active effective role.
    pub fn preview_invitation_admission(
        &self,
        domain: AccessDomainId,
        expected_grant: &replica_kernel::JoinGrantSpec,
        claimer: UserId,
        member_user_controls: &[UserControlRecordV1],
        domain_controls: &[DomainControlRecordV1],
    ) -> Result<BTreeSet<DomainControlId>, NodeError> {
        let mut staged = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            guard.kernel.clone()
        };
        for uc in member_user_controls {
            let _res = staged.apply_user_control(uc.clone());
        }
        let certified = staged.certified_replay_prefix_ids(domain_controls);
        for dc in domain_controls {
            let replay = certified.contains(&dc.control_id());
            let _ = staged.apply_domain_control_with_cold_mode(dc.clone(), &[], replay)?;
        }
        let dom = staged
            .domain(domain)
            .ok_or(NodeError::Kernel(KernelError::UnknownDomain))?;
        let Some(on_chain_grant) = dom.join_grants().get(&expected_grant.grant_id) else {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        };
        if on_chain_grant.spec() != expected_grant {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| staged.domain(pid));
        if dom.effective_role(claimer, parent).is_none() {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }
        Ok(certified)
    }

    /// Pure read-only dry-run staging candidate `user_controls` and `domain_controls` for a
    /// target domain (and optional parent) to determine which `UserId`s are referenced by
    /// cryptographically accepted domain controls — preventing unverified control frames from
    /// injecting synthetic `UserControlRecordV1` chains into the WAL.
    pub fn preview_accepted_control_sync_users(
        &self,
        domain: AccessDomainId,
        parent_domain: Option<AccessDomainId>,
        candidate_user_controls: &[UserControlRecordV1],
        candidate_domain_controls: &[DomainControlRecordV1],
    ) -> Result<(BTreeSet<UserId>, BTreeSet<DomainControlId>), NodeError> {
        let mut staged = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            guard.kernel.clone()
        };
        for uc in candidate_user_controls {
            let _res = staged.apply_user_control(uc.clone());
        }
        let certified = staged.certified_replay_prefix_ids(candidate_domain_controls);
        let mut accepted_users = BTreeSet::new();
        for dc in candidate_domain_controls {
            if dc.domain != domain && Some(dc.domain) != parent_domain {
                continue;
            }
            let replay = certified.contains(&dc.control_id());
            if staged
                .apply_domain_control_with_cold_mode(dc.clone(), &[], replay)
                .is_ok()
            {
                accepted_users.insert(dc.author.user);
                match &dc.op {
                    replica_kernel::DomainControlOp::Genesis {
                        spec,
                        initial_members,
                    } => {
                        accepted_users.insert(spec.founder);
                        for &u in initial_members.keys() {
                            accepted_users.insert(u);
                        }
                    }
                    replica_kernel::DomainControlOp::SetMemberRole { user, .. }
                    | replica_kernel::DomainControlOp::AdmitByGrant { user, .. }
                    | replica_kernel::DomainControlOp::RemoveMember { user } => {
                        accepted_users.insert(*user);
                    }
                    replica_kernel::DomainControlOp::AuthorizeChildTakeover {
                        successor, ..
                    } => {
                        accepted_users.insert(successor.user);
                    }
                    replica_kernel::DomainControlOp::SetDesignatedSuccessor {
                        successor: Some(dev),
                    }
                    | replica_kernel::DomainControlOp::FreezeEpoch {
                        designated_successor: Some(dev),
                    } => {
                        accepted_users.insert(dev.user);
                    }
                    replica_kernel::DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                        accepted_users.insert(recipient.user);
                    }
                    _ => {}
                }
            }
        }
        Ok((accepted_users, certified))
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
        self.check_commit_healthy()?;
        let (seq, master_key, store_id) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            let _ = guard.kernel.validate_phase_secret(domain, phase, &secret)?;
            (guard.next_commit_seq, mk, guard.store_id)
        };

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
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel.register_phase_secret(domain, phase, secret)?;
        guard.next_commit_seq = seq.saturating_add(1);
        Ok(())
    }

    pub fn set_compaction_policy(&self, policy: CompactionPolicy) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.compaction_policy = policy;
        Ok(())
    }

    pub fn compaction_policy(&self) -> Result<CompactionPolicy, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.compaction_policy)
    }

    /// Returns the number of WAL entries currently stored in `NS_KERNEL_LOG`.
    pub async fn wal_entry_count(&self) -> Result<usize, NodeError> {
        Ok(Self::scan_all_ns(&self.store, NS_KERNEL_LOG).await?.len())
    }

    /// Locally removes all durable and in-memory kernel state associated with `domain` without
    /// emitting any domain control records or rotating keys.
    ///
    /// Persists a `ForgetDomain` WAL entry and deletes all cold-record rows, key-shard rows, and
    /// domain-owned retention pins in a single durable transaction, then compacts the checkpoint
    /// and reclaims orphaned blob chunks.
    pub async fn forget_domain(&self, domain: AccessDomainId) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let (commit_seq, pin_ids) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            let mut pin_ids = Vec::new();
            for (&(d, rid), _) in guard.kernel.record_index_iter() {
                if d == domain && guard.kernel.retention_pins().contains_key(&rid) {
                    pin_ids.push(rid);
                }
            }
            for entry in guard.kernel.local_works() {
                if entry.record.context.domain == domain {
                    let rid = entry.record.record_id();
                    if guard.kernel.retention_pins().contains_key(&rid) {
                        pin_ids.push(rid);
                    }
                }
            }
            (guard.next_commit_seq, pin_ids)
        };

        let cold_rows =
            Self::scan_prefix_all(&self.store, NS_COLD_RECORDS, domain.as_bytes().to_vec()).await?;
        let shard_rows =
            Self::scan_prefix_all(&self.store, NS_KEY_SHARDS, domain.as_bytes().to_vec()).await?;

        let mut ops = Vec::with_capacity(1 + cold_rows.len() + shard_rows.len() + pin_ids.len());
        ops.push(KvWriteOp::Put {
            ns: NS_KERNEL_LOG,
            key: commit_seq.to_be_bytes().to_vec(),
            value: Bytes::from(KernelLogEntryV1::ForgetDomain(domain).encode_bytes()),
        });
        for (k, _) in cold_rows {
            ops.push(KvWriteOp::Delete {
                ns: NS_COLD_RECORDS,
                key: k,
            });
        }
        for (k, _) in shard_rows {
            ops.push(KvWriteOp::Delete {
                ns: NS_KEY_SHARDS,
                key: k,
            });
        }
        for rid in pin_ids {
            ops.push(KvWriteOp::Delete {
                ns: NS_RETENTION_PIN,
                key: rid.as_bytes().to_vec(),
            });
        }

        self.persist_batch_durable(ops).await?;

        let extra_pins = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard.next_commit_seq = commit_seq.saturating_add(1);
            if let Ok(unlocked) = guard.unlocked_mut() {
                unlocked.key_shard_ranges.retain(|&(d, _), _| d != domain);
            }
            guard.kernel.forget_domain(domain)
        };

        if !extra_pins.is_empty() {
            let pin_deletes = extra_pins
                .into_iter()
                .map(|rid| KvWriteOp::Delete {
                    ns: NS_RETENTION_PIN,
                    key: rid.as_bytes().to_vec(),
                })
                .collect();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort deletion of expired retention pins during domain purge"
            )]
            let _ = self.persist_batch_durable(pin_deletes).await;
        }

        // Best-effort checkpoint compaction to truncate earlier WAL entries referencing `domain`.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort checkpoint compaction after domain purge"
        )]
        let _ = self.compact_checkpoint_locked().await;
        drop(_gate);

        // Best-effort conservative blob GC sweep to reclaim chunks orphaned by the removed domain.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort conservative GC sweep after domain purge"
        )]
        let _ = self.step_conservative_gc(usize::MAX).await;
        Ok(())
    }

    /// Persists an AEAD-authenticated dual-slot checkpoint and truncates covered WAL entries.
    /// Strict 3-barrier crash-safe order:
    /// 1. Write sealed checkpoint to inactive slot (`active_slot ^ 1`) + `flush_durable`.
    /// 2. Atomically switch `NS_META[checkpoint_ptr_v1]` to the new slot + `flush_durable`.
    /// 3. Delete covered `NS_KERNEL_LOG` entries (`seq <= commit_seq`) + `flush_durable`.
    pub async fn compact_checkpoint(&self) -> Result<bool, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.compact_checkpoint_locked().await
    }

    async fn compact_checkpoint_locked(&self) -> Result<bool, NodeError> {
        self.check_commit_healthy()?;
        let (store_id, master_key, next_slot, commit_seq, checkpoint, phase_secrets, cold_deletes) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let master_key = guard.unlocked()?.master_key.clone();
            let current_seq = guard.next_commit_seq.saturating_sub(1);
            if current_seq <= guard.last_checkpoint_seq || guard.kernel.has_pending_dependencies() {
                return Ok(false);
            }
            let hot_cap = guard
                .compaction_policy
                .hot_record_cap
                .min(replica_kernel::MAX_CHECKPOINT_HOT_RECORDS_PER_OBJ);
            if hot_cap < usize::MAX {
                let _ = guard.kernel.evict_all_cold_records(hot_cap);
            }
            let next_slot = guard.active_checkpoint_slot ^ 1;
            let cp = guard.kernel.export_checkpoint(current_seq);
            let secrets: Vec<(AccessDomainId, DomainControlId, PhaseSecret)> = guard
                .kernel
                .phase_secrets()
                .iter()
                .map(|(&(d, p), s)| (d, p, s.clone()))
                .collect();
            let cold_deletes: Vec<(AccessDomainId, ObjectId, RecordId)> = guard
                .kernel
                .pending_cold_deletes()
                .iter()
                .copied()
                .collect();
            // Fail-safe: NEVER write an undecodable checkpoint or truncate the WAL if any
            // collection exceeds canonical decoder limits (`MAX_CHECKPOINT_*`).
            if !cp.fits_decode_limits() || secrets.len() > MAX_CHECKPOINT_PHASE_SECRETS {
                return Ok(false);
            }
            (
                guard.store_id,
                master_key,
                next_slot,
                current_seq,
                cp,
                secrets,
                cold_deletes,
            )
        };

        let mut sealed_phase_secrets = Vec::with_capacity(phase_secrets.len());
        for (domain, phase, secret) in &phase_secrets {
            let mut nonce = [0u8; 24];
            self.env.fill_random(&mut nonce);
            let sealed = seal_phase_secret(&master_key, &store_id, *domain, *phase, nonce, secret)?;
            sealed_phase_secrets.push((*domain, *phase, sealed));
        }

        let envelope = NodeCheckpointEnvelopeV1 {
            checkpoint,
            sealed_phase_secrets,
        };
        let plain = Zeroizing::new(envelope.to_canonical_bytes());
        let mut slot_nonce = [0u8; 24];
        self.env.fill_random(&mut slot_nonce);
        let aad = checkpoint_slot_aad(&store_id, next_slot, commit_seq);
        let sym = replica_kernel::SymmetricKey::from_bytes(*master_key);
        let boxed =
            replica_kernel::aead_encrypt(&sym, ObjectNonce::from_bytes(slot_nonce), &aad, &plain)
                .map_err(KernelError::from)?;
        let slot_bytes = Bytes::from(boxed.to_canonical_bytes());
        let ciphertext_hash = derive_content_hash(&slot_bytes);
        let ptr = CheckpointPointerV1::new(next_slot, commit_seq, ciphertext_hash)
            .map_err(KernelError::from)?;
        let ptr_bytes = Bytes::from(ptr.to_canonical_bytes());

        // Barrier 1: persist complete checkpoint payload to the inactive slot durably FIRST.
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_CHECKPOINT_SLOT,
            key: vec![next_slot],
            value: slot_bytes,
        }])
        .await?;

        // Barrier 2: atomically advance pointer to the new slot AND purge any HistorySeal-evicted
        // `NS_COLD_RECORDS` rows in ONE atomic transaction + flush_durable BEFORE WAL truncation.
        let mut barrier2_ops = Vec::with_capacity(1 + cold_deletes.len());
        barrier2_ops.push(KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_CHECKPOINT_POINTER.to_vec(),
            value: ptr_bytes,
        });
        for &(dom, obj, rid) in &cold_deletes {
            barrier2_ops.push(KvWriteOp::Delete {
                ns: NS_COLD_RECORDS,
                key: cold_record_key(dom, obj, rid),
            });
        }
        self.persist_batch_durable(barrier2_ops).await?;

        // Barrier 3: truncate WAL entries strictly covered by the new durable checkpoint.
        if let Err(err) = self
            .store
            .delete_range(
                NS_KERNEL_LOG,
                0u64.to_be_bytes().to_vec(),
                commit_seq.to_be_bytes().to_vec(),
            )
            .await
        {
            return Err(self.latch_indeterminate(format!("wal delete_range failed: {err}")));
        }
        self.flush_durable_guarded().await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.kernel.clear_pending_cold_deletes(&cold_deletes);
        guard.active_checkpoint_slot = next_slot;
        guard.last_checkpoint_seq = commit_seq;
        Ok(true)
    }

    async fn maybe_auto_compact_locked(&self) -> Result<(), NodeError> {
        let should_compact = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let interval = guard.compaction_policy.wal_compaction_interval;
            let committed = guard.next_commit_seq.saturating_sub(1);
            interval > 0
                && matches!(guard.lifecycle, NodeLifecycle::Unlocked(_))
                && !guard.kernel.has_pending_dependencies()
                && committed.saturating_sub(guard.last_checkpoint_seq) >= interval
        };
        if should_compact {
            let _ = self.compact_checkpoint_locked().await?;
        }
        Ok(())
    }

    /// Single ACID Persist-Before-Commit transaction combining `Kernel::accept_record`,
    /// cold-record mirroring, and caller's restricted `FabricKvOp`s.
    /// Concurrent callers automatically coalesce into a single Group Commit transaction under
    /// `write_sweep_gate` with zero artificial delay when uncontended.
    pub async fn admit_record_with_fabric_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        fabric_ops_on_admit: Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let (tx, mut rx) = oneshot::channel();
        {
            let mut q = self
                .admit_queue
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("admit queue poisoned".into())))?;
            q.push_back(QueuedAdmitItem {
                record,
                origin,
                fabric_ops_on_admit,
                reply: tx,
            });
        }

        // Loop until our own queued item has been committed (either by an earlier leader or by us
        // across consecutive `MAX_COALESCED_ADMIT_BATCH` sweeps when > 64 callers queue concurrently).
        loop {
            let gate = tokio::select! {
                biased;
                res = &mut rx => {
                    return res.unwrap_or_else(|_| Err(NodeError::Hal(HalError::Closed)));
                }
                guard = self.write_sweep_gate.lock() => guard,
            };

            if let Ok(res) = rx.try_recv() {
                drop(gate);
                return res;
            }

            let mut drained = Vec::new();
            {
                let mut q = self
                    .admit_queue
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("admit queue poisoned".into())))?;
                while drained.len() < MAX_COALESCED_ADMIT_BATCH {
                    let Some(item) = q.pop_front() else {
                        break;
                    };
                    if item.reply.is_closed() {
                        continue;
                    }
                    drained.push(item);
                }
            }

            if !drained.is_empty() {
                let mut batch_records = Vec::with_capacity(drained.len());
                let mut batch_origins = Vec::with_capacity(drained.len());
                let mut batch_ops = Vec::with_capacity(drained.len());
                let mut replies = Vec::with_capacity(drained.len());
                for item in drained {
                    batch_records.push(item.record);
                    batch_origins.push(item.origin);
                    batch_ops.push(item.fabric_ops_on_admit);
                    replies.push(item.reply);
                }
                let outcomes = self
                    .admit_heterogeneous_batch_locked(batch_records, batch_origins, batch_ops)
                    .await;
                for (reply, item_res) in replies.into_iter().zip(outcomes) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "caller future may have been cancelled while waiting for group commit"
                    )]
                    let _ = reply.send(item_res);
                }
            }
            drop(gate);
        }
    }

    /// Explicit Group Commit batch admission: validates and commits all `records` in ONE atomic
    /// `commit_batch` + `flush_durable` transaction with zero `Kernel` cloning.
    pub async fn admit_record_batch(
        &self,
        records: Vec<SignedRecordV1>,
        origin: AdmissionOrigin,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<AcceptOutcome>, NodeError> {
        if records.is_empty() {
            if !fabric_ops.is_empty() {
                let _gate = self.write_sweep_gate.lock().await;
                let kv_ops = fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
                self.persist_batch_durable(kv_ops).await?;
            }
            return Ok(Vec::new());
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.admit_record_batch_locked(records, origin, fabric_ops)
            .await
    }

    async fn admit_heterogeneous_batch_locked(
        &self,
        records: Vec<SignedRecordV1>,
        origins: Vec<AdmissionOrigin>,
        per_record_fabric_ops: Vec<Vec<FabricKvOp>>,
    ) -> Vec<Result<AcceptOutcome, NodeError>> {
        let count = records.len();
        if let Err(err) = self.check_commit_healthy() {
            return vec![Err(err); count];
        }
        // Fast path: all items share the same AdmissionOrigin (common case).
        if let Some(&first_origin) = origins.first()
            && origins.iter().all(|&o| o == first_origin)
        {
            match self
                .admit_homogeneous_coalesced_locked(records, first_origin, per_record_fabric_ops)
                .await
            {
                Ok(outcomes) => return outcomes.into_iter().map(Ok).collect(),
                Err(err) => return vec![Err(err); count],
            }
        }

        // Mixed Local/Remote concurrent batch: preserve exact per-record origin semantics AND
        // per-item result isolation so an error on item K never reports a false failure to items 0..K
        // that already committed durably!
        let mut out = Vec::with_capacity(count);
        for ((rec, origin), fops) in records.into_iter().zip(origins).zip(per_record_fabric_ops) {
            let item_res = self
                .admit_single_with_outcome_ops_locked(rec, origin, |o| {
                    if matches!(o, AcceptOutcome::Admitted { .. }) {
                        fops
                    } else {
                        Vec::new()
                    }
                })
                .await;
            out.push(item_res);
        }
        out
    }

    async fn admit_homogeneous_coalesced_locked(
        &self,
        records: Vec<SignedRecordV1>,
        first_origin: AdmissionOrigin,
        per_record_fabric_ops: Vec<Vec<FabricKvOp>>,
    ) -> Result<Vec<AcceptOutcome>, NodeError> {
        let mut cold_map: Option<BTreeMap<RecordId, Option<ColdRecordMeta>>> = None;
        let (prepared_batch, start_seq, store_id, master_key) = loop {
            let (outcome, store_id, master_key) = {
                let guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                let mk = guard.unlocked()?.master_key.clone();
                (
                    (
                        guard.kernel.prepare_accept_batch(
                            records.clone(),
                            first_origin,
                            cold_map.as_ref(),
                        ),
                        guard.next_commit_seq,
                    ),
                    guard.store_id,
                    mk,
                )
            };
            match outcome {
                (BatchPrepareOutcome::NeedsColdLookup(reqs), _) => {
                    let loaded = Self::load_cold_meta_map_from_store(
                        &self.store,
                        &store_id,
                        &master_key,
                        &reqs,
                        u64::MAX,
                    )
                    .await?;
                    cold_map.get_or_insert_with(BTreeMap::new).extend(loaded);
                }
                (BatchPrepareOutcome::Ready(batch), seq) => {
                    break (batch, seq, store_id, master_key);
                }
            }
        };

        let mut kv_ops: Vec<KvWriteOp> = Vec::new();
        let mut seq = start_seq;
        for (item, item_fabric_ops) in prepared_batch.items().iter().zip(per_record_fabric_ops) {
            if item.is_admitted() {
                kv_ops.extend(item_fabric_ops.into_iter().map(FabricKvOp::into_kv_op));
            }
            if let Some(rec) = item.record_for_wal() {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(
                        KernelLogEntryV1::AdmittedRecord(rec.clone()).encode_bytes(),
                    ),
                });
                if let Some((dom, obj, meta)) = item.admitted_cold_meta() {
                    let cold_entry = ColdRecordEntryV1::new_authenticated(
                        &master_key,
                        &store_id,
                        seq,
                        rec.clone(),
                        meta,
                    );
                    kv_ops.push(KvWriteOp::Put {
                        ns: NS_COLD_RECORDS,
                        key: cold_record_key(dom, obj, meta.record_id),
                        value: Bytes::from(cold_entry.to_canonical_bytes()),
                    });
                }
                seq = seq.saturating_add(1);
            } else if let Some(entry) = item.local_work_entry() {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(KernelLogEntryV1::LocalWork(entry.clone()).encode_bytes()),
                });
                seq = seq.saturating_add(1);
            }
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let outcomes = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let outcomes = guard.kernel.commit_prepared_batch(prepared_batch);
            if seq != start_seq {
                guard.next_commit_seq = seq;
                guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
                let hot_cap = guard.compaction_policy.hot_record_cap;
                if hot_cap < usize::MAX {
                    let _ = guard.kernel.evict_all_cold_records(hot_cap);
                }
            }
            outcomes
        };
        self.maybe_auto_compact_locked().await?;
        Ok(outcomes)
    }

    async fn admit_record_batch_locked(
        &self,
        records: Vec<SignedRecordV1>,
        origin: AdmissionOrigin,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<AcceptOutcome>, NodeError> {
        self.check_commit_healthy()?;
        let mut cold_map: Option<BTreeMap<RecordId, Option<ColdRecordMeta>>> = None;
        let (prepared_batch, start_seq, store_id, master_key) = loop {
            let (outcome, store_id, master_key) = {
                let guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                let mk = guard.unlocked()?.master_key.clone();
                (
                    (
                        guard.kernel.prepare_accept_batch(
                            records.clone(),
                            origin,
                            cold_map.as_ref(),
                        ),
                        guard.next_commit_seq,
                    ),
                    guard.store_id,
                    mk,
                )
            };
            match outcome {
                (BatchPrepareOutcome::NeedsColdLookup(reqs), _) => {
                    let loaded = Self::load_cold_meta_map_from_store(
                        &self.store,
                        &store_id,
                        &master_key,
                        &reqs,
                        u64::MAX,
                    )
                    .await?;
                    cold_map.get_or_insert_with(BTreeMap::new).extend(loaded);
                }
                (BatchPrepareOutcome::Ready(batch), seq) => {
                    break (batch, seq, store_id, master_key);
                }
            }
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        let mut seq = start_seq;
        for item in prepared_batch.items() {
            if let Some(rec) = item.record_for_wal() {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(
                        KernelLogEntryV1::AdmittedRecord(rec.clone()).encode_bytes(),
                    ),
                });
                if let Some((dom, obj, meta)) = item.admitted_cold_meta() {
                    let cold_entry = ColdRecordEntryV1::new_authenticated(
                        &master_key,
                        &store_id,
                        seq,
                        rec.clone(),
                        meta,
                    );
                    kv_ops.push(KvWriteOp::Put {
                        ns: NS_COLD_RECORDS,
                        key: cold_record_key(dom, obj, meta.record_id),
                        value: Bytes::from(cold_entry.to_canonical_bytes()),
                    });
                }
                seq = seq.saturating_add(1);
            } else if let Some(entry) = item.local_work_entry() {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KERNEL_LOG,
                    key: seq.to_be_bytes().to_vec(),
                    value: Bytes::from(KernelLogEntryV1::LocalWork(entry.clone()).encode_bytes()),
                });
                seq = seq.saturating_add(1);
            }
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let outcomes = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let outcomes = guard.kernel.commit_prepared_batch(prepared_batch);
            if seq != start_seq {
                guard.next_commit_seq = seq;
                guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
                let hot_cap = guard.compaction_policy.hot_record_cap;
                if hot_cap < usize::MAX {
                    let _ = guard.kernel.evict_all_cold_records(hot_cap);
                }
            }
            outcomes
        };
        self.maybe_auto_compact_locked().await?;
        Ok(outcomes)
    }

    /// Generalized single ACID Persist-Before-Commit admission allowing callers to bind
    /// outcome-dependent `FabricKvOp`s (e.g. atomic cursor advance + durable pending-dependency
    /// staging) to any `AcceptOutcome` inside the exact same `commit_batch` + `flush_durable`
    /// transaction, with zero full-`Kernel` cloning.
    pub async fn admit_record_with_outcome_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        ops_for_outcome: impl FnOnce(&AcceptOutcome) -> Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.admit_single_with_outcome_ops_locked(record, origin, ops_for_outcome)
            .await
    }

    async fn admit_single_with_outcome_ops_locked(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        ops_for_outcome: impl FnOnce(&AcceptOutcome) -> Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        self.check_commit_healthy()?;
        let mut cold_map: Option<BTreeMap<RecordId, Option<ColdRecordMeta>>> = None;
        let (prepared, seq, store_id, master_key) = loop {
            let (cand, seq, store_id, master_key) = {
                let guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                let mk = guard.unlocked()?.master_key.clone();
                let p = guard.kernel.prepare_accept_record_with_cold_ctx(
                    record.clone(),
                    origin,
                    cold_map.as_ref(),
                );
                (p, guard.next_commit_seq, guard.store_id, mk)
            };
            if let Some(reqs) = cand.cold_lookup_requests() {
                let loaded = Self::load_cold_meta_map_from_store(
                    &self.store,
                    &store_id,
                    &master_key,
                    reqs,
                    u64::MAX,
                )
                .await?;
                cold_map.get_or_insert_with(BTreeMap::new).extend(loaded);
            } else {
                break (cand, seq, store_id, master_key);
            }
        };

        let preview = prepared.preview_outcome();
        let mut kv_ops: Vec<KvWriteOp> = ops_for_outcome(&preview)
            .into_iter()
            .map(FabricKvOp::into_kv_op)
            .collect();
        let mut advance_seq = false;

        if let Some(rec) = prepared.record_for_wal() {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: seq.to_be_bytes().to_vec(),
                value: Bytes::from(KernelLogEntryV1::AdmittedRecord(rec.clone()).encode_bytes()),
            });
            if let Some((dom, obj, meta)) = prepared.admitted_cold_meta() {
                let cold_entry = ColdRecordEntryV1::new_authenticated(
                    &master_key,
                    &store_id,
                    seq,
                    rec.clone(),
                    meta,
                );
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_COLD_RECORDS,
                    key: cold_record_key(dom, obj, meta.record_id),
                    value: Bytes::from(cold_entry.to_canonical_bytes()),
                });
            }
            advance_seq = true;
        } else if let Some(entry) = prepared.local_work_entry() {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_KERNEL_LOG,
                key: seq.to_be_bytes().to_vec(),
                value: Bytes::from(KernelLogEntryV1::LocalWork(entry.clone()).encode_bytes()),
            });
            advance_seq = true;
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let outcome = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let outcome = guard.kernel.commit_prepared_accept(prepared);
            if advance_seq {
                guard.next_commit_seq = seq.saturating_add(1);
                guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
                let hot_cap = guard.compaction_policy.hot_record_cap;
                if hot_cap < usize::MAX {
                    let _ = guard.kernel.evict_all_cold_records(hot_cap);
                }
            }
            outcome
        };
        if advance_seq {
            self.maybe_auto_compact_locked().await?;
        }
        Ok(outcome)
    }

    // ==================== Domain-Agnostic RetentionPin Contract ====================

    /// Registers a durable `RetentionPin` under the Async Write/Sweep Gate:
    /// 1. Validates physical existence of every chunk in `RawStorePort`, and quota;
    /// 2. Atomically commits `NS_RETENTION_PIN` + `fabric_ops` and calls `flush_durable` FIRST;
    /// 3. Commits in-memory `RetentionPinRoot`, bumps `retention_root_generation`, and returns receipt.
    pub async fn pin_retention(
        &self,
        req: RetentionPinRequest,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<RetentionPinReceipt, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        // Verify ALL requested chunks physically exist in RawStorePort!
        let chunk_list: Vec<BlobChunkId> = req.protected_chunks.iter().copied().collect();
        if !chunk_list.is_empty() {
            let present = self.store.has_blob_chunks(&chunk_list).await?;
            if !present.is_superset(&req.protected_chunks) {
                return Err(KernelError::MissingBlobChunk.into());
            }
        }

        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, merged_pin) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            guard.quota.check_current_quota()?;
            let incoming = RetentionPin {
                pin_id: req.pin_id,
                protected_chunks: req.protected_chunks,
                remaining_ttl_ms: req.ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .kernel
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            (guard.boot_epoch, merged)
        };
        let encoded = Bytes::from(encode_retention_pin(&merged_pin));

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PIN,
            key: req.pin_id.as_bytes().to_vec(),
            value: encoded,
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let (committed_pin, generation) = guard
            .kernel
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok(RetentionPinReceipt {
            pin_id: req.pin_id,
            generation,
            remaining_ttl_ms: committed_pin.remaining_ttl_ms,
        })
    }

    /// Explicitly releases a `RetentionPin` (Persist-Before-Commit inside Write/Sweep Gate).
    pub async fn release_retention_pin(
        &self,
        pin_id: RecordId,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Delete {
            ns: NS_RETENTION_PIN,
            key: pin_id.as_bytes().to_vec(),
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.kernel.release_retention_pin(pin_id);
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
        self.check_commit_healthy()?;
        let now_mono = self.env.monotonic_ms();
        let expired_ids: Vec<RecordId> = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let boot_epoch = guard.boot_epoch;
            pin_ids
                .iter()
                .copied()
                .filter(|pin_id| {
                    guard
                        .kernel
                        .retention_pins()
                        .get(pin_id)
                        .is_some_and(|p| !p.is_active(boot_epoch, now_mono))
                })
                .collect()
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        for &pin_id in &expired_ids {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_RETENTION_PIN,
                key: pin_id.as_bytes().to_vec(),
            });
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut released_count: usize = 0;
        for pin_id in expired_ids {
            if guard.kernel.release_retention_pin(pin_id) {
                released_count = released_count.saturating_add(1);
            }
        }
        if released_count > 0 {
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(released_count)
    }

    /// Periodically persists monotonically elapsed TTL checkpoints for active `RetentionPin`s.
    pub async fn checkpoint_retention_pins(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, kv_ops) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let boot_epoch = guard.boot_epoch;
            let ops: Vec<KvWriteOp> = guard
                .kernel
                .retention_pins()
                .values()
                .map(|pin| {
                    let mut preview = pin.clone();
                    preview.reanchor(boot_epoch, now_mono);
                    KvWriteOp::Put {
                        ns: NS_RETENTION_PIN,
                        key: preview.pin_id.as_bytes().to_vec(),
                        value: Bytes::from(encode_retention_pin(&preview)),
                    }
                })
                .collect();
            (boot_epoch, ops)
        };
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard
            .kernel
            .reanchor_all_retention_pins(boot_epoch, now_mono);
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
        ttl_ms: NonZeroU64,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(BlobChunkId, RetentionPinReceipt), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let chunk_id = BlobChunkId::from_bytes(*derive_content_hash(&bytes).as_bytes());
        let added_physical = bytes.len() as u64;

        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, is_new_chunk, merged_pin) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            let is_new = !guard.quota.contains(&chunk_id);
            if is_new {
                guard.quota.check_additional_bytes(added_physical)?;
            } else {
                guard.quota.check_current_quota()?;
            }
            let mut protected_chunks = BTreeSet::new();
            protected_chunks.insert(chunk_id);
            let incoming = RetentionPin {
                pin_id,
                protected_chunks,
                remaining_ttl_ms: ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .kernel
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            (guard.boot_epoch, is_new, merged)
        };

        let encoded_pin = Bytes::from(encode_retention_pin(&merged_pin));

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PIN,
            key: pin_id.as_bytes().to_vec(),
            value: encoded_pin,
        });

        // Persist opaque chunk + RetentionPin + FabricKv + flush_durable FIRST.
        // Once commit_batch is attempted, NEVER delete the chunk on flush_durable error
        // (the pin may already be committed on disk); latch IndeterminateCommit until recovery.
        if is_new_chunk {
            self.store.put_blob_chunk(chunk_id, bytes).await?;
        }
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let (committed_pin, generation) = guard
            .kernel
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        if is_new_chunk {
            guard.quota.record_chunk(chunk_id, added_physical);
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok((
            chunk_id,
            RetentionPinReceipt {
                pin_id,
                generation,
                remaining_ttl_ms: committed_pin.remaining_ttl_ms,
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
            .retention_pins()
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
            .retention_pins()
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
            .user(device.user)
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
            .user(user)
            .map(|u| u.active_device_hpke_keys())
            .unwrap_or_default())
    }

    // ==================== Runtime Object Leases ====================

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

    /// Walks `dom.control_ids()` backward from HEAD to locate the latest key-bearing phase
    /// and derives a domain-separated `DomainIndexKey`.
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
            .domain(domain)
            .ok_or(KernelError::UnknownDomain)?;
        for cid in dom.control_ids().rev() {
            if let Some(secret) = guard.kernel.phase_secret(domain, cid) {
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
        let _ = guard.unlocked()?;
        let (lease_id, _) = guard.kernel.acquire_object_lease(ObjectLease {
            objects: BTreeSet::new(),
            chunks: BTreeSet::new(),
        });
        let unlocked = guard.unlocked_mut()?;
        let id = BlobWriteSessionId(unlocked.next_session_id);
        unlocked.next_session_id = unlocked.next_session_id.saturating_add(1);
        unlocked.blob_sessions.insert(
            id,
            ActiveBlobSession {
                domain,
                policy,
                tail: Vec::new(),
                manifest: StreamingManifestBuilder::new(domain),
                staged_new_chunks: Vec::new(),
                staged_dedup: BTreeMap::new(),
                pending_added_logical: 0,
                lease_id,
                write_in_progress: false,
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
                let unlocked = guard.unlocked_mut()?;
                let active = unlocked
                    .blob_sessions
                    .get_mut(&session)
                    .ok_or(NodeError::SessionNotFound)?;
                if active.write_in_progress {
                    return Err(NodeError::Hal(HalError::Busy(
                        "concurrent write_blob_chunk on the same session".into(),
                    )));
                }
                let prev_len = active.tail.len();
                active.tail.extend_from_slice(slice);
                active.write_in_progress = true;
                (prev_len, active.tail.len() >= max_chunk_usize)
            };

            let mut write_guard = SessionWriteGuard {
                node: self,
                session,
                rollback_tail_len: Some(prev_tail_len),
            };
            if needs_flush {
                self.flush_finalized_blob_chunks(session, max_chunk_usize)
                    .await?;
            }
            write_guard.commit();
        }
        Ok(())
    }

    async fn flush_finalized_blob_chunks(
        &self,
        session: BlobWriteSessionId,
        max_chunk_usize: usize,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let domain = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            guard
                .unlocked()?
                .blob_sessions
                .get(&session)
                .ok_or(NodeError::SessionNotFound)?
                .domain
        };
        let (index_phase, index) = self.latest_index_key(domain)?;

        // Seal every finalized FastCDC chunk from the prefix of `active.tail` AND any newly full
        // Merkle B-tree manifest branches without mutating `active` until `put_blob_chunks` succeeds.
        let mut batch_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut batch_new_writes: Vec<(ChunkDescriptor, Bytes)> = Vec::new();
        let mut batch_branch_writes: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut batch_added_physical: u64 = 0;
        let mut batch_added_logical: u64 = 0;
        let mut consumed_bytes: usize = 0;
        let mut next_manifest: Option<StreamingManifestBuilder> = None;

        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let unlocked = guard.unlocked()?;
            let active = unlocked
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
                let split_end = split.offset().saturating_add(split.length());
                let is_finalized =
                    split_end < active.tail.len() || split.length() == max_chunk_usize;
                if !is_finalized {
                    break;
                }
                let slice = &active.tail[split.offset()..split_end];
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
                            .or_else(|| unlocked.dedup_index.get(&(active.domain, index_phase, fp)))
                            .cloned()
                    },
                    dek,
                    ObjectNonce::from_bytes(nonce_raw),
                )?;

                match sealed {
                    SealedChunk::Fresh { object, descriptor } => {
                        let raw = Bytes::from(object.to_canonical_bytes());
                        let added_physical = raw.len() as u64;
                        guard.quota.check_additional_bytes(
                            batch_added_physical.saturating_add(added_physical),
                        )?;
                        batch_added_physical = batch_added_physical.saturating_add(added_physical);
                        batch_added_logical =
                            batch_added_logical.saturating_add(descriptor.logical_length());
                        batch_dedup
                            .insert((index_phase, descriptor.fingerprint()), descriptor.clone());
                        batch_new_writes.push((descriptor.clone(), raw));
                        batch_descs.push(descriptor);
                    }
                    SealedChunk::Deduplicated { descriptor } => {
                        batch_descs.push(descriptor);
                    }
                }
                consumed_bytes = split_end;
            }

            if consumed_bytes > 0 {
                // Stage manifest updates on a shadow copy so persistence failure leaves `active` untouched.
                let mut staged_manifest = StreamingManifestBuilder {
                    domain: active.manifest.domain,
                    leaf_buf: active.manifest.leaf_buf.clone(),
                    levels: active.manifest.levels.clone(),
                };
                staged_manifest.push_chunks(
                    batch_descs.clone(),
                    &mut batch_branch_writes,
                    |dom, node| {
                        let mut dek = [0u8; 32];
                        let mut nonce_raw = [0u8; 24];
                        self.env.fill_random(&mut dek);
                        self.env.fill_random(&mut nonce_raw);
                        let (obj, bref) = seal_manifest_branch(
                            dom,
                            node,
                            dek,
                            ObjectNonce::from_bytes(nonce_raw),
                        )?;
                        let raw = Bytes::from(obj.to_canonical_bytes());
                        let added = raw.len() as u64;
                        guard
                            .quota
                            .check_additional_bytes(batch_added_physical.saturating_add(added))?;
                        batch_added_physical = batch_added_physical.saturating_add(added);
                        Ok((bref.chunk_id(), raw, bref))
                    },
                )?;
                next_manifest = Some(staged_manifest);
            }
        }

        if consumed_bytes == 0 {
            return Ok(());
        }

        // Persist newly sealed data + manifest branch chunks in a single batched transaction.
        let mut written_ids: Vec<BlobChunkId> = batch_new_writes
            .iter()
            .map(|(desc, _)| desc.chunk_id())
            .collect();
        written_ids.extend(batch_branch_writes.iter().map(|(cid, _)| *cid));
        if !written_ids.is_empty() {
            let mut chunk_batch: Vec<(BlobChunkId, Bytes)> = batch_new_writes
                .iter()
                .map(|(desc, raw)| (desc.chunk_id(), raw.clone()))
                .collect();
            chunk_batch.extend(batch_branch_writes.iter().cloned());
            self.put_blob_chunks_guarded(chunk_batch).await?;
        }

        let commit_err: Option<NodeError> = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            match &guard.lifecycle {
                NodeLifecycle::Unlocked(unlocked) => {
                    if let Some(lease_id) = unlocked.blob_sessions.get(&session).map(|s| s.lease_id)
                    {
                        let _ = guard.kernel.extend_object_lease_chunks(
                            lease_id,
                            batch_descs
                                .iter()
                                .map(|d| d.chunk_id())
                                .chain(batch_branch_writes.iter().map(|(cid, _)| *cid)),
                        );
                        let mut newly_recorded: Vec<ChunkDescriptor> = Vec::new();
                        for (desc, raw) in batch_new_writes {
                            guard.quota.record_chunk(desc.chunk_id(), raw.len() as u64);
                            newly_recorded.push(desc);
                        }
                        for (cid, raw) in batch_branch_writes {
                            guard.quota.record_chunk(cid, raw.len() as u64);
                        }
                        if let Ok(unlocked_mut) = guard.unlocked_mut()
                            && let Some(active) = unlocked_mut.blob_sessions.get_mut(&session)
                        {
                            active.tail.drain(..consumed_bytes);
                            if let Some(updated_manifest) = next_manifest {
                                active.manifest = updated_manifest;
                            }
                            for desc in newly_recorded {
                                active
                                    .staged_dedup
                                    .insert((desc.index_phase(), desc.fingerprint()), desc.clone());
                                active.staged_new_chunks.push(desc);
                            }
                            active.pending_added_logical = active
                                .pending_added_logical
                                .saturating_add(batch_added_logical);
                        }
                        None
                    } else {
                        Some(NodeError::SessionNotFound)
                    }
                }
                NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Some(NodeError::Locked),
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
        let lease_id = match &mut guard.lifecycle {
            NodeLifecycle::Unlocked(unlocked) => {
                unlocked.blob_sessions.remove(&session).map(|s| s.lease_id)
            }
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
        };
        if let Some(id) = lease_id {
            let _ = guard.kernel.release_object_lease(id);
        }
        Ok(())
    }

    /// Commits a streaming Blob write under `write_sweep_gate` (Persist-Before-Commit) and
    /// transfers the session's runtime `ObjectLease` covering every chunk in the returned `BlobRef`,
    /// closing the `commit_blob_write -> admit_record` concurrent GC window.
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
            let unlocked = guard.unlocked_mut()?;
            if unlocked
                .blob_sessions
                .get(&session)
                .is_some_and(|s| s.write_in_progress)
            {
                return Err(NodeError::Hal(HalError::Busy(
                    "cannot commit blob session while write_blob_chunk is in progress".into(),
                )));
            }
            unlocked
                .blob_sessions
                .remove(&session)
                .ok_or(NodeError::SessionNotFound)?
        };
        // RAII lease guard: releases `active.lease_id` on ANY early error OR Future cancellation!
        let mut lease_guard = LeaseReleaseGuard::new(self, active.lease_id);

        let (index_phase, index) = self.latest_index_key(active.domain)?;
        let splits = replica_kernel::split_fastcdc(&active.tail);

        let mut final_new_writes: Vec<(ChunkDescriptor, Bytes)> = Vec::new();
        let mut final_branch_writes: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut final_tail_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut final_added_physical: u64 = 0;
        let mut final_added_logical: u64 = 0;

        let blob_ref = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let unlocked = guard.unlocked()?;
            for split in splits {
                let slice = &active.tail[split.offset()..split.offset() + split.length()];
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
                            .or_else(|| unlocked.dedup_index.get(&(active.domain, index_phase, fp)))
                            .cloned()
                    },
                    dek,
                    ObjectNonce::from_bytes(nonce_raw),
                )?;

                match sealed {
                    SealedChunk::Fresh { object, descriptor } => {
                        let raw = Bytes::from(object.to_canonical_bytes());
                        let added_physical = raw.len() as u64;
                        guard.quota.check_additional_bytes(
                            final_added_physical.saturating_add(added_physical),
                        )?;
                        final_added_physical = final_added_physical.saturating_add(added_physical);
                        final_added_logical =
                            final_added_logical.saturating_add(descriptor.logical_length());
                        active
                            .staged_dedup
                            .insert((index_phase, descriptor.fingerprint()), descriptor.clone());
                        final_new_writes.push((descriptor.clone(), raw));
                        final_tail_descs.push(descriptor);
                    }
                    SealedChunk::Deduplicated { descriptor } => {
                        final_tail_descs.push(descriptor);
                    }
                }
            }

            let seal_branch =
                |dom: AccessDomainId,
                 node: &ManifestBranchNodeV1,
                 added_phys: &mut u64|
                 -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError> {
                    let mut dek = [0u8; 32];
                    let mut nonce_raw = [0u8; 24];
                    self.env.fill_random(&mut dek);
                    self.env.fill_random(&mut nonce_raw);
                    let (obj, bref) =
                        seal_manifest_branch(dom, node, dek, ObjectNonce::from_bytes(nonce_raw))?;
                    let raw = Bytes::from(obj.to_canonical_bytes());
                    let added = raw.len() as u64;
                    guard
                        .quota
                        .check_additional_bytes(added_phys.saturating_add(added))?;
                    *added_phys = added_phys.saturating_add(added);
                    Ok((bref.chunk_id(), raw, bref))
                };

            let mut manifest = active.manifest;
            manifest.push_chunks(
                final_tail_descs.clone(),
                &mut final_branch_writes,
                |dom, node| seal_branch(dom, node, &mut final_added_physical),
            )?;
            manifest.finish(&mut final_branch_writes, |dom, node| {
                seal_branch(dom, node, &mut final_added_physical)
            })?
        };

        // Persist final tail chunks + manifest branch chunks in a single batched transaction + durability barrier FIRST.
        // On flush_durable error, latch IndeterminateCommit instead of continuing on stale memory.
        self.check_commit_healthy()?;
        if !final_new_writes.is_empty() || !final_branch_writes.is_empty() {
            let mut chunk_batch: Vec<(BlobChunkId, Bytes)> = final_new_writes
                .iter()
                .map(|(desc, raw)| (desc.chunk_id(), raw.clone()))
                .collect();
            chunk_batch.extend(final_branch_writes.iter().cloned());
            self.put_blob_chunks_guarded(chunk_batch).await?;
        }
        self.flush_durable_guarded().await?;

        // Only AFTER flush_durable succeeds: commit in-memory dedup, stats, AND extend ObjectLease
        // (preserving every previously leased data + branch chunk until `admit_record` takes ownership!).
        let total_added_logical = active
            .pending_added_logical
            .saturating_add(final_added_logical);
        let committed_lease = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if !matches!(guard.lifecycle, NodeLifecycle::Unlocked(_))
                || !guard.kernel.extend_object_lease_chunks(
                    active.lease_id,
                    final_tail_descs
                        .iter()
                        .map(|d| d.chunk_id())
                        .chain(final_branch_writes.iter().map(|(cid, _)| *cid))
                        .chain(blob_ref.chunk_ids()),
                )
            {
                return Err(NodeError::Locked);
            }
            guard.quota.add_logical_bytes(total_added_logical);
            for (desc, raw) in &final_new_writes {
                guard.quota.record_chunk(desc.chunk_id(), raw.len() as u64);
            }
            for (cid, raw) in &final_branch_writes {
                guard.quota.record_chunk(*cid, raw.len() as u64);
            }
            let unlocked = guard.unlocked_mut()?;
            for desc in active.staged_new_chunks {
                unlocked.dedup_index.insert(
                    (active.domain, desc.index_phase(), desc.fingerprint()),
                    desc,
                );
            }
            for (desc, _) in final_new_writes {
                unlocked.dedup_index.insert(
                    (active.domain, desc.index_phase(), desc.fingerprint()),
                    desc,
                );
            }
            lease_guard.disarm().ok_or(NodeError::Locked)?
        };
        Ok((blob_ref, committed_lease))
    }

    /// Reads an arbitrary logical byte range `[offset, offset + len)` by traversing ONLY
    /// intersecting Merkle B-tree manifest branches (`O(log_128 N)`) and decrypting/decompressing
    /// ONLY intersecting FastCDC data chunks without buffering all ciphertexts in RAM.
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
        if end > blob.total_logical_length() || len > MAX_READ_BLOB_RANGE_BYTES {
            return Err(KernelError::InvalidBlobRange.into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        // Collect intersecting `(ChunkDescriptor, rel_start, rel_end)` slices via O(log_128 N) descent.
        let mut needed_phases = BTreeSet::new();
        let mut plan: Vec<(ChunkDescriptor, usize, usize)> = Vec::new();

        let mut plan_leaf =
            |leaf_start: u64, chunks: &[ChunkDescriptor]| -> Result<(), NodeError> {
                let mut cursor = leaf_start;
                for chunk in chunks {
                    let chunk_start = cursor;
                    let chunk_end = chunk_start
                        .checked_add(chunk.logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    cursor = chunk_end;

                    if chunk_start >= end {
                        break;
                    }
                    let overlap_start = chunk_start.max(offset);
                    let overlap_end = chunk_end.min(end);
                    if overlap_start < overlap_end {
                        if plan.len() >= MAX_READ_BLOB_PLAN_CHUNKS {
                            return Err(KernelError::QuotaExceeded.into());
                        }
                        needed_phases.insert(chunk.index_phase());
                        let rel_start = usize::try_from(overlap_start - chunk_start)
                            .map_err(|_| KernelError::InvalidBlobRange)?;
                        let rel_end = usize::try_from(overlap_end - chunk_start)
                            .map_err(|_| KernelError::InvalidBlobRange)?;
                        plan.push((chunk.clone(), rel_start, rel_end));
                    }
                }
                Ok(())
            };

        match blob.manifest() {
            BlobManifestV1::Inline(chunks) => {
                plan_leaf(0, chunks)?;
            }
            BlobManifestV1::Tree(root) => {
                let mut stack: Vec<(u64, ManifestBranchRef)> = vec![(0, (**root).clone())];
                let mut branch_visits: usize = 0;
                while let Some((node_start, branch_ref)) = stack.pop() {
                    let node_end = node_start
                        .checked_add(branch_ref.subtree_logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    if node_start >= end || node_end <= offset {
                        continue;
                    }
                    branch_visits = branch_visits.saturating_add(1);
                    if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }
                    let raw = self
                        .store
                        .get_blob_chunk(branch_ref.chunk_id())
                        .await?
                        .ok_or(KernelError::MissingBlobChunk)?;
                    let obj =
                        CipherObjectV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    let node = open_manifest_branch(blob.domain(), &branch_ref, &obj)?;
                    match node {
                        ManifestBranchNodeV1::Leaf(chunks) => {
                            plan_leaf(node_start, &chunks)?;
                        }
                        ManifestBranchNodeV1::Internal(children) => {
                            let rev_spans =
                                replica_kernel::blob::plan_internal_branch_children_reverse(
                                    node_start, offset, end, &children,
                                )?;
                            for (c_start, idx) in rev_spans {
                                stack.push((c_start, children[idx].clone()));
                            }
                        }
                    }
                }
            }
        }

        let index_keys: BTreeMap<DomainControlId, DomainIndexKey> = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            let mut map = BTreeMap::new();
            for phase in needed_phases {
                if let Some(secret) = guard.kernel.phase_secret(blob.domain(), phase) {
                    map.insert(
                        phase,
                        DomainIndexKey::derive_from_phase_secret(blob.domain(), secret),
                    );
                }
            }
            map
        };

        let out_cap = usize::try_from(len).map_err(|_| KernelError::InvalidBlobRange)?;
        let mut out = Vec::new();
        out.try_reserve(out_cap)
            .map_err(|_| KernelError::QuotaExceeded)?;
        for (chunk, rel_start, rel_end) in plan {
            let index = index_keys
                .get(&chunk.index_phase())
                .ok_or(KernelError::MissingPhaseSecret)?;
            let bytes = self
                .store
                .get_blob_chunk(chunk.chunk_id())
                .await?
                .ok_or(KernelError::MissingBlobChunk)?;
            let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
            let plain = open_chunk(index, &chunk, &obj)?;
            let slice = plain
                .get(rel_start..rel_end)
                .ok_or(KernelError::InvalidBlobRange)?;
            out.extend_from_slice(slice);
        }
        Ok(out)
    }

    pub async fn get_raw_blob_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get_blob_chunk(id).await?)
    }

    pub async fn put_raw_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> Result<(), NodeError> {
        // Verify content-addressed CipherObject outside `write_sweep_gate` to avoid stalling writers.
        let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
        if obj.id() != id {
            return Err(KernelError::Core(replica_kernel::CoreError::AeadDecryptFailed).into());
        }
        let added_physical = bytes.len() as u64;
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if guard.quota.contains(&id) {
                return Ok(());
            }
            guard.quota.check_additional_bytes(added_physical)?;
        }
        self.put_blob_chunk_guarded(id, bytes).await?;
        self.flush_durable_guarded().await?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        guard.quota.record_chunk(id, added_physical);
        Ok(())
    }

    pub async fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        Ok(self.store.has_blob_chunks(ids).await?)
    }

    // ==================== Bounded Paginated Kernel Queries & Concurrent-Safe GC ====================

    pub fn domain_state(&self, domain: AccessDomainId) -> Result<Option<DomainState>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domain(domain).cloned())
    }

    pub fn list_domains(&self) -> Result<Vec<AccessDomainId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.domains().keys().copied().collect())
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
        let _ = guard.unlocked()?;
        Ok(guard.kernel.phase_secret(domain, phase).cloned())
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
        let Some(dom) = guard.kernel.domain(domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| guard.kernel.domain(pid));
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

    /// Cold-tier-aware version of `admitted_records_in_unsealed_phases` so `HistorySealV1`
    /// covers every admitted record in unsealed phases even when older records were evicted to
    /// `NS_COLD_RECORDS`, verified through the single authenticated cold-row reader.
    pub async fn admitted_records_in_unsealed_phases_async(
        &self,
        domain: AccessDomainId,
        up_to_control: Option<DomainControlId>,
    ) -> Result<Vec<RecordId>, NodeError> {
        let (mut rids, cold_objects, target_phases, rejected_ids, store_id, master_key) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            let hot_rids: BTreeSet<RecordId> = guard
                .kernel
                .admitted_records_in_unsealed_phases(domain, up_to_control)
                .into_iter()
                .collect();
            let start = (domain, ObjectId::from_bytes([0u8; 32]));
            let end = (domain, ObjectId::from_bytes([0xFF; 32]));
            let cold_objs: Vec<(ObjectId, BTreeSet<RecordId>, u64, [u8; 32])> = guard
                .kernel
                .objects()
                .range(start..=end)
                .filter(|(_, obj)| obj.has_cold_records())
                .map(|(&(_, obj_id), obj)| {
                    (
                        obj_id,
                        obj.admitted_records().keys().copied().collect(),
                        obj.cold_record_count(),
                        obj.cold_records_digest(),
                    )
                })
                .collect();
            if cold_objs.is_empty() {
                return Ok(hot_rids.into_iter().collect());
            }
            let Some(dom) = guard.kernel.domain(domain) else {
                return Ok(Vec::new());
            };
            let mut phases = BTreeSet::new();
            for cid in dom.control_ids() {
                if !dom.sealed_phases().contains_key(&cid) {
                    phases.insert(cid);
                }
                if up_to_control == Some(cid) {
                    break;
                }
            }
            let rejected: BTreeSet<RecordId> = guard
                .kernel
                .pending_cold_deletes()
                .iter()
                .filter(|(d, _, _)| *d == domain)
                .map(|(_, _, rid)| *rid)
                .collect();
            (hot_rids, cold_objs, phases, rejected, guard.store_id, mk)
        };
        if !target_phases.is_empty() {
            for (obj_id, hot_ids, cold_count, cold_digest) in cold_objects {
                let entries = Self::load_verified_cold_rows_for_object(
                    &self.store,
                    &store_id,
                    &master_key,
                    domain,
                    obj_id,
                    &hot_ids,
                    &rejected_ids,
                    cold_count,
                    cold_digest,
                )
                .await?;
                for entry in entries {
                    if target_phases.contains(&entry.meta.policy_phase) {
                        rids.insert(entry.meta.record_id);
                    }
                }
            }
        }
        Ok(rids.into_iter().collect())
    }

    /// Cold-tier-aware domain record ID enumeration scoped to an optional object subset,
    /// verified through the single authenticated cold-row reader (key binding + MAC + digest +
    /// `DeterministicallyRejected` exclusion + live-object scoping).
    pub async fn domain_record_ids_in_scope_async(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        let (mut ids, cold_objects, rejected_ids, store_id, master_key) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            let start = (domain, ObjectId::from_bytes([0u8; 32]));
            let end = (domain, ObjectId::from_bytes([0xFF; 32]));
            let mut cold_objs = Vec::new();
            let mut out = BTreeSet::new();
            for (&(_, obj_id), obj) in guard.kernel.objects().range(start..=end) {
                if let Some(subset) = scope_objects
                    && !subset.contains(&obj_id)
                {
                    continue;
                }
                let hot_ids: BTreeSet<RecordId> = obj.admitted_records().keys().copied().collect();
                for &rid in &hot_ids {
                    out.insert(rid);
                }
                if obj.has_cold_records() {
                    cold_objs.push((
                        obj_id,
                        hot_ids,
                        obj.cold_record_count(),
                        obj.cold_records_digest(),
                    ));
                }
            }
            let rejected: BTreeSet<RecordId> = guard
                .kernel
                .pending_cold_deletes()
                .iter()
                .filter(|(d, _, _)| *d == domain)
                .map(|(_, _, rid)| *rid)
                .collect();
            (out, cold_objs, rejected, guard.store_id, mk)
        };
        for (obj_id, hot_ids, cold_count, cold_digest) in cold_objects {
            let entries = Self::load_verified_cold_rows_for_object(
                &self.store,
                &store_id,
                &master_key,
                domain,
                obj_id,
                &hot_ids,
                &rejected_ids,
                cold_count,
                cold_digest,
            )
            .await?;
            for entry in entries {
                ids.insert(entry.meta.record_id);
            }
        }
        Ok(ids)
    }

    pub fn active_device_hpke_key(
        &self,
        dev: replica_kernel::DeviceRef,
    ) -> Result<Option<replica_kernel::HpkePublicKey>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let Some(st) = guard.kernel.user(dev.user) else {
            return Ok(None);
        };
        Ok(st.active_device_hpke_key(dev.device))
    }

    pub fn all_user_controls(&self) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let mut out = Vec::new();
        for st in guard.kernel.users().values() {
            out.extend(st.records().iter().cloned());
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
            .domain(domain)
            .map(|d| d.control_records().cloned().collect())
            .unwrap_or_default())
    }

    pub fn domain_records(&self, domain: AccessDomainId) -> Result<Vec<SignedRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let start = (domain, ObjectId::from_bytes([0u8; 32]));
        let end = (domain, ObjectId::from_bytes([0xFF; 32]));
        let mut recs = Vec::new();
        for (_, obj) in guard.kernel.objects().range(start..=end) {
            for (&rid, (rec, _, _)) in obj.admitted_records() {
                let h = obj.causal_height(rid).unwrap_or(0);
                recs.push((h, rid, rec.clone()));
            }
        }
        recs.sort_by_key(|(h, rid, _)| (*h, *rid));
        Ok(recs.into_iter().map(|(_, _, r)| r).collect())
    }

    /// Returns `true` iff `chunk` is referenced by at least one live admitted record
    /// Returns true iff `chunk` is referenced by a live Blob (inline, root branch, internal branch,
    /// or leaf data chunk) strictly scoped to `domain`, preventing cross-domain chunk-existence oracles.
    pub fn domain_owns_blob_chunk(
        &self,
        domain: AccessDomainId,
        chunk: BlobChunkId,
    ) -> Result<bool, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        Ok(guard.kernel.domain_owns_blob_chunk(domain, chunk))
    }

    /// Tree-aware async ownership check covering both inline blobs and locally present
    /// Merkle B-tree `ManifestBranch` / leaf `DataChunk` descendants strictly scoped to `domain`.
    pub async fn domain_owns_blob_chunk_async(
        &self,
        domain: AccessDomainId,
        chunk: BlobChunkId,
    ) -> Result<bool, NodeError> {
        let roots = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            if guard.kernel.domain_owns_blob_chunk(domain, chunk) {
                return Ok(true);
            }
            guard.kernel.domain_live_manifest_roots(domain)
        };
        if roots.is_empty() {
            return Ok(false);
        }
        let mut stack = roots;
        let mut visited = BTreeSet::new();
        while let Some(branch_ref) = stack.pop() {
            if branch_ref.chunk_id() == chunk {
                return Ok(true);
            }
            if !visited.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                continue;
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                continue;
            };
            let Ok(node) = open_manifest_branch(domain, &branch_ref, &obj) else {
                continue;
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    if chunks.iter().any(|c| c.chunk_id() == chunk) {
                        return Ok(true);
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        if child.chunk_id() == chunk {
                            return Ok(true);
                        }
                        if !visited.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    /// Expands live Merkle B-tree `ManifestBranchRef` roots fail-closed for conservative GC.
    /// Returns `Ok(None)` if ANY branch chunk is missing or fails cryptographic verification
    /// (preventing GC from ever reclaiming reachable leaf data chunks behind an un-fetched branch).
    async fn expand_manifest_roots_for_gc(
        &self,
        roots: &[ManifestBranchRef],
    ) -> Result<Option<BTreeSet<BlobChunkId>>, NodeError> {
        let mut protected = BTreeSet::new();
        let mut visited_branches = BTreeSet::new();
        let mut stack: Vec<ManifestBranchRef> = roots.to_vec();
        while let Some(branch_ref) = stack.pop() {
            protected.insert(branch_ref.chunk_id());
            if !visited_branches.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                return Ok(None);
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                return Ok(None);
            };
            let Ok(node) = open_manifest_branch(branch_ref.domain_id(), &branch_ref, &obj) else {
                return Ok(None);
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    for desc in chunks {
                        protected.insert(desc.chunk_id());
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        protected.insert(child.chunk_id());
                        if !visited_branches.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(Some(protected))
    }

    /// Computes the FULL live blob chunk closure for `domain` (inline chunks + all Merkle B-tree
    /// roots, internal branches, leaf branches, and leaf data chunks), optionally scoped to
    /// `scope_objects`. Returns `Ok(None)` fail-closed if ANY manifest branch is missing or corrupt
    /// so `FinalizeSync` NEVER signs `FullClosureWithBlobs` without pinning the complete tree!
    pub async fn domain_live_blob_closure_async(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<Option<BTreeSet<BlobChunkId>>, NodeError> {
        let (mut closure, roots): (BTreeSet<BlobChunkId>, Vec<ManifestBranchRef>) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            match scope_objects {
                None => (
                    guard.kernel.domain_live_blob_chunks(domain),
                    guard.kernel.domain_live_manifest_roots(domain),
                ),
                Some(set) => {
                    let mut ids = BTreeSet::new();
                    let mut rts = Vec::new();
                    let mut seen_roots = BTreeSet::new();
                    for &obj_id in set.iter() {
                        if let Some(obj) = guard.kernel.object(domain, obj_id) {
                            for cid in obj.live_blob_chunks() {
                                ids.insert(cid);
                            }
                            for root in obj.live_manifest_roots() {
                                if seen_roots.insert(root.chunk_id()) {
                                    rts.push(root);
                                }
                            }
                        }
                    }
                    (ids, rts)
                }
            }
        };
        if !roots.is_empty() {
            let Some(expanded) = self.expand_manifest_roots_for_gc(&roots).await? else {
                return Ok(None);
            };
            closure.extend(expanded);
        }
        Ok(Some(closure))
    }

    /// Computes the exact set of missing blob chunks (inline data chunks, un-fetched manifest
    /// branches, and missing leaf data chunks under locally present branches) for `domain`,
    /// optionally restricted to `scope_objects`.
    pub async fn missing_blob_chunks_for_domain(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        let (immediate_ids, roots): (BTreeSet<BlobChunkId>, Vec<ManifestBranchRef>) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            match scope_objects {
                None => (
                    guard.kernel.domain_live_blob_chunks(domain),
                    guard.kernel.domain_live_manifest_roots(domain),
                ),
                Some(set) => {
                    let mut ids = BTreeSet::new();
                    let mut rts = Vec::new();
                    let mut seen_roots = BTreeSet::new();
                    for &obj_id in set.iter() {
                        if let Some(obj) = guard.kernel.object(domain, obj_id) {
                            for cid in obj.live_blob_chunks() {
                                ids.insert(cid);
                            }
                            for root in obj.live_manifest_roots() {
                                if seen_roots.insert(root.chunk_id()) {
                                    rts.push(root);
                                }
                            }
                        }
                    }
                    (ids, rts)
                }
            }
        };

        let mut missing = BTreeSet::new();
        if !immediate_ids.is_empty() {
            let id_vec: Vec<BlobChunkId> = immediate_ids.iter().copied().collect();
            let present = self.store.has_blob_chunks(&id_vec).await?;
            for cid in immediate_ids {
                if !present.contains(&cid) {
                    missing.insert(cid);
                }
            }
        }

        // Descend every locally present manifest branch to discover missing child branches/leaves.
        let mut stack = roots;
        let mut visited = BTreeSet::new();
        while let Some(branch_ref) = stack.pop() {
            if !visited.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            let Ok(node) = open_manifest_branch(domain, &branch_ref, &obj) else {
                missing.insert(branch_ref.chunk_id());
                continue;
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    let leaf_ids: Vec<BlobChunkId> = chunks.iter().map(|c| c.chunk_id()).collect();
                    let present = self.store.has_blob_chunks(&leaf_ids).await?;
                    for cid in leaf_ids {
                        if !present.contains(&cid) {
                            missing.insert(cid);
                        }
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        if !visited.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(missing)
    }

    /// Collects every `UserId` whose `UserControlRecordV1` chain is required to verify
    /// `dom`'s control chain (founder, current owner, all control authors, takeover/designated
    /// successors, and `GrantPhaseAccess` recipients).
    fn collect_domain_control_chain_users(dom: &DomainState, out_users: &mut BTreeSet<UserId>) {
        out_users.insert(dom.genesis().founder);
        out_users.insert(dom.current_owner());
        for rec in dom.control_records() {
            out_users.insert(rec.author.user);
            match &rec.op {
                replica_kernel::DomainControlOp::AuthorizeChildTakeover { successor, .. } => {
                    out_users.insert(successor.user);
                }
                replica_kernel::DomainControlOp::SetDesignatedSuccessor {
                    successor: Some(dev),
                }
                | replica_kernel::DomainControlOp::FreezeEpoch {
                    designated_successor: Some(dev),
                } => {
                    out_users.insert(dev.user);
                }
                replica_kernel::DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                    out_users.insert(recipient.user);
                }
                _ => {}
            }
        }
    }

    /// Returns `UserControlRecordV1` chains strictly scoped to members + control-chain essential
    /// users of `domain` (and its parent anchor chain if managed child), plus the local user, so
    /// cross-Space social-graph metadata is never leaked while every historical control replays cleanly.
    pub fn domain_member_user_controls(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let unlocked = guard.unlocked()?;
        let mut users = BTreeSet::new();
        users.insert(unlocked.local_device.user_id());
        if let Some(dom) = guard.kernel.domain(domain) {
            Self::collect_domain_control_chain_users(dom, &mut users);
            for &u in dom.members().keys() {
                users.insert(u);
            }
            if let Some(pid) = dom.genesis().parent_domain()
                && let Some(pdom) = guard.kernel.domain(pid)
            {
                Self::collect_domain_control_chain_users(pdom, &mut users);
            }
        }
        let mut out = Vec::new();
        for u in users {
            if let Some(st) = guard.kernel.user(u) {
                out.extend(st.records().iter().cloned());
            }
        }
        Ok(out)
    }

    /// Returns ONLY the essential bootstrap `UserControlRecordV1` chains required to verify
    /// `domain`'s control chain (and parent anchor chain if managed child): `founder`,
    /// `current_owner`, all control authors, takeover/designated successors, local user, and
    /// `extra_users`, avoiding dumping 10,000+ passive members into invitation frames.
    pub fn domain_essential_bootstrap_user_controls(
        &self,
        domain: AccessDomainId,
        extra_users: &[UserId],
    ) -> Result<Vec<UserControlRecordV1>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let unlocked = guard.unlocked()?;
        let mut users = BTreeSet::new();
        users.insert(unlocked.local_device.user_id());
        for &u in extra_users {
            users.insert(u);
        }
        if let Some(dom) = guard.kernel.domain(domain) {
            Self::collect_domain_control_chain_users(dom, &mut users);
            if let Some(pid) = dom.genesis().parent_domain()
                && let Some(pdom) = guard.kernel.domain(pid)
            {
                Self::collect_domain_control_chain_users(pdom, &mut users);
            }
        }
        let mut out = Vec::new();
        for u in users {
            if let Some(st) = guard.kernel.user(u) {
                out.extend(st.records().iter().cloned());
            }
        }
        Ok(out)
    }

    /// Collects every currently active `(DeviceRef, HpkePublicKey)` across all effectively
    /// authorized members of `domain` (strictly excluding retired devices), sorted canonically
    /// by `(UserId, DeviceId)` for deterministic user-boundary sharded HPKE distribution.
    pub fn active_domain_recipient_devices(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<(DeviceRef, HpkePublicKey)>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.kernel.domain(domain) else {
            return Ok(Vec::new());
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| guard.kernel.domain(pid));
        let mut recipients = Vec::new();
        for &user in dom.members().keys() {
            if dom.effective_role(user, parent).is_none() {
                continue;
            }
            if let Some(ustate) = guard.kernel.user(user) {
                for (&dev_id, &status) in ustate.devices() {
                    if let DeviceStatus::Active { hpke_pubkey, .. } = status {
                        recipients.push((
                            DeviceRef {
                                user,
                                device: dev_id,
                            },
                            hpke_pubkey,
                        ));
                    }
                }
            }
        }
        recipients.sort_by_key(|(d, _)| *d);
        Ok(recipients)
    }

    /// Persists a batch of `(KeyShardV1, KeyShardInclusionProofV1)` bundles for `(domain, phase)`
    /// into `NS_KEY_SHARDS` under `write_sweep_gate` with `IndeterminateCommit` durability latching
    /// and updates the O(log S) in-memory user-range index.
    pub async fn store_key_distribution_shards(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        shards: &[(KeyShardV1, KeyShardInclusionProofV1)],
    ) -> Result<(), NodeError> {
        if shards.is_empty() {
            return Ok(());
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let mut ops = Vec::with_capacity(shards.len());
        let mut ranges = Vec::with_capacity(shards.len());
        for (shard, proof) in shards {
            let mut key = Vec::with_capacity(68);
            key.extend_from_slice(domain.as_bytes());
            key.extend_from_slice(phase.as_bytes());
            key.extend_from_slice(&shard.shard_index().to_be_bytes());
            let mut enc = Encoder::with_capacity(256);
            enc.array(3);
            SchemaVersion.encode(&mut enc);
            shard.encode(&mut enc);
            proof.encode(&mut enc);
            ops.push(KvWriteOp::Put {
                ns: NS_KEY_SHARDS,
                key,
                value: Bytes::from(enc.into_bytes()),
            });
            ranges.push((shard.first_user(), shard.last_user(), shard.shard_index()));
        }
        self.persist_batch_durable(ops).await?;

        ranges.sort_by_key(|(first, _, _)| *first);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked.key_shard_ranges.insert((domain, phase), ranges);
        }
        Ok(())
    }

    fn decode_key_shard_bundle(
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

    /// Rebuilds the in-memory `key_shard_ranges` cache for `(domain, phase)` from `NS_KEY_SHARDS`
    /// fail-closed (returning `Err` on any corrupt stored shard row) and caches empty ranges too.
    async fn ensure_key_shard_ranges_cached(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<Vec<(UserId, UserId, u32)>, NodeError> {
        {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let unlocked = guard.unlocked()?;
            if let Some(ranges) = unlocked.key_shard_ranges.get(&(domain, phase)) {
                return Ok(ranges.clone());
            }
        }
        let mut prefix = Vec::with_capacity(64);
        prefix.extend_from_slice(domain.as_bytes());
        prefix.extend_from_slice(phase.as_bytes());
        let rows = Self::scan_prefix_all(&self.store, NS_KEY_SHARDS, prefix).await?;
        let mut rebuilt_ranges = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            let (shard, _proof) = Self::decode_key_shard_bundle(&raw)?;
            rebuilt_ranges.push((shard.first_user(), shard.last_user(), shard.shard_index()));
        }
        rebuilt_ranges.sort_by_key(|(first, _, _)| *first);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked
                .key_shard_ranges
                .insert((domain, phase), rebuilt_ranges.clone());
        }
        Ok(rebuilt_ranges)
    }

    /// Returns `true` iff this node locally stores key distribution shards for `(domain, phase)`
    /// (e.g. Owner or full-shard mirror), enabling non-owner peers to fall back to single-peer
    /// HPKE envelopes when Owner is offline.
    pub async fn has_key_shards_for_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Result<bool, NodeError> {
        let ranges = self.ensure_key_shard_ranges_cached(domain, phase).await?;
        Ok(!ranges.is_empty())
    }

    /// Looks up the exact `(KeyShardV1, KeyShardInclusionProofV1)` covering `user` for
    /// `(domain, phase)` in O(log S) time using the in-memory range index, falling back to a
    /// fail-closed `NS_KEY_SHARDS` prefix scan after cold reboot so persisted shards remain servable.
    pub async fn find_key_shard_for_user(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        user: UserId,
    ) -> Result<Option<(KeyShardV1, KeyShardInclusionProofV1)>, NodeError> {
        let ranges = self.ensure_key_shard_ranges_cached(domain, phase).await?;
        let pos = ranges.partition_point(|(_, last, _)| *last < user);
        let Some(&(_, _, shard_idx)) = ranges
            .get(pos)
            .filter(|(first, last, _)| *first <= user && user <= *last)
        else {
            return Ok(None);
        };
        let mut key = Vec::with_capacity(68);
        key.extend_from_slice(domain.as_bytes());
        key.extend_from_slice(phase.as_bytes());
        key.extend_from_slice(&shard_idx.to_be_bytes());
        let Some(raw) = self.store.get(NS_KEY_SHARDS, &key).await? else {
            return Ok(None);
        };
        Ok(Some(Self::decode_key_shard_bundle(&raw)?))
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
        let _ = guard.unlocked()?;
        match scope_objects {
            None => Ok(guard.kernel.domain_live_blob_chunks(domain)),
            Some(set) => {
                let mut out = BTreeSet::new();
                for &obj_id in set.iter() {
                    if let Some(obj) = guard.kernel.object(domain, obj_id) {
                        for cid in obj.live_blob_chunks() {
                            out.insert(cid);
                        }
                    }
                }
                Ok(out)
            }
        }
    }

    pub fn domain_record_ids(
        &self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<RecordId>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let start = (domain, ObjectId::from_bytes([0u8; 32]));
        let end = (domain, ObjectId::from_bytes([0xFF; 32]));
        let mut ids = BTreeSet::new();
        for (_, obj) in guard.kernel.objects().range(start..=end) {
            for &rid in obj.admitted_records().keys() {
                ids.insert(rid);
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
        let _ = guard.unlocked()?;
        let Some(obj_id) = guard.kernel.object_id_for_record(domain, record_id) else {
            return Ok(None);
        };
        let Some(obj) = guard.kernel.object(domain, obj_id) else {
            return Ok(None);
        };
        if let Some((signed, pt, scope)) = obj.admitted_record(record_id) {
            let h = obj.causal_height(record_id).unwrap_or(0);
            return Ok(Some((signed.clone(), pt.clone(), *scope, h)));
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
        let _ = guard.unlocked()?;
        let Some(obj) = guard.kernel.object(domain, object) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<AdmittedObjectRecord> = obj
            .admitted_records()
            .iter()
            .map(|(&rid, (rec, pt, scope))| {
                let h = obj.causal_height(rid).unwrap_or(0);
                AdmittedObjectRecord {
                    record_id: rid,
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

    /// Cold-tier-aware record lookup: checks hot RAM first, then scans cold records on disk if
    /// any object in `domain` has evicted cold records.
    pub async fn get_record_async(
        &self,
        domain: AccessDomainId,
        record_id: RecordId,
    ) -> Result<Option<(SignedRecordV1, RecordPlaintextV1, RefScope, u64)>, NodeError> {
        let (cold_objects, store_id, master_key): (Vec<ObjectId>, [u8; 32], Zeroizing<[u8; 32]>) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            if guard.kernel.record_state(record_id)
                == Some(replica_kernel::RecordAdmissionState::DeterministicallyRejected)
            {
                return Ok(None);
            }
            if let Some(obj_id) = guard.kernel.object_id_for_record(domain, record_id)
                && let Some(obj) = guard.kernel.object(domain, obj_id)
                && let Some((signed, pt, scope)) = obj.admitted_record(record_id)
            {
                let h = obj.causal_height(record_id).unwrap_or(0);
                return Ok(Some((signed.clone(), pt.clone(), *scope, h)));
            }
            let start = (domain, ObjectId::from_bytes([0u8; 32]));
            let end = (domain, ObjectId::from_bytes([0xFF; 32]));
            let objs = guard
                .kernel
                .objects()
                .range(start..=end)
                .filter_map(|(&(_, obj_id), obj)| obj.has_cold_records().then_some(obj_id))
                .collect();
            (objs, guard.store_id, mk)
        };
        if cold_objects.is_empty() {
            return Ok(None);
        }
        let keys: Vec<Vec<u8>> = cold_objects
            .iter()
            .map(|&obj| cold_record_key(domain, obj, record_id))
            .collect();
        let vals = self.store.multi_get(NS_COLD_RECORDS, &keys).await?;
        for (obj_id, raw_opt) in cold_objects.into_iter().zip(vals) {
            let Some(raw) = raw_opt else {
                continue;
            };
            let entry = ColdRecordEntryV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            entry.verify_authenticated(
                &master_key,
                &store_id,
                domain,
                Some(obj_id),
                Some(record_id),
            )?;
            let secret = {
                let guard = self
                    .inner
                    .lock()
                    .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
                let _ = guard.unlocked()?;
                guard
                    .kernel
                    .phase_secret(domain, entry.signed.context.policy_phase)
                    .cloned()
                    .ok_or(KernelError::MissingPhaseSecret)?
            };
            let pt = entry.signed.open_plaintext(&secret)?;
            return Ok(Some((
                entry.signed,
                pt,
                entry.meta.scope,
                entry.meta.causal_height,
            )));
        }
        Ok(None)
    }

    /// Cold-tier-aware object history reader: fast-path hot RAM when `cold_record_count == 0`,
    /// otherwise merges hot records with verified `NS_COLD_RECORDS` rows via the single
    /// authenticated cold-row reader.
    pub async fn object_records_async(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Vec<AdmittedObjectRecord>, NodeError> {
        let (
            has_cold,
            mut by_id,
            hot_ids,
            rejected_ids,
            phase_secrets,
            store_id,
            master_key,
            expected_cold_count,
            expected_cold_digest,
        ) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            let Some(obj) = guard.kernel.object(domain, object) else {
                return Ok(Vec::new());
            };
            let mut map = BTreeMap::new();
            let mut hot = BTreeSet::new();
            for (&rid, (rec, pt, scope)) in obj.admitted_records() {
                let h = obj.causal_height(rid).unwrap_or(0);
                hot.insert(rid);
                map.insert(
                    rid,
                    AdmittedObjectRecord {
                        record_id: rid,
                        signed: rec.clone(),
                        plaintext: pt.clone(),
                        causal_height: h,
                        scope: *scope,
                    },
                );
            }
            if !obj.has_cold_records() {
                let mut out: Vec<AdmittedObjectRecord> = map.into_values().collect();
                out.sort_by_key(|r| (r.causal_height, r.record_id));
                return Ok(out);
            }
            let start = (domain, DomainControlId::from_bytes([0u8; 32]));
            let end = (domain, DomainControlId::from_bytes([0xFF; 32]));
            let secrets: BTreeMap<DomainControlId, PhaseSecret> = guard
                .kernel
                .phase_secrets()
                .range(start..=end)
                .map(|(&(_, p), s)| (p, s.clone()))
                .collect();
            let rejected: BTreeSet<RecordId> = guard
                .kernel
                .pending_cold_deletes()
                .iter()
                .filter(|(d, o, _)| *d == domain && *o == object)
                .map(|(_, _, rid)| *rid)
                .collect();
            (
                true,
                map,
                hot,
                rejected,
                secrets,
                guard.store_id,
                mk,
                obj.cold_record_count(),
                obj.cold_records_digest(),
            )
        };
        if has_cold {
            let entries = Self::load_verified_cold_rows_for_object(
                &self.store,
                &store_id,
                &master_key,
                domain,
                object,
                &hot_ids,
                &rejected_ids,
                expected_cold_count,
                expected_cold_digest,
            )
            .await?;
            for entry in entries {
                let secret = phase_secrets
                    .get(&entry.signed.context.policy_phase)
                    .ok_or(KernelError::MissingPhaseSecret)?;
                let pt = entry.signed.open_plaintext(secret)?;
                by_id.insert(
                    entry.meta.record_id,
                    AdmittedObjectRecord {
                        record_id: entry.meta.record_id,
                        signed: entry.signed,
                        plaintext: pt,
                        causal_height: entry.meta.causal_height,
                        scope: entry.meta.scope,
                    },
                );
            }
        }
        let mut out: Vec<AdmittedObjectRecord> = by_id.into_values().collect();
        out.sort_by_key(|r| (r.causal_height, r.record_id));
        Ok(out)
    }

    /// Cold-tier-aware domain record enumeration sorted identically to `domain_records`
    /// (`(causal_height, record_id)`), verified through the single authenticated cold-row reader.
    pub async fn domain_records_async(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<SignedRecordV1>, NodeError> {
        let (mut recs, cold_objects, rejected_ids, store_id, master_key) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let mk = guard.unlocked()?.master_key.clone();
            let start = (domain, ObjectId::from_bytes([0u8; 32]));
            let end = (domain, ObjectId::from_bytes([0xFF; 32]));
            let mut cold_objs = Vec::new();
            let mut list = Vec::new();
            for (&(_, obj_id), obj) in guard.kernel.objects().range(start..=end) {
                let hot_ids: BTreeSet<RecordId> = obj.admitted_records().keys().copied().collect();
                for (&rid, (rec, _, _)) in obj.admitted_records() {
                    let h = obj.causal_height(rid).unwrap_or(0);
                    list.push((h, rid, rec.clone()));
                }
                if obj.has_cold_records() {
                    cold_objs.push((
                        obj_id,
                        hot_ids,
                        obj.cold_record_count(),
                        obj.cold_records_digest(),
                    ));
                }
            }
            let rejected: BTreeSet<RecordId> = guard
                .kernel
                .pending_cold_deletes()
                .iter()
                .filter(|(d, _, _)| *d == domain)
                .map(|(_, _, rid)| *rid)
                .collect();
            (list, cold_objs, rejected, guard.store_id, mk)
        };
        for (obj_id, hot_ids, cold_count, cold_digest) in cold_objects {
            let entries = Self::load_verified_cold_rows_for_object(
                &self.store,
                &store_id,
                &master_key,
                domain,
                obj_id,
                &hot_ids,
                &rejected_ids,
                cold_count,
                cold_digest,
            )
            .await?;
            for entry in entries {
                recs.push((entry.meta.causal_height, entry.meta.record_id, entry.signed));
            }
        }
        recs.sort_by_key(|(h, rid, _)| (*h, *rid));
        Ok(recs.into_iter().map(|(_, _, r)| r).collect())
    }

    /// Bounded paginated `read_tips` (default 64 / hard cap 256 + `snapshot_rev`).
    pub fn read_tips(&self, query: TipsQuery) -> Result<RecordSummaryPage, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let limit = usize::from(query.limit.get());
        let Some(obj) = guard.kernel.object(query.domain, query.object) else {
            return Ok(RecordSummaryPage::new(
                Vec::new(),
                false,
                guard.snapshot_rev,
            ));
        };
        let mut items = Vec::with_capacity(limit.min(obj.tips().len()));
        let mut has_more = false;
        let tip_range = match query.cursor {
            Some(cur) => (std::ops::Bound::Excluded(cur), std::ops::Bound::Unbounded),
            None => (std::ops::Bound::Unbounded, std::ops::Bound::Unbounded),
        };
        for &rid in obj.tips().range(tip_range) {
            if items.len() == limit {
                has_more = true;
                break;
            }
            let height = obj.causal_height(rid).unwrap_or(0);
            let scope = obj
                .admitted_record(rid)
                .map_or(RefScope::Object, |(_, _, s)| *s);
            items.push(RecordSummary {
                record_id: rid,
                causal_height: height,
                scope,
            });
        }
        Ok(RecordSummaryPage::new(items, has_more, guard.snapshot_rev))
    }

    /// Bounded paginated `query_object_records_async` (default 64 / hard cap 256 + `snapshot_rev`).
    pub async fn query_object_records_async(
        &self,
        query: ObjectRecordQuery,
    ) -> Result<AdmittedObjectRecordPage, NodeError> {
        let snapshot_rev = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            guard.snapshot_rev
        };
        let all = self
            .object_records_async(query.domain, query.object)
            .await?;
        let limit = usize::from(query.limit.get());
        let mut items = Vec::with_capacity(limit.min(all.len()));
        let mut has_more = false;
        for rec in all {
            if let Some(cur) = query.cursor
                && (rec.causal_height, rec.record_id) <= (cur.causal_height, cur.record_id)
            {
                continue;
            }
            if items.len() == limit {
                has_more = true;
                break;
            }
            items.push(rec);
        }
        Ok(AdmittedObjectRecordPage::new(items, has_more, snapshot_rev))
    }

    /// Bounded paginated effective domain roster query (default 64 / hard cap 256 + `snapshot_rev`).
    pub fn query_domain_members(
        &self,
        query: RosterPageQuery,
    ) -> Result<DomainRosterPage, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        let _ = guard.unlocked()?;
        let Some(dom) = guard.kernel.domain(query.domain) else {
            return Err(KernelError::UnknownDomain.into());
        };
        let parent_state = match dom.genesis().parent_domain() {
            Some(pid) => guard.kernel.domain(pid),
            None => None,
        };
        let limit = usize::from(query.limit.get());
        let mut items = Vec::with_capacity(limit.min(dom.members().len()));
        let mut has_more = false;
        let range = match query.cursor {
            Some(cur) => (std::ops::Bound::Excluded(cur), std::ops::Bound::Unbounded),
            None => (std::ops::Bound::Unbounded, std::ops::Bound::Unbounded),
        };
        for (&u, _) in dom.members().range(range) {
            let Some(eff) = dom.effective_role(u, parent_state) else {
                continue;
            };
            if items.len() == limit {
                has_more = true;
                break;
            }
            items.push((u, eff));
        }
        Ok(DomainRosterPage::new(items, has_more, guard.snapshot_rev))
    }

    pub fn list_local_works(&self) -> Result<Vec<LocalWorkEntry>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
        Ok(guard.kernel.local_works().to_vec())
    }

    /// Executes ONLY the lock-free resumable Mark step (no physical deletion).
    /// Expands live Merkle B-tree manifest branches fail-closed so un-fetched or corrupt branches
    /// abort GC rather than reclaiming reachable leaf data chunks.
    /// Call `finish_gc_sweep` with the returned candidates to perform generation-gated deletion.
    pub async fn step_gc_mark_only(&self, step_budget: usize) -> Result<GcStepOutcome, NodeError> {
        self.check_commit_healthy()?;
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }
        let stored_vec = self.store.list_blob_chunk_ids().await?;
        let stored: BTreeSet<BlobChunkId> = stored_vec.into_iter().collect();
        let mono_ms = self.env.monotonic_ms();

        let (outcome, manifest_roots) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            let boot_epoch = guard.boot_epoch;
            let out = guard
                .kernel
                .step_conservative_gc(&stored, boot_epoch, mono_ms, step_budget);
            let roots = if matches!(out, GcStepOutcome::Complete { .. }) {
                guard.kernel.protected_manifest_roots()
            } else {
                Vec::new()
            };
            (out, roots)
        };
        match outcome {
            GcStepOutcome::Complete {
                reclaimable,
                verified_generation,
            } if !manifest_roots.is_empty() => {
                let Some(tree_protected) =
                    self.expand_manifest_roots_for_gc(&manifest_roots).await?
                else {
                    return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
                };
                let filtered: Vec<BlobChunkId> = reclaimable
                    .into_iter()
                    .filter(|cid| !tree_protected.contains(cid))
                    .collect();
                Ok(GcStepOutcome::Complete {
                    reclaimable: filtered,
                    verified_generation,
                })
            }
            other => Ok(other),
        }
    }

    /// Executes the linearized Sweep phase inside `write_sweep_gate`:
    /// blocked while `IndeterminateCommit`; re-verifies ALL 5 kernel retention roots (including
    /// `ObjectLease`, fail-closed Merkle B-tree manifest expansion, and any commits that occurred
    /// after Mark finished), deletes only genuinely unprotected chunks, flushes durable, and
    /// prunes deleted chunk IDs from `dedup_index` & `storage_stats`.
    pub async fn finish_gc_sweep(
        &self,
        candidates: &[BlobChunkId],
    ) -> Result<GcStepOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let mono_ms = self.env.monotonic_ms();
        let (mut final_reclaimable, verified_gen, manifest_roots) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            let Some(filtered) =
                guard
                    .kernel
                    .filter_still_reclaimable(candidates, guard.boot_epoch, mono_ms)
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            (
                filtered,
                guard.kernel.retention_root_generation(),
                guard.kernel.protected_manifest_roots(),
            )
        };

        if !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            final_reclaimable.retain(|cid| !tree_protected.contains(cid));
            // Re-verify no new retention root / tree blob landed while reading branch chunks.
            let guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            let _ = guard.unlocked()?;
            if guard.kernel.retention_root_generation() != verified_gen {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            }
        }

        if !final_reclaimable.is_empty() {
            if let Err(err) = self.store.delete_blob_chunks(&final_reclaimable).await {
                return Err(
                    self.latch_indeterminate(format!("gc delete_blob_chunks failed: {err}"))
                );
            }
            self.flush_durable_guarded().await?;

            let deleted_set: BTreeSet<BlobChunkId> = final_reclaimable.iter().copied().collect();
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))?;
            if let Ok(unlocked) = guard.unlocked_mut() {
                unlocked
                    .dedup_index
                    .retain(|_, desc| !deleted_set.contains(&desc.chunk_id()));
            }
            for cid in &deleted_set {
                guard.quota.remove_chunk(cid);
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves 64-bit physical byte conservation, duplicate-insert overwrite safety,
    /// overflow rejection, and underflow freedom for `ChunkQuotaLedger`'s accounting core
    /// (`update_physical_bytes` and `check_quota_limit`) across the entire $2^{64}$ domain.
    #[kani::proof]
    fn chunk_quota_ledger_64bit_conservation_and_enforcement() {
        let mut slot_a: Option<u64> = None;
        let mut slot_b: Option<u64> = None;
        let mut physical_bytes: u64 = 0;

        let sz1: u64 = kani::any();
        let sz2: u64 = kani::any();
        let sz3: u64 = kani::any();
        // Keep individual chunks non-overflowing so exact sum fits in u64.
        kani::assume(sz1 <= (u64::MAX / 4));
        kani::assume(sz2 <= (u64::MAX / 4));
        kani::assume(sz3 <= (u64::MAX / 4));

        // 1. Insert slot A.
        physical_bytes = update_physical_bytes(physical_bytes, slot_a.replace(sz1), Some(sz1));
        assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

        // 2. Overwrite slot A OR insert slot B (proves overwrite never causes drift!).
        if kani::any() {
            physical_bytes = update_physical_bytes(physical_bytes, slot_a.replace(sz2), Some(sz2));
        } else {
            physical_bytes = update_physical_bytes(physical_bytes, slot_b.replace(sz2), Some(sz2));
        }
        assert_eq!(physical_bytes, slot_a.unwrap_or(0) + slot_b.unwrap_or(0));

        // 3. Full 2^64 quota enforcement check: overflow (`current + add > u64::MAX`) MUST fail closed!
        let quota: u64 = kani::any();
        let add: u64 = kani::any();
        let allowed = check_quota_limit(physical_bytes, add, Some(quota));
        match physical_bytes.checked_add(add) {
            Some(total) => assert_eq!(allowed, total <= quota),
            None => {
                assert!(!allowed);
            }
        }

        // 4. Remove slot A, write slot B, then remove slot B -> exact zero with zero drift!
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

    /// Proves `CheckpointPointerV1` slot bounds (`0 | 1`), `ct_eq_32` exact 256-bit equivalence,
    /// and fail-closed tamper/rollback rejection in `verify_checkpoint_pointer_match` across the
    /// entire $2^{256} \times 2^{256} \times 2^{64}$ state space.
    #[kani::proof]
    fn checkpoint_pointer_slot_bounds_and_tamper_rejection() {
        let slot: u8 = kani::any();
        let seq: u64 = kani::any();
        let hash_bytes: [u8; 32] = kani::any();
        let observed_bytes: [u8; 32] = kani::any();
        let decoded_seq: u64 = kani::any();

        assert_eq!(
            ct_eq_32(&hash_bytes, &observed_bytes),
            hash_bytes == observed_bytes
        );

        match CheckpointPointerV1::new(slot, seq, ContentHash::from_bytes(hash_bytes)) {
            Ok(ptr) => {
                assert!(slot <= 1);
                let ok = verify_checkpoint_pointer_match(
                    ptr,
                    ContentHash::from_bytes(observed_bytes),
                    decoded_seq,
                );
                assert_eq!(ok, seq == decoded_seq && hash_bytes == observed_bytes);
            }
            Err(_) => {
                assert!(slot > 1);
            }
        }
    }
}

#[cfg(test)]
mod persistence_codec_fuzz_tests {
    use super::*;

    fn next_u64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn assert_wire_canonical_or_err<T: WireValue>(bytes: &[u8]) {
        if let Ok(v) = T::from_canonical_bytes(bytes) {
            assert_eq!(v.to_canonical_bytes().as_slice(), bytes);
        }
    }

    #[test]
    fn persistence_codec_wire_malleability_fuzz() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;

        // 1. Random & truncated untrusted byte streams across all persistence decoders.
        for i in 0..4_000usize {
            let len = usize::try_from(next_u64(&mut rng) % 192).unwrap_or(0);
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = u8::try_from(next_u64(&mut rng) & 0xFF).unwrap_or(0);
            }
            if i % 4 == 0 && len >= 2 {
                buf[0] = 0x82 + u8::try_from(i % 5).unwrap_or(0);
                buf[1] = 0x01;
            }

            if let Ok(entry) = KernelLogEntryV1::decode_bytes(&buf) {
                assert_eq!(entry.encode_bytes().as_slice(), buf.as_slice());
            }
            if let Ok(v) = decode_u64_meta(&buf) {
                assert_eq!(encode_u64_meta(v).as_ref(), buf.as_slice());
            }
            if let Ok(pin) = decode_retention_pin(&buf) {
                assert_eq!(encode_retention_pin(&pin).as_slice(), buf.as_slice());
            }
            assert_wire_canonical_or_err::<CheckpointPointerV1>(&buf);
            assert_wire_canonical_or_err::<NodeCheckpointEnvelopeV1>(&buf);
            assert_wire_canonical_or_err::<ColdRecordEntryV1>(&buf);
            let _ = LocalNode::decode_key_shard_bundle(&buf);
        }

        // 2. Valid persistence sample roundtrips + truncation/trailing/single-byte mutations.
        let sample_u64 = encode_u64_meta(42);
        assert_eq!(decode_u64_meta(&sample_u64).unwrap(), 42);
        assert!(decode_u64_meta(&sample_u64[..sample_u64.len() - 1]).is_err());
        let mut trailing_u64 = sample_u64.to_vec();
        trailing_u64.push(0x00);
        assert!(decode_u64_meta(&trailing_u64).is_err());

        let mut chunks = BTreeSet::new();
        chunks.insert(BlobChunkId::from_bytes([0x11; 32]));
        chunks.insert(BlobChunkId::from_bytes([0x22; 32]));
        let sample_pin = RetentionPin {
            pin_id: RecordId::from_bytes([0x33; 32]),
            protected_chunks: chunks,
            remaining_ttl_ms: 60_000,
            checkpoint_boot_epoch: 2,
            checkpoint_mono_ms: 1234,
        };
        let pin_bytes = encode_retention_pin(&sample_pin);
        assert_eq!(decode_retention_pin(&pin_bytes).unwrap(), sample_pin);
        assert!(decode_retention_pin(&pin_bytes[..pin_bytes.len() - 1]).is_err());

        // Non-canonical (unsorted & duplicate) protected_chunks MUST be rejected.
        for bad_pair in [([0x22u8; 32], [0x11u8; 32]), ([0x11u8; 32], [0x11u8; 32])] {
            let mut enc = Encoder::default();
            enc.array(6);
            SchemaVersion.encode(&mut enc);
            sample_pin.pin_id.encode(&mut enc);
            enc.unsigned(sample_pin.remaining_ttl_ms);
            enc.unsigned(sample_pin.checkpoint_boot_epoch);
            enc.unsigned(sample_pin.checkpoint_mono_ms);
            enc.array(2);
            BlobChunkId::from_bytes(bad_pair.0).encode(&mut enc);
            BlobChunkId::from_bytes(bad_pair.1).encode(&mut enc);
            assert!(decode_retention_pin(&enc.into_bytes()).is_err());
        }

        let sample_ptr =
            CheckpointPointerV1::new(1, 99, ContentHash::from_bytes([0xAB; 32])).unwrap();
        let ptr_bytes = sample_ptr.to_canonical_bytes();
        assert_eq!(
            CheckpointPointerV1::from_canonical_bytes(&ptr_bytes).unwrap(),
            sample_ptr
        );
        for pos in 0..ptr_bytes.len() {
            let mut mutated = ptr_bytes.clone();
            mutated[pos] ^= 0x01;
            assert_wire_canonical_or_err::<CheckpointPointerV1>(&mutated);
        }

        let log_entry = KernelLogEntryV1::PhaseSecret {
            domain: AccessDomainId::from_bytes([0x44; 32]),
            phase: DomainControlId::from_bytes([0x55; 32]),
            sealed: replica_kernel::AeadBox::from_parts(
                ObjectNonce::from_bytes([0x66; 24]),
                vec![0x77; 24],
            )
            .unwrap(),
        };
        let log_bytes = log_entry.encode_bytes();
        let decoded_log = KernelLogEntryV1::decode_bytes(&log_bytes).unwrap();
        assert_eq!(decoded_log.encode_bytes(), log_bytes);
        for pos in 0..log_bytes.len() {
            let mut mutated = log_bytes.clone();
            mutated[pos] ^= 0x80;
            if let Ok(decoded) = KernelLogEntryV1::decode_bytes(&mutated) {
                assert_eq!(decoded.encode_bytes(), mutated);
            }
        }

        let cold_entry = ColdRecordEntryV1::new_authenticated(
            &[0x10; 32],
            &[0x20; 32],
            7,
            SignedRecordV1 {
                context: replica_kernel::RecordContextV1 {
                    domain: AccessDomainId::from_bytes([0x30; 32]),
                    object: ObjectId::from_bytes([0x40; 32]),
                    author: DeviceRef {
                        user: UserId::from_bytes([0x50; 32]),
                        device: DeviceId::from_bytes([0x60; 32]),
                    },
                    policy_phase: DomainControlId::from_bytes([0x70; 32]),
                    parents: replica_kernel::BoundedCanonicalSet::default(),
                    write_grant: None,
                },
                ciphertext: replica_kernel::AeadBox::from_parts(
                    ObjectNonce::from_bytes([0x80; 24]),
                    vec![0x90; 20],
                )
                .unwrap(),
                signature: replica_kernel::Ed25519Signature::from_bytes([0xA0; 64]),
            },
            ColdRecordMeta {
                record_id: RecordId::from_bytes([0xB0; 32]),
                scope: RefScope::Object,
                causal_height: 3,
                author: DeviceRef {
                    user: UserId::from_bytes([0x50; 32]),
                    device: DeviceId::from_bytes([0x60; 32]),
                },
                policy_phase: DomainControlId::from_bytes([0x70; 32]),
            },
        );
        let cold_bytes = cold_entry.to_canonical_bytes();
        assert_eq!(
            ColdRecordEntryV1::from_canonical_bytes(&cold_bytes)
                .unwrap()
                .to_canonical_bytes(),
            cold_bytes
        );
        assert!(
            ColdRecordEntryV1::from_canonical_bytes(&cold_bytes[..cold_bytes.len() - 1]).is_err()
        );
        for pos in 0..cold_bytes.len() {
            let mut mutated = cold_bytes.clone();
            mutated[pos] ^= 0x01;
            assert_wire_canonical_or_err::<ColdRecordEntryV1>(&mutated);
        }
    }

    #[tokio::test]
    async fn kernel_store_version_stamps_v1_and_rejects_newer_or_corrupt() {
        use crate::hal::decode_storage_version;
        use crate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
        use replica_kernel::EndpointId;

        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(1, 1_700_000_000_000));
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x33; 32]));
        let ep = EndpointId::from_bytes([0x44; 32]);

        let node = LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("fresh open_store");
        drop(node);

        let stamped = store
            .get(NS_META, META_KEY_KERNEL_STORE_VERSION)
            .await
            .expect("get version")
            .expect("kernel_store_version must be stamped on boot");
        assert_eq!(decode_storage_version(&stamped), Some(STORAGE_VERSION_V1));

        // Reopen at current version succeeds.
        let reopened = LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("reopen v1");
        drop(reopened);

        // Simulate a newer runtime writing version = 2.
        let v2 = NonZeroU64::new(2).expect("nz");
        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_KERNEL_STORE_VERSION.to_vec(),
                value: Bytes::copy_from_slice(&encode_storage_version(v2)),
            }])
            .await
            .expect("bump kernel_store_version");

        let err = match LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        {
            Ok(_) => panic!("kernel_store_version=2 must fail closed"),
            Err(e) => e,
        };
        assert_eq!(
            err,
            NodeError::Hal(HalError::VersionTooNew {
                found: Some(v2),
                supported: STORAGE_VERSION_V1,
            })
        );

        // Corrupt zero/truncated bytes fail closed as Store error.
        for bad in [&[0u8; 8][..], &[1u8, 2, 3][..]] {
            store
                .commit_batch(vec![KvWriteOp::Put {
                    ns: NS_META,
                    key: META_KEY_KERNEL_STORE_VERSION.to_vec(),
                    value: Bytes::copy_from_slice(bad),
                }])
                .await
                .expect("write corrupt version");
            let corrupt_err = match LocalNode::open_store(
                hub.register_endpoint(ep),
                Arc::clone(&store) as Arc<dyn RawStorePort>,
                Arc::clone(&key_port) as Arc<dyn KeyPort>,
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            {
                Ok(_) => panic!("corrupt kernel_store_version must fail closed"),
                Err(e) => e,
            };
            assert!(matches!(corrupt_err, NodeError::Hal(HalError::Corrupt(_))));
        }

        // Deleting kernel_store_version on a NON-EMPTY store must fail closed (never re-stamp v1).
        store
            .commit_batch(vec![KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_KERNEL_STORE_VERSION.to_vec(),
            }])
            .await
            .expect("delete kernel_store_version");
        let missing_err = match LocalNode::open_store(
            hub.register_endpoint(ep),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        {
            Ok(_) => panic!("missing kernel_store_version on non-empty store must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(missing_err, NodeError::Hal(HalError::Corrupt(_))));
    }
}
