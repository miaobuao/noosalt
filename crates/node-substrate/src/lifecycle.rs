//! Single-node durable lifecycle, cold-boot cryptographic control replay,
//! indeterminate-commit recovery, identity onboarding/locking, and handshake verification.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use replica_kernel::{
    AccessDomainId, BlobChunkId, ChunkDescriptor, ChunkFingerprint, ContentHash,
    DeviceEndpointBeaconV1, DeviceEndpointDirectory, DeviceId, DeviceIdentity,
    DomainBootstrapBundle, DomainControlId, DomainControlOp, DomainControlRecordV1, DomainState,
    Ed25519Signature, EndpointId, HandshakeAuth, KernelError, LocalWorkEntry, ManifestBranchRef,
    ObjectHeadCoreV1, ObjectHeadStateV1, ObjectId, PeerHandshakeInitiator, PeerHandshakeResponder,
    PhaseSecret, RecordId, RecordMetaV1, RecoveryPhrase, RefScope, RetentionRef, UserControlOp,
    UserControlRecordV1, UserControlState, UserId, UserIdentity, VerifiedPeerLink, WireValue,
    derive_phase_secret_commit, validate_phase_secret,
};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::admission::QueuedAdmitItem;
use crate::blob_store::{ActiveBlobSession, BlobWriteSessionId, ChunkQuotaLedger};
use crate::gc::{LocalGcState, decode_retention_pin_checked};
use crate::hal::{
    EnvPort, HalError, KeyHostSecurityTier, KeyPort, KeyRange, KvNamespace, KvWriteOp, RawNetPort,
    RawStorePort, STORAGE_VERSION_V1, StorageGateAction, encode_storage_version,
    evaluate_storage_gate, storage_gate_error_to_hal,
};
use crate::store_schema::{
    ALL_KERNEL_NAMESPACES, BoundedLruCache, CachePolicy, MAX_CACHED_DEDUP_ENTRIES,
    META_KEY_BOOT_EPOCH, META_KEY_HANDOVER_PENDING_SEQ, META_KEY_KERNEL_STORE_VERSION,
    META_KEY_PHYSICAL_BLOB_BYTES, META_KEY_PHYSICAL_QUOTA_BYTES, META_KEY_RECOVERY_BACKUP_AT,
    META_KEY_SEALED_DEVICE, META_KEY_SEALED_ROOT, META_KEY_STORE_ID, NS_BLOB_REFCOUNTS,
    NS_DEVICE_ENDPOINTS, NS_DOMAINS, NS_KEY_SHARDS, NS_LOCAL_WORKS, NS_META, NS_OBJECT_ACTIVE_REFS,
    NS_OBJECT_GENESIS, NS_OBJECT_TIPS, NS_OBJECTS, NS_PENDING_DEPS, NS_PENDING_MANIFEST_INDEX,
    NS_PHASE_RECORDS, NS_PHASE_SECRETS, NS_RECONCILE_INDEX, NS_RECORD_INDEX, NS_RECORD_SCOPE_INDEX,
    NS_RECORDS, NS_RETENTION_PINS, NS_SCOPE_ORIGIN_INDEX, NS_TREE_BLOB_OWNERS, NS_USERS,
    StoredPendingDepV1, StoredRecordRowV1, decode_local_work, decode_u64_meta, device_endpoint_key,
    domain_control_key, encode_retention_pin, encode_u64_meta, object_head_key,
    parse_object_active_ref_key, phase_secret_key, record_index_key, record_object_prefix,
    record_row_key, seal_device_identity, seal_phase_secret_row, seal_root_entropy,
    unseal_active_refs_row, unseal_device_identity, unseal_object_head_row,
    unseal_phase_secret_row, unseal_root_entropy, user_control_key, verify_object_genesis_mac,
    verify_object_tip_mac,
};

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

/// Per-(domain, phase) sorted `(first_user, last_user, shard_index)` index for O(log S)
/// sharded HPKE key lookup without scanning `NS_KEY_SHARDS`.
pub(crate) type KeyShardRangeIndex =
    BTreeMap<(AccessDomainId, DomainControlId), Vec<(UserId, UserId, u32)>>;

/// Maximum tips cached inline in `UnlockedNodeState::object_cache` per hot object;
/// objects with more tips stream directly from paginated `NS_OBJECT_TIPS` on disk.
pub(crate) const MAX_CACHED_TIPS_PER_OBJECT: usize = 64;

#[derive(Clone, Debug)]
pub(crate) struct CachedObjectHead {
    pub(crate) core: ObjectHeadCoreV1,
    pub(crate) small_tips: Option<BTreeSet<RecordId>>,
}

/// Active unlocked session state: holds keys, local device identity, active streaming sessions,
/// dedup index, and bounded LRU read caches. Dropping this struct on `lock()` automatically
/// zeroizes `master_key` and clears all ephemeral session material.
pub(crate) struct UnlockedNodeState {
    pub(crate) master_key: Zeroizing<[u8; 32]>,
    pub(crate) local_device: DeviceIdentity,
    pub(crate) next_session_id: u64,
    pub(crate) blob_sessions: BTreeMap<BlobWriteSessionId, ActiveBlobSession>,
    pub(crate) dedup_index:
        BoundedLruCache<(AccessDomainId, DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    pub(crate) key_shard_ranges: KeyShardRangeIndex,
    pub(crate) object_cache: BoundedLruCache<(AccessDomainId, ObjectId), CachedObjectHead>,
    pub(crate) record_meta_cache:
        BoundedLruCache<(AccessDomainId, ObjectId, RecordId), RecordMetaV1>,
}

impl UnlockedNodeState {
    pub(crate) fn new(
        master_key: Zeroizing<[u8; 32]>,
        local_device: DeviceIdentity,
        policy: CachePolicy,
    ) -> Self {
        Self {
            master_key,
            local_device,
            next_session_id: 1,
            blob_sessions: BTreeMap::new(),
            dedup_index: BoundedLruCache::new(MAX_CACHED_DEDUP_ENTRIES),
            key_shard_ranges: KeyShardRangeIndex::new(),
            object_cache: BoundedLruCache::new(policy.max_cached_objects),
            record_meta_cache: BoundedLruCache::new(policy.max_cached_records),
        }
    }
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
pub(crate) enum NodeLifecycle {
    Uninitialized,
    Locked,
    Unlocked(Box<UnlockedNodeState>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SealedRootReconcile {
    pub(crate) delete_sealed_root: bool,
    pub(crate) delete_pending_seq: bool,
    pub(crate) new_has_sealed_root: bool,
    pub(crate) new_pending_seq: Option<u64>,
}

impl SealedRootReconcile {
    pub(crate) fn push_delete_ops(&self, ops: &mut Vec<KvWriteOp>) {
        if self.delete_sealed_root {
            ops.push(KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_SEALED_ROOT.to_vec(),
            });
        }
        if self.delete_pending_seq {
            ops.push(KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_HANDOVER_PENDING_SEQ.to_vec(),
            });
        }
    }
}

/// Pure single-management-host sealed-root policy used uniformly across boot, unlock, recovery,
/// and local/remote user-control updates.
pub(crate) fn reconcile_sealed_root_policy(
    local_device: Option<DeviceId>,
    local_user_state: Option<&UserControlState>,
    has_sealed_root: bool,
    handover_pending_seq: Option<u64>,
) -> SealedRootReconcile {
    let Some(local_dev) = local_device else {
        return SealedRootReconcile {
            delete_sealed_root: false,
            delete_pending_seq: false,
            new_has_sealed_root: has_sealed_root,
            new_pending_seq: handover_pending_seq,
        };
    };
    let is_mgmt = local_user_state.is_some_and(|st| {
        st.management_host() == Some(local_dev) && st.is_device_active(local_dev)
    });
    let next_seq = local_user_state.map_or(0, UserControlState::next_seq);

    match handover_pending_seq {
        Some(pending_seq) => {
            if is_mgmt {
                SealedRootReconcile {
                    delete_sealed_root: false,
                    delete_pending_seq: true,
                    new_has_sealed_root: has_sealed_root,
                    new_pending_seq: None,
                }
            } else if next_seq > pending_seq {
                SealedRootReconcile {
                    delete_sealed_root: has_sealed_root,
                    delete_pending_seq: true,
                    new_has_sealed_root: false,
                    new_pending_seq: None,
                }
            } else if !has_sealed_root {
                SealedRootReconcile {
                    delete_sealed_root: false,
                    delete_pending_seq: true,
                    new_has_sealed_root: false,
                    new_pending_seq: None,
                }
            } else {
                SealedRootReconcile {
                    delete_sealed_root: false,
                    delete_pending_seq: false,
                    new_has_sealed_root: true,
                    new_pending_seq: Some(pending_seq),
                }
            }
        }
        None => {
            if has_sealed_root && !is_mgmt {
                SealedRootReconcile {
                    delete_sealed_root: true,
                    delete_pending_seq: false,
                    new_has_sealed_root: false,
                    new_pending_seq: None,
                }
            } else {
                SealedRootReconcile {
                    delete_sealed_root: false,
                    delete_pending_seq: false,
                    new_has_sealed_root: has_sealed_root,
                    new_pending_seq: None,
                }
            }
        }
    }
}

/// Hot control-plane and GC runtime state held in memory.
/// Object heads (`NS_OBJECTS`) and records (`NS_RECORDS`) live authoritatively in normalized KV
/// rows on `RawStorePort`, with only bounded LRU caches inside `UnlockedNodeState`.
pub(crate) struct NodeRuntimeState {
    pub(crate) lifecycle: NodeLifecycle,
    pub(crate) store_id: [u8; 32],
    pub(crate) boot_epoch: u64,
    pub(crate) cache_policy: CachePolicy,
    pub(crate) has_sealed_root: bool,
    pub(crate) handover_pending_seq: Option<u64>,
    pub(crate) recovery_backup_exported_at_ms: Option<u64>,
    pub(crate) users: BTreeMap<UserId, UserControlState>,
    /// Bounded MRU ring (cap 16) of users whose `UserControlState` changed recently so steady-state
    /// converged-head `SyncControls` propagates recent device authorizations/retirements in O(1).
    pub(crate) recent_uc_users: VecDeque<UserId>,
    pub(crate) device_endpoints: DeviceEndpointDirectory,
    pub(crate) domains: BTreeMap<AccessDomainId, DomainState>,
    pub(crate) phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    pub(crate) phase_secrets_by_commit: BTreeMap<(AccessDomainId, ContentHash), PhaseSecret>,
    pub(crate) pending_deps: BTreeMap<RecordId, StoredPendingDepV1>,
    pub(crate) waiting_children_by_parent: BTreeMap<RecordId, BTreeSet<RecordId>>,
    /// Authenticated transient `(RecordId -> parents)` witness edges reachable backward from
    /// active `PhaseFrontierSeal` tips for out-of-order sealed-phase replay.
    pub(crate) sealed_witness_parents:
        BTreeMap<(AccessDomainId, ObjectId), BTreeMap<RecordId, Vec<RecordId>>>,
    pub(crate) local_works: Vec<LocalWorkEntry>,
    pub(crate) gc: LocalGcState,
    pub(crate) snapshot_rev: u64,
    pub(crate) quota: ChunkQuotaLedger,
}

impl NodeRuntimeState {
    pub(crate) fn record_recent_uc_user(&mut self, user: UserId) {
        const MAX_RECENT_UC_USERS: usize = 16;
        if let Some(pos) = self.recent_uc_users.iter().position(|&u| u == user) {
            self.recent_uc_users.remove(pos);
        }
        if self.recent_uc_users.len() >= MAX_RECENT_UC_USERS {
            self.recent_uc_users.pop_front();
        }
        self.recent_uc_users.push_back(user);
    }

    pub(crate) fn unlocked(&self) -> Result<&UnlockedNodeState, NodeError> {
        match &self.lifecycle {
            NodeLifecycle::Unlocked(st) => Ok(st),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Err(NodeError::Locked),
        }
    }

    pub(crate) fn unlocked_mut(&mut self) -> Result<&mut UnlockedNodeState, NodeError> {
        match &mut self.lifecycle {
            NodeLifecycle::Unlocked(st) => Ok(st),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Err(NodeError::Locked),
        }
    }

    pub(crate) fn parent_domain_of(&self, dom: &DomainState) -> Option<&DomainState> {
        dom.genesis()
            .parent_domain()
            .and_then(|pid| self.domains.get(&pid))
    }

    /// Resolves the phase secret for `(domain, phase)` in $O(1)$: checks explicit
    /// `(domain, phase)` first, then matches any known secret for `domain` whose
    /// cryptographic commitment matches `dom.effective_phase_secret_commit(phase)`.
    pub(crate) fn resolve_phase_secret(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Option<&PhaseSecret> {
        if let Some(sec) = self.phase_secrets.get(&(domain, phase)) {
            return Some(sec);
        }
        let commit = self
            .domains
            .get(&domain)
            .and_then(|dom| dom.effective_phase_secret_commit(phase))?;
        self.phase_secrets_by_commit.get(&(domain, commit))
    }

    pub(crate) fn insert_phase_secret_indexed(
        &mut self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) {
        let commit = derive_phase_secret_commit(domain, &secret);
        self.phase_secrets_by_commit
            .entry((domain, commit))
            .or_insert_with(|| secret.clone());
        self.phase_secrets.insert((domain, phase), secret);
    }

    pub(crate) fn replace_phase_secrets(
        &mut self,
        secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    ) {
        self.phase_secrets_by_commit.clear();
        for (&(domain, _), sec) in &secrets {
            let commit = derive_phase_secret_commit(domain, sec);
            self.phase_secrets_by_commit
                .entry((domain, commit))
                .or_insert_with(|| sec.clone());
        }
        self.phase_secrets = secrets;
    }

    pub(crate) fn insert_pending_dep(&mut self, rid: RecordId, dep: StoredPendingDepV1) {
        self.clear_pending_dep(rid);
        for &p in dep.missing_parents.iter() {
            self.waiting_children_by_parent
                .entry(p)
                .or_default()
                .insert(rid);
        }
        self.pending_deps.insert(rid, dep);
    }

    pub(crate) fn clear_pending_dep(&mut self, rid: RecordId) {
        if let Some(old) = self.pending_deps.remove(&rid) {
            for &p in old.missing_parents.iter() {
                if let Some(waiters) = self.waiting_children_by_parent.get_mut(&p) {
                    waiters.remove(&rid);
                    if waiters.is_empty() {
                        self.waiting_children_by_parent.remove(&p);
                    }
                }
            }
        }
    }
}

struct LoadedHotState {
    users: BTreeMap<UserId, UserControlState>,
    device_endpoints: DeviceEndpointDirectory,
    domains: BTreeMap<AccessDomainId, DomainState>,
    phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    pending_deps: BTreeMap<RecordId, StoredPendingDepV1>,
    waiting_children_by_parent: BTreeMap<RecordId, BTreeSet<RecordId>>,
    local_works: Vec<LocalWorkEntry>,
}

/// Single-node durable substrate engine over fine-grained normalized ACID KV rows and
/// content-addressed blob storage.
pub struct LocalNode {
    pub(crate) net: Arc<dyn RawNetPort>,
    pub(crate) store: Arc<dyn RawStorePort>,
    pub(crate) key_port: Arc<dyn KeyPort>,
    pub(crate) env: Arc<dyn EnvPort>,
    /// Linearizes state writes (`apply_*`, `admit_*`, `pin_retention`, `commit_blob_write`,
    /// `forget_domain`, `recover_from_store`, `FabricKv::commit`) against GC Sweep deletion.
    pub(crate) write_sweep_gate: Arc<AsyncMutex<()>>,
    pub(crate) admit_queue: Mutex<VecDeque<QueuedAdmitItem>>,
    pub(crate) commit_latch: Arc<Mutex<Option<String>>>,
    pub(crate) inner: Mutex<NodeRuntimeState>,
}

impl LocalNode {
    pub(crate) fn lock_inner(&self) -> Result<MutexGuard<'_, NodeRuntimeState>, NodeError> {
        self.inner
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("node lock poisoned".into())))
    }

    /// Boots a single-node durable engine with an explicit `DeviceIdentity`.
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
    /// persisted `DeviceIdentity` under `KeyPort` or remaining `Uninitialized` until
    /// `initialize_identity` or `adopt_device_identity` is called.
    pub async fn open_store(
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        Self::boot_internal(None, net, store, key_port, env).await
    }

    /// Read-only pre-flight check of the monotonic kernel-layer storage format version gate.
    /// Allows composition roots to reject future-version (`VersionTooNew`) or corrupt unversioned
    /// non-empty stores BEFORE touching OS keychains or writing transport seeds.
    pub async fn check_store_version_gate(store: &dyn RawStorePort) -> Result<(), NodeError> {
        let _ = Self::evaluate_store_version_gate(store).await?;
        Ok(())
    }

    async fn evaluate_store_version_gate(
        store: &dyn RawStorePort,
    ) -> Result<(Option<std::num::NonZeroU64>, bool), NodeError> {
        let stored_kernel_ver = store.get(NS_META, META_KEY_KERNEL_STORE_VERSION).await?;
        let is_kernel_store_empty = if stored_kernel_ver.is_none() {
            let one = NonZeroU32::MIN;
            let mut empty = true;
            for &ns in ALL_KERNEL_NAMESPACES {
                if !store
                    .scan_range(ns, KeyRange { prefix: Vec::new() }, None, one)
                    .await?
                    .entries()
                    .is_empty()
                {
                    empty = false;
                    break;
                }
            }
            if empty && store.has_any_blob_chunks().await? {
                empty = false;
            }
            empty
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
        Ok((kernel_store_version_to_stamp, is_kernel_store_empty))
    }

    async fn boot_internal(
        explicit_device: Option<DeviceIdentity>,
        net: Arc<dyn RawNetPort>,
        store: Arc<dyn RawStorePort>,
        key_port: Arc<dyn KeyPort>,
        env: Arc<dyn EnvPort>,
    ) -> Result<Arc<Self>, NodeError> {
        // 0. Check monotonic kernel-layer storage format version BEFORE touching KeyPort or replaying rows.
        let (kernel_store_version_to_stamp, is_kernel_store_empty) =
            Self::evaluate_store_version_gate(store.as_ref()).await?;
        let master_key = key_port.load_or_create_master_key().await?;

        // 1. Advance monotonic boot_epoch & ensure durable store_id FIRST.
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
                if !is_kernel_store_empty {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "missing META_KEY_STORE_ID on non-empty kernel store".into(),
                    )));
                }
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

        // 2. Cryptographically replay ONLY hot control state (`NS_USERS`, `NS_DOMAINS`,
        //    `NS_PHASE_SECRETS`, `NS_PENDING_DEPS`, `NS_LOCAL_WORKS`). Object heads and records
        //    are loaded on demand through bounded LRU caches (zero cold-boot object scan).
        let hot =
            Self::load_hot_state_from_store(&store, &store_id, &master_key, is_unlocked).await?;

        // 3. Restore & re-anchor RetentionPins (Fail-Closed Monotonic Clock TTL).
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
        let mut gc = LocalGcState::default();
        for (key, val) in Self::scan_all_ns(&store, NS_RETENTION_PINS).await? {
            let mut pin = decode_retention_pin_checked(&val)?;
            if pin.remaining_ttl_ms > 0 {
                pin.reanchor(boot_epoch, boot_mono);
                boot_ops.push(KvWriteOp::Put {
                    ns: NS_RETENTION_PINS,
                    key,
                    value: Bytes::from(encode_retention_pin(&pin)),
                });
                gc.restore_retention_pin(pin);
            }
        }
        // 4. O(1) cold-boot physical blob accounting from persisted `META_KEY_PHYSICAL_BLOB_BYTES`
        //    (falls back to a one-time paginated metadata scan only if the counter is absent).
        let (total_physical_blob_bytes, stamp_physical_counter) =
            match store.get(NS_META, META_KEY_PHYSICAL_BLOB_BYTES).await? {
                Some(bytes) => (decode_u64_meta(&bytes)?, false),
                None => {
                    let bytes = if store.has_any_blob_chunks().await? {
                        Self::sum_all_blob_chunk_bytes(&store).await?
                    } else {
                        0
                    };
                    (bytes, true)
                }
            };
        if stamp_physical_counter {
            boot_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
                value: encode_u64_meta(total_physical_blob_bytes),
            });
        }
        let raw_has_sealed_root = store.get(NS_META, META_KEY_SEALED_ROOT).await?.is_some();
        let raw_handover_pending_seq =
            match store.get(NS_META, META_KEY_HANDOVER_PENDING_SEQ).await? {
                Some(bytes) => Some(decode_u64_meta(&bytes)?),
                None => None,
            };
        let recovery_backup_exported_at_ms =
            match store.get(NS_META, META_KEY_RECOVERY_BACKUP_AT).await? {
                Some(bytes) => Some(decode_u64_meta(&bytes)?),
                None => None,
            };
        let root_reconcile = reconcile_sealed_root_policy(
            local_device.as_ref().map(DeviceIdentity::device_id),
            local_device
                .as_ref()
                .and_then(|d| hot.users.get(&d.user_id())),
            raw_has_sealed_root,
            raw_handover_pending_seq,
        );
        root_reconcile.push_delete_ops(&mut boot_ops);
        store.commit_batch(boot_ops).await?;
        store.flush_durable().await?;

        let persisted_quota = match store.get(NS_META, META_KEY_PHYSICAL_QUOTA_BYTES).await? {
            Some(bytes) => Some(decode_u64_meta(&bytes)?),
            None => None,
        };
        let mut quota = ChunkQuotaLedger::from_total_bytes(total_physical_blob_bytes);
        quota.set_quota(persisted_quota);

        let cache_policy = CachePolicy::default();
        let lifecycle = match local_device {
            Some(dev) => NodeLifecycle::Unlocked(Box::new(UnlockedNodeState::new(
                master_key,
                dev,
                cache_policy,
            ))),
            None => NodeLifecycle::Uninitialized,
        };

        let mut phase_secrets_by_commit = BTreeMap::new();
        for (&(domain, _), sec) in &hot.phase_secrets {
            let commit = derive_phase_secret_commit(domain, sec);
            phase_secrets_by_commit
                .entry((domain, commit))
                .or_insert_with(|| sec.clone());
        }

        Ok(Arc::new(Self {
            net,
            store,
            key_port,
            env,
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
            admit_queue: Mutex::new(VecDeque::new()),
            commit_latch: Arc::new(Mutex::new(None)),
            inner: Mutex::new(NodeRuntimeState {
                lifecycle,
                store_id,
                boot_epoch,
                cache_policy,
                has_sealed_root: root_reconcile.new_has_sealed_root,
                handover_pending_seq: root_reconcile.new_pending_seq,
                recovery_backup_exported_at_ms,
                users: hot.users,
                recent_uc_users: VecDeque::new(),
                device_endpoints: hot.device_endpoints,
                domains: hot.domains,
                phase_secrets: hot.phase_secrets,
                phase_secrets_by_commit,
                pending_deps: hot.pending_deps,
                waiting_children_by_parent: hot.waiting_children_by_parent,
                sealed_witness_parents: BTreeMap::new(),
                local_works: hot.local_works,
                gc,
                snapshot_rev: 1,
                quota,
            }),
        }))
    }

    async fn load_hot_state_from_store(
        store: &Arc<dyn RawStorePort>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        unlock_secrets: bool,
    ) -> Result<LoadedHotState, NodeError> {
        // 1. Replay UserControl DAG rows in exact `(UserId, seq_be, record_hash)` key order.
        let mut users: BTreeMap<UserId, UserControlState> = BTreeMap::new();
        for (key, raw) in Self::scan_all_ns(store, NS_USERS).await? {
            let rec = UserControlRecordV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            if key != user_control_key(rec.user, rec.seq, rec.record_hash()) {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt user control key binding".into(),
                )));
            }
            users.entry(rec.user).or_default().apply(rec)?;
        }

        // 1b. Reload signed mutable `DeviceEndpointBeaconV1` rows from `NS_DEVICE_ENDPOINTS`.
        let mut device_endpoints = DeviceEndpointDirectory::default();
        for (key, raw) in Self::scan_all_ns(store, NS_DEVICE_ENDPOINTS).await? {
            let beacon =
                DeviceEndpointBeaconV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            if key != device_endpoint_key(beacon.device_ref()) {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt device endpoint beacon key binding".into(),
                )));
            }
            if let Some(u_state) = users.get(&beacon.user)
                && let Err(_retired_or_stale) = device_endpoints.apply(beacon, u_state)
            {
                // Ignore stale or retired device beacons persisted before retirement.
            }
        }

        // 2. Group DomainControl DAG rows by domain (already ordered by `(depth_be, cid)`).
        let mut by_domain: BTreeMap<AccessDomainId, Vec<DomainControlRecordV1>> = BTreeMap::new();
        for (key, raw) in Self::scan_all_ns(store, NS_DOMAINS).await? {
            let rec =
                DomainControlRecordV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            let cid = rec.control_id();
            if key != domain_control_key(rec.domain, rec.depth, cid) {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt domain control key binding".into(),
                )));
            }
            by_domain.entry(rec.domain).or_default().push(rec);
        }

        // Replay Root domains BEFORE ManagedChild domains so child Genesis/anchors resolve cleanly.
        let mut root_domains = Vec::new();
        let mut child_domains = Vec::new();
        for (dom_id, recs) in by_domain {
            let is_child = recs.first().is_some_and(|r| {
                matches!(&r.op, DomainControlOp::Genesis { spec, .. } if spec.is_managed_child())
            });
            if is_child {
                child_domains.push((dom_id, recs));
            } else {
                root_domains.push((dom_id, recs));
            }
        }

        let mut domains: BTreeMap<AccessDomainId, DomainState> = BTreeMap::new();
        for (dom_id, recs) in root_domains.into_iter().chain(child_domains) {
            let mut iter = recs.into_iter();
            let Some(genesis_rec) = iter.next() else {
                continue;
            };
            let parent_id = match &genesis_rec.op {
                DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                _ => return Err(KernelError::InvalidControlChain.into()),
            };
            let parent_ref = parent_id.and_then(|pid| domains.get(&pid));
            let mut state =
                DomainState::from_genesis_with_replay(genesis_rec, &users, parent_ref, true)?;
            for ctrl in iter {
                let _ = state.apply_control_mode(ctrl, &users, parent_ref, true)?;
            }
            domains.insert(dom_id, state);
        }

        // 3. Unseal & validate domain phase secrets (only when unlocked).
        let mut phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret> =
            BTreeMap::new();
        if unlock_secrets {
            for (key, raw) in Self::scan_all_ns(store, NS_PHASE_SECRETS).await? {
                if key.len() != 64 {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "corrupt phase secret key length".into(),
                    )));
                }
                let mut d_bytes = [0u8; 32];
                let mut p_bytes = [0u8; 32];
                d_bytes.copy_from_slice(&key[0..32]);
                p_bytes.copy_from_slice(&key[32..64]);
                let domain = AccessDomainId::from_bytes(d_bytes);
                let phase = DomainControlId::from_bytes(p_bytes);
                let secret = unseal_phase_secret_row(master_key, store_id, domain, phase, &raw)?;
                if let Some(dom) = domains.get(&domain) {
                    if dom.is_phase_preempted(phase) {
                        continue;
                    }
                    let existing = phase_secrets.get(&(domain, phase));
                    if validate_phase_secret(dom, phase, &secret, existing)? {
                        phase_secrets.insert((domain, phase), secret);
                    }
                }
            }
        }

        // 4. Reload pending dependencies for fail-closed GC gating & rejection cascades.
        let mut pending_deps: BTreeMap<RecordId, StoredPendingDepV1> = BTreeMap::new();
        let mut waiting_children_by_parent: BTreeMap<RecordId, BTreeSet<RecordId>> =
            BTreeMap::new();
        for (key, raw) in Self::scan_all_ns(store, NS_PENDING_DEPS).await? {
            let rid_bytes: [u8; 32] = key.as_slice().try_into().map_err(|_| {
                NodeError::Hal(HalError::Corrupt("corrupt pending dep key length".into()))
            })?;
            let rid = RecordId::from_bytes(rid_bytes);
            let dep = StoredPendingDepV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
            for &p in dep.missing_parents.iter() {
                waiting_children_by_parent.entry(p).or_default().insert(rid);
            }
            pending_deps.insert(rid, dep);
        }

        // 5. Reload persisted LocalWork entries.
        let mut local_works = Vec::new();
        for (key, raw) in Self::scan_all_ns(store, NS_LOCAL_WORKS).await? {
            let entry = decode_local_work(&raw)?;
            if key != entry.record.record_id().as_bytes() {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt local work key binding".into(),
                )));
            }
            local_works.push(entry);
        }

        Ok(LoadedHotState {
            users,
            device_endpoints,
            domains,
            phase_secrets,
            pending_deps,
            waiting_children_by_parent,
            local_works,
        })
    }

    // ==================== Indeterminate Commit Guard & Recovery ====================

    pub fn is_commit_indeterminate(&self) -> bool {
        self.commit_latch
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(true)
    }

    pub(crate) fn check_commit_healthy(&self) -> Result<(), NodeError> {
        let guard = self
            .commit_latch
            .lock()
            .map_err(|_| NodeError::Hal(HalError::Store("commit latch poisoned".into())))?;
        if let Some(reason) = guard.as_ref() {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
        }
        Ok(())
    }

    pub(crate) fn latch_indeterminate(&self, reason: String) -> NodeError {
        if let Ok(mut guard) = self.commit_latch.lock() {
            *guard = Some(reason.clone());
        }
        NodeError::IndeterminateCommit(reason)
    }

    pub(crate) async fn persist_batch_durable(&self, ops: Vec<KvWriteOp>) -> Result<(), NodeError> {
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

    pub(crate) async fn flush_durable_guarded(&self) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if let Err(err) = self.store.flush_durable().await {
            return Err(self.latch_indeterminate(format!("flush_durable failed: {err}")));
        }
        Ok(())
    }

    pub(crate) async fn put_blob_chunks_guarded(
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

    pub(crate) async fn put_blob_chunk_guarded(
        &self,
        id: BlobChunkId,
        bytes: Bytes,
    ) -> Result<(), NodeError> {
        self.check_commit_healthy()?;
        if let Err(err) = self.store.put_blob_chunk(id, bytes).await {
            return Err(self.latch_indeterminate(format!("put_blob_chunk failed: {err}")));
        }
        Ok(())
    }

    /// Reconciles hot control state, LRU caches, retention pins, and physical chunk accounting
    /// against `RawStorePort` after an `IndeterminateCommit` error in O(1) w.r.t. object count.
    /// Clears the indeterminate latch ONLY after a fresh `flush_durable` and reload succeed.
    pub async fn recover_from_store(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.store.flush_durable().await?;

        let (store_id, boot_epoch, master_key_opt, prev_quota_limit) = {
            let guard = self.lock_inner()?;
            let mk = match &guard.lifecycle {
                NodeLifecycle::Unlocked(st) => Some(st.master_key.clone()),
                NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
            };
            (
                guard.store_id,
                guard.boot_epoch,
                mk,
                guard.quota.physical_quota_bytes(),
            )
        };

        let unlock_secrets = master_key_opt.is_some();
        let master_key = match master_key_opt {
            Some(mk) => mk,
            None => self.key_port.load_or_create_master_key().await?,
        };
        let hot =
            Self::load_hot_state_from_store(&self.store, &store_id, &master_key, unlock_secrets)
                .await?;

        let now_mono = self.env.monotonic_ms();
        let mut rebuilt_gc = LocalGcState::default();
        for (_key, val) in Self::scan_all_ns(&self.store, NS_RETENTION_PINS).await? {
            let mut pin = decode_retention_pin_checked(&val)?;
            if pin.remaining_ttl_ms > 0 {
                if pin.checkpoint_boot_epoch != boot_epoch {
                    pin.reanchor(boot_epoch, now_mono);
                }
                rebuilt_gc.restore_retention_pin(pin);
            }
        }

        let total_physical_blob_bytes = Self::sum_all_blob_chunk_bytes(&self.store).await?;
        let raw_has_sealed_root = self
            .store
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await?
            .is_some();
        let raw_handover_pending_seq = match self
            .store
            .get(NS_META, META_KEY_HANDOVER_PENDING_SEQ)
            .await?
        {
            Some(bytes) => Some(decode_u64_meta(&bytes)?),
            None => None,
        };
        let recovery_backup_exported_at_ms =
            match self.store.get(NS_META, META_KEY_RECOVERY_BACKUP_AT).await? {
                Some(bytes) => Some(decode_u64_meta(&bytes)?),
                None => None,
            };
        let local_dev_ids = {
            let guard = self.lock_inner()?;
            match &guard.lifecycle {
                NodeLifecycle::Unlocked(st) => {
                    Some((st.local_device.user_id(), st.local_device.device_id()))
                }
                NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
            }
        };
        let root_reconcile = reconcile_sealed_root_policy(
            local_dev_ids.map(|(_, d)| d),
            local_dev_ids.and_then(|(u, _)| hot.users.get(&u)),
            raw_has_sealed_root,
            raw_handover_pending_seq,
        );
        let mut recover_ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
            value: encode_u64_meta(total_physical_blob_bytes),
        }];
        root_reconcile.push_delete_ops(&mut recover_ops);
        self.store.commit_batch(recover_ops).await?;
        self.store.flush_durable().await?;
        let effective_quota = match self
            .store
            .get(NS_META, META_KEY_PHYSICAL_QUOTA_BYTES)
            .await?
        {
            Some(bytes) => Some(decode_u64_meta(&bytes)?),
            None => prev_quota_limit,
        };
        let mut rebuilt_quota = ChunkQuotaLedger::from_total_bytes(total_physical_blob_bytes);
        rebuilt_quota.set_quota(effective_quota);

        {
            let mut guard = self.lock_inner()?;
            if let NodeLifecycle::Unlocked(st) = &mut guard.lifecycle {
                st.blob_sessions.clear();
                st.dedup_index.clear();
                st.key_shard_ranges.clear();
                st.object_cache.clear();
                st.record_meta_cache.clear();
            }
            guard.has_sealed_root = root_reconcile.new_has_sealed_root;
            guard.handover_pending_seq = root_reconcile.new_pending_seq;
            guard.recovery_backup_exported_at_ms = recovery_backup_exported_at_ms;
            guard.users = hot.users;
            guard.device_endpoints = hot.device_endpoints;
            guard.domains = hot.domains;
            guard.replace_phase_secrets(hot.phase_secrets);
            guard.pending_deps = hot.pending_deps;
            guard.waiting_children_by_parent = hot.waiting_children_by_parent;
            guard.sealed_witness_parents.clear();
            guard.local_works = hot.local_works;
            guard.gc = rebuilt_gc;
            guard.quota = rebuilt_quota;
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        if let Ok(mut latch) = self.commit_latch.lock() {
            *latch = None;
        }
        Ok(())
    }

    // ==================== Normalized KV Scan & Authenticated Row Readers ====================

    pub(crate) async fn scan_all_ns(
        store: &Arc<dyn RawStorePort>,
        ns: KvNamespace,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, NodeError> {
        let mut out = Vec::new();
        let mut cursor = None;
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

    pub(crate) async fn scan_prefix_all(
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

    pub(crate) async fn list_domain_object_ids_from_store(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<ObjectId>, NodeError> {
        let rows =
            Self::scan_prefix_all(&self.store, NS_OBJECTS, domain.as_bytes().to_vec()).await?;
        let mut out = Vec::with_capacity(rows.len());
        for (key, _) in rows {
            if key.len() != 64 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt object head key length".into(),
                )));
            }
            let mut oid = [0u8; 32];
            oid.copy_from_slice(&key[32..64]);
            out.push(ObjectId::from_bytes(oid));
        }
        Ok(out)
    }

    pub(crate) async fn sum_all_blob_chunk_bytes(
        store: &Arc<dyn RawStorePort>,
    ) -> Result<u64, NodeError> {
        let mut total = 0u64;
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(1023);
        loop {
            let (entries, next) = store
                .list_blob_chunks_page(cursor, page_limit)
                .await?
                .into_parts();
            for (_, sz) in entries {
                total = total.saturating_add(sz);
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        Ok(total)
    }

    pub(crate) async fn load_object_core_cached(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Option<ObjectHeadCoreV1>, NodeError> {
        let (store_id, master_key) = {
            let mut guard = self.lock_inner()?;
            let store_id = guard.store_id;
            let unlocked = guard.unlocked_mut()?;
            if let Some(hit) = unlocked.object_cache.get(&(domain, object)) {
                return Ok(Some(hit.core.clone()));
            }
            (store_id, unlocked.master_key.clone())
        };
        let key = object_head_key(domain, object);
        let Some(raw) = self.store.get(NS_OBJECTS, &key).await? else {
            return Ok(None);
        };
        let head = unseal_object_head_row(&master_key, &store_id, domain, object, &raw)?;
        let mut guard = self.lock_inner()?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked.object_cache.insert(
                (domain, object),
                CachedObjectHead {
                    core: head.clone(),
                    small_tips: None,
                },
            );
        }
        Ok(Some(head))
    }

    pub(crate) async fn load_object_active_refs_verified(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<BTreeMap<(RefScope, RecordId), Vec<RetentionRef>>, NodeError> {
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        let prefix = record_object_prefix(domain, object);
        let mut out = BTreeMap::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(255);
        loop {
            let (entries, next) = self
                .store
                .scan_range(
                    NS_OBJECT_ACTIVE_REFS,
                    KeyRange {
                        prefix: prefix.clone(),
                    },
                    cursor,
                    page_limit,
                )
                .await?
                .into_parts();
            for (k, raw) in entries {
                let (d, o, scope, rid) = parse_object_active_ref_key(&k)?;
                if d != domain || o != object {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "corrupt object active refs prefix binding".into(),
                    )));
                }
                let refs = unseal_active_refs_row(
                    &master_key,
                    &store_id,
                    domain,
                    object,
                    scope,
                    rid,
                    &raw,
                )?;
                out.insert((scope, rid), refs);
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        Ok(out)
    }

    /// Streams live blob chunks, manifest roots, and same-domain object references for `(domain, object)`
    /// directly from paginated `NS_OBJECT_ACTIVE_REFS` rows (zero monolithic head decode).
    pub(crate) async fn load_object_live_refs_for_gc(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<
        Option<(
            BTreeSet<BlobChunkId>,
            Vec<ManifestBranchRef>,
            BTreeSet<ObjectId>,
        )>,
        NodeError,
    > {
        self.load_object_live_refs_filtered(domain, object, None)
            .await
    }

    pub(crate) async fn load_object_live_refs_filtered(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        max_eager_inline_bytes: Option<u64>,
    ) -> Result<
        Option<(
            BTreeSet<BlobChunkId>,
            Vec<ManifestBranchRef>,
            BTreeSet<ObjectId>,
        )>,
        NodeError,
    > {
        if self
            .load_object_core_cached(domain, object)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        let prefix = record_object_prefix(domain, object);
        let mut chunks = BTreeSet::new();
        let mut roots = Vec::new();
        let mut objects = BTreeSet::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(255);
        loop {
            let (entries, next) = self
                .store
                .scan_range(
                    NS_OBJECT_ACTIVE_REFS,
                    KeyRange {
                        prefix: prefix.clone(),
                    },
                    cursor,
                    page_limit,
                )
                .await?
                .into_parts();
            for (k, raw) in entries {
                let (d, o, scope, rid) = parse_object_active_ref_key(&k)?;
                if d != domain || o != object {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "corrupt object active refs prefix binding".into(),
                    )));
                }
                let refs = unseal_active_refs_row(
                    &master_key,
                    &store_id,
                    domain,
                    object,
                    scope,
                    rid,
                    &raw,
                )?;
                for r in refs {
                    match r {
                        RetentionRef::Blob(blob) => match max_eager_inline_bytes {
                            None => {
                                chunks.extend(blob.chunk_ids());
                                if let Some(root) = blob.tree_root() {
                                    roots.push(root.clone());
                                }
                            }
                            Some(limit) => {
                                if let Some(root) = blob.tree_root() {
                                    chunks.insert(root.chunk_id());
                                } else if blob.total_logical_length() <= limit {
                                    chunks.extend(blob.chunk_ids());
                                }
                            }
                        },
                        RetentionRef::Object {
                            domain: ref_dom,
                            object: ref_obj,
                        } if ref_dom == domain => {
                            objects.insert(ref_obj);
                        }
                        RetentionRef::Object { .. } => {}
                    }
                }
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        Ok(Some((chunks, roots, objects)))
    }

    pub(crate) async fn load_object_head_cached(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Result<Option<ObjectHeadStateV1>, NodeError> {
        let Some(core) = self.load_object_core_cached(domain, object).await? else {
            return Ok(None);
        };
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        let prefix = record_object_prefix(domain, object);

        let mut genesis_record_ids = BTreeSet::new();
        for (k, raw) in
            Self::scan_prefix_all(&self.store, NS_OBJECT_GENESIS, prefix.clone()).await?
        {
            if k.len() != 96 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt object genesis key length".into(),
                )));
            }
            let mut rid_bytes = [0u8; 32];
            rid_bytes.copy_from_slice(&k[64..96]);
            let rid = RecordId::from_bytes(rid_bytes);
            verify_object_genesis_mac(&master_key, &store_id, domain, object, rid, &raw)?;
            genesis_record_ids.insert(rid);
        }

        let mut tips = BTreeSet::new();
        for (k, raw) in Self::scan_prefix_all(&self.store, NS_OBJECT_TIPS, prefix).await? {
            if k.len() != 96 {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "corrupt object tip key length".into(),
                )));
            }
            let mut rid_bytes = [0u8; 32];
            rid_bytes.copy_from_slice(&k[64..96]);
            let rid = RecordId::from_bytes(rid_bytes);
            verify_object_tip_mac(&master_key, &store_id, domain, object, rid, &raw)?;
            tips.insert(rid);
        }

        let active_refs = self
            .load_object_active_refs_verified(domain, object)
            .await?;
        Ok(Some(ObjectHeadStateV1 {
            domain: core.domain,
            object: core.object,
            genesis: core.genesis,
            genesis_record_ids,
            tips,
            active_refs,
            admitted_count: core.admitted_count,
        }))
    }

    pub(crate) async fn load_record_row_verified(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        record_id: RecordId,
    ) -> Result<Option<StoredRecordRowV1>, NodeError> {
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        let key = record_row_key(domain, object, record_id);
        let Some(raw) = self.store.get(NS_RECORDS, &key).await? else {
            return Ok(None);
        };
        let row = StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
        row.verify_authenticated(&master_key, &store_id, domain, object, record_id)?;
        let mut guard = self.lock_inner()?;
        if let Ok(unlocked) = guard.unlocked_mut() {
            unlocked
                .record_meta_cache
                .insert((domain, object, record_id), row.meta.clone());
        }
        Ok(Some(row))
    }

    pub(crate) async fn load_record_meta_cached(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        record_id: RecordId,
    ) -> Result<Option<RecordMetaV1>, NodeError> {
        {
            let mut guard = self.lock_inner()?;
            let unlocked = guard.unlocked_mut()?;
            if let Some(hit) = unlocked.record_meta_cache.get(&(domain, object, record_id)) {
                return Ok(Some(hit.clone()));
            }
        }
        Ok(self
            .load_record_row_verified(domain, object, record_id)
            .await?
            .map(|r| r.meta))
    }

    // ==================== Accessors, Cache Policy & Identity Lifecycle ====================

    pub fn raw_net(&self) -> Arc<dyn RawNetPort> {
        Arc::clone(&self.net)
    }

    pub fn env(&self) -> Arc<dyn EnvPort> {
        Arc::clone(&self.env)
    }

    pub async fn available_storage_bytes(&self) -> Option<u64> {
        self.store.available_storage_bytes().await
    }

    pub async fn has_persisted_identity(&self) -> Result<bool, NodeError> {
        if !matches!(self.lifecycle_status(), NodeLifecycleStatus::Uninitialized) {
            return Ok(true);
        }
        Ok(self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some())
    }

    pub fn boot_epoch(&self) -> Result<u64, NodeError> {
        Ok(self.lock_inner()?.boot_epoch)
    }

    pub fn store_id_bytes(&self) -> [u8; 32] {
        self.inner.lock().map(|g| g.store_id).unwrap_or([0u8; 32])
    }

    pub fn set_cache_policy(&self, policy: CachePolicy) -> Result<(), NodeError> {
        let mut guard = self.lock_inner()?;
        guard.cache_policy = policy;
        if let NodeLifecycle::Unlocked(unlocked) = &mut guard.lifecycle {
            unlocked
                .object_cache
                .set_capacity(policy.max_cached_objects);
            unlocked
                .record_meta_cache
                .set_capacity(policy.max_cached_records);
        }
        Ok(())
    }

    pub fn cache_policy(&self) -> Result<CachePolicy, NodeError> {
        Ok(self.lock_inner()?.cache_policy)
    }

    pub fn lifecycle_status(&self) -> NodeLifecycleStatus {
        match self.inner.lock() {
            Ok(g) => match &g.lifecycle {
                NodeLifecycle::Uninitialized => NodeLifecycleStatus::Uninitialized,
                NodeLifecycle::Locked => NodeLifecycleStatus::Locked,
                NodeLifecycle::Unlocked(st) => NodeLifecycleStatus::Unlocked {
                    user: st.local_device.user_id(),
                    device: st.local_device.device_id(),
                },
            },
            Err(_) => NodeLifecycleStatus::Locked,
        }
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(
            self.lifecycle_status(),
            NodeLifecycleStatus::Unlocked { .. }
        )
    }

    pub fn local_user_opt(&self) -> Option<UserId> {
        match self.lifecycle_status() {
            NodeLifecycleStatus::Unlocked { user, .. } => Some(user),
            NodeLifecycleStatus::Uninitialized | NodeLifecycleStatus::Locked => None,
        }
    }

    pub fn local_device_opt(&self) -> Option<DeviceId> {
        match self.lifecycle_status() {
            NodeLifecycleStatus::Unlocked { device, .. } => Some(device),
            NodeLifecycleStatus::Uninitialized | NodeLifecycleStatus::Locked => None,
        }
    }

    pub fn local_device(&self) -> Result<DeviceIdentity, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.unlocked()?.local_device.clone())
    }

    pub fn key_security_tier(&self) -> KeyHostSecurityTier {
        self.key_port.security_tier()
    }

    /// Returns `true` only when the node is unlocked, holds an active sealed root entropy,
    /// has no in-flight unconfirmed handover, and is the active management host.
    pub fn has_sealed_root(&self) -> bool {
        let Ok(guard) = self.lock_inner() else {
            return false;
        };
        if !guard.has_sealed_root || guard.handover_pending_seq.is_some() {
            return false;
        }
        let Ok(unlocked) = guard.unlocked() else {
            return false;
        };
        let dev = &unlocked.local_device;
        guard.users.get(&dev.user_id()).is_some_and(|st| {
            st.management_host() == Some(dev.device_id()) && st.is_device_active(dev.device_id())
        })
    }

    pub fn recovery_backup_exported_at_ms(&self) -> Option<u64> {
        self.lock_inner()
            .ok()
            .and_then(|guard| guard.recovery_backup_exported_at_ms)
    }

    pub async fn mark_recovery_backup_exported(&self, timestamp_ms: u64) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_RECOVERY_BACKUP_AT.to_vec(),
            value: encode_u64_meta(timestamp_ms),
        }])
        .await?;
        let mut guard = self.lock_inner()?;
        guard.recovery_backup_exported_at_ms = Some(timestamp_ms);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    /// Unseals the local sovereign root entropy if and only if this node is unlocked and is
    /// currently the active management host with no unconfirmed handover in progress.
    pub async fn unseal_root_entropy(&self) -> Result<Option<Zeroizing<[u8; 32]>>, NodeError> {
        let (master_key, store_id, local_user) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let dev = &unlocked.local_device;
            let is_mgmt = guard.users.get(&dev.user_id()).is_some_and(|st| {
                st.management_host() == Some(dev.device_id())
                    && st.is_device_active(dev.device_id())
            });
            if !is_mgmt || guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }
            (unlocked.master_key.clone(), guard.store_id, dev.user_id())
        };
        let Some(raw) = self.store.get(NS_META, META_KEY_SEALED_ROOT).await? else {
            return Ok(None);
        };
        Ok(Some(unseal_root_entropy(
            &master_key,
            &store_id,
            local_user,
            &raw,
        )?))
    }

    /// Unseals the local sovereign root entropy specifically for an authenticated management
    /// host handover to another active device of the same user.
    pub async fn unseal_root_entropy_for_handover(
        &self,
        requester_device: DeviceId,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, NodeError> {
        let (master_key, store_id, local_user) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let dev = &unlocked.local_device;
            let Some(user_state) = guard.users.get(&dev.user_id()) else {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            };
            let is_mgmt = user_state.management_host() == Some(dev.device_id())
                && user_state.is_device_active(dev.device_id());
            let requester_active = user_state.is_device_active(requester_device)
                && requester_device != dev.device_id();
            if !is_mgmt || !requester_active || guard.handover_pending_seq.is_some() {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }
            (unlocked.master_key.clone(), guard.store_id, dev.user_id())
        };
        let Some(raw) = self.store.get(NS_META, META_KEY_SEALED_ROOT).await? else {
            return Ok(None);
        };
        Ok(Some(unseal_root_entropy(
            &master_key,
            &store_id,
            local_user,
            &raw,
        )?))
    }

    /// Persists an incoming management handover's sealed root entropy alongside a pending
    /// sequence watermark BEFORE requesting the old host to commit `SetManagementHost`.
    /// The staged root remains unusable for export until `SetManagementHost` for this device
    /// is applied, and is automatically scrubbed if the chain advances without promoting us.
    pub async fn stage_handover_sealed_root(
        &self,
        root_entropy: [u8; 32],
    ) -> Result<u64, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (master_key, store_id, local_user, pending_seq) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let dev = &unlocked.local_device;
            let Some(user_state) = guard.users.get(&dev.user_id()) else {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            };
            if !user_state.is_device_active(dev.device_id()) {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }
            if user_state.management_host() == Some(dev.device_id()) {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            (
                unlocked.master_key.clone(),
                guard.store_id,
                dev.user_id(),
                user_state.next_seq(),
            )
        };
        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed_root =
            seal_root_entropy(&master_key, &store_id, nonce, local_user, &root_entropy)?;
        self.persist_batch_durable(vec![
            KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_SEALED_ROOT.to_vec(),
                value: Bytes::from(sealed_root),
            },
            KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_HANDOVER_PENDING_SEQ.to_vec(),
                value: encode_u64_meta(pending_seq),
            },
        ])
        .await?;
        let mut guard = self.lock_inner()?;
        guard.has_sealed_root = true;
        guard.handover_pending_seq = Some(pending_seq);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(pending_seq)
    }

    /// Cleans up a staged handover root after a definitive pre-commit rejection from the
    /// current management host. If this device has already become management host via sync,
    /// keeps the root and only clears the pending watermark.
    pub async fn abort_handover_sealed_root(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (should_delete_root, should_delete_pending, new_has_root) = {
            let guard = self.lock_inner()?;
            let Ok(unlocked) = guard.unlocked() else {
                return Ok(());
            };
            let dev = &unlocked.local_device;
            let is_mgmt = guard.users.get(&dev.user_id()).is_some_and(|st| {
                st.management_host() == Some(dev.device_id())
                    && st.is_device_active(dev.device_id())
            });
            if guard.handover_pending_seq.is_none() {
                return Ok(());
            }
            if is_mgmt {
                (false, true, guard.has_sealed_root)
            } else {
                (guard.has_sealed_root, true, false)
            }
        };
        let mut ops = Vec::new();
        if should_delete_root {
            ops.push(KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_SEALED_ROOT.to_vec(),
            });
        }
        if should_delete_pending {
            ops.push(KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_HANDOVER_PENDING_SEQ.to_vec(),
            });
        }
        if !ops.is_empty() {
            self.persist_batch_durable(ops).await?;
        }
        let mut guard = self.lock_inner()?;
        guard.has_sealed_root = new_has_root;
        guard.handover_pending_seq = None;
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    /// Initializes a brand-new user identity and first device on an uninitialized store,
    /// atomically sealing the 32-byte sovereign root entropy into `META_KEY_SEALED_ROOT`
    /// so this management host can export encrypted or plaintext recovery backups anytime.
    pub async fn initialize_identity_with_root_entropy(
        &self,
        root_entropy: [u8; 32],
        device_seed: [u8; 32],
    ) -> Result<DeviceIdentity, NodeError> {
        let phrase = RecoveryPhrase::from_entropy(root_entropy)
            .map_err(|_| NodeError::Kernel(KernelError::InvalidControlChain))?;
        let user = phrase.user_identity();
        self.initialize_identity_internal(&user, Some(root_entropy), device_seed)
            .await
    }

    /// Initializes a brand-new user identity and first device on an uninitialized store.
    pub async fn initialize_identity(
        &self,
        user: &UserIdentity,
        device_seed: [u8; 32],
    ) -> Result<DeviceIdentity, NodeError> {
        self.initialize_identity_internal(user, None, device_seed)
            .await
    }

    async fn initialize_identity_internal(
        &self,
        user: &UserIdentity,
        sealed_root_entropy: Option<[u8; 32]>,
        device_seed: [u8; 32],
    ) -> Result<DeviceIdentity, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let (store_id, cache_policy, mut staged_user) = {
            let guard = self.lock_inner()?;
            if !matches!(guard.lifecycle, NodeLifecycle::Uninitialized) {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            (
                guard.store_id,
                guard.cache_policy,
                guard
                    .users
                    .get(&user.user_id())
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let master_key = self.key_port.load_or_create_master_key().await?;
        let device = DeviceIdentity::from_seed(user.user_id(), device_seed);
        let endpoint = self.net.local_endpoint_id();

        let r0 = UserControlRecordV1::sign_genesis(
            user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        let r1 = UserControlRecordV1::sign_next(
            user,
            &r0,
            UserControlOp::SetManagementHost {
                device: device.device_id(),
            },
        );
        staged_user.apply(r0.clone())?;
        staged_user.apply(r1.clone())?;
        let initial_beacon = DeviceEndpointBeaconV1::sign(&device, endpoint, 0, Vec::new())?;

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed =
            seal_device_identity(&master_key, &store_id, nonce, user.user_id(), &device_seed)?;
        let mut ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_DEVICE.to_vec(),
            value: Bytes::from(sealed),
        }];
        let mut has_sealed_root = false;
        if let Some(root_entropy) = sealed_root_entropy {
            let mut root_nonce = [0u8; 24];
            self.env.fill_random(&mut root_nonce);
            let sealed_root = seal_root_entropy(
                &master_key,
                &store_id,
                root_nonce,
                user.user_id(),
                &root_entropy,
            )?;
            ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_SEALED_ROOT.to_vec(),
                value: Bytes::from(sealed_root),
            });
            has_sealed_root = true;
        }
        for rec in [r0, r1] {
            ops.push(KvWriteOp::Put {
                ns: NS_USERS,
                key: user_control_key(rec.user, rec.seq, rec.record_hash()),
                value: Bytes::from(rec.to_canonical_bytes()),
            });
        }
        ops.push(KvWriteOp::Put {
            ns: NS_DEVICE_ENDPOINTS,
            key: device_endpoint_key(initial_beacon.device_ref()),
            value: Bytes::from(initial_beacon.to_canonical_bytes()),
        });
        self.persist_batch_durable(ops).await?;

        let mut guard = self.lock_inner()?;
        guard.lifecycle = NodeLifecycle::Unlocked(Box::new(UnlockedNodeState::new(
            master_key,
            device.clone(),
            cache_policy,
        )));
        guard.has_sealed_root = has_sealed_root;
        guard.handover_pending_seq = None;
        let _ = guard.device_endpoints.apply(initial_beacon, &staged_user)?;
        guard.users.insert(user.user_id(), staged_user);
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
        domains: Vec<DomainBootstrapBundle>,
    ) -> Result<DeviceIdentity, NodeError> {
        self.adopt_device_identity_with_root(user_id, device_seed, None, user_controls, domains)
            .await
    }

    /// Persists an enrolled/recovered `DeviceIdentity` alongside an optional sovereign root
    /// entropy (strictly permitted ONLY when the adopted device is the active management host).
    pub async fn adopt_device_identity_with_root(
        &self,
        user_id: UserId,
        device_seed: [u8; 32],
        sealed_root_entropy: Option<[u8; 32]>,
        user_controls: Vec<UserControlRecordV1>,
        domains: Vec<DomainBootstrapBundle>,
    ) -> Result<DeviceIdentity, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        if self
            .store
            .get(NS_META, META_KEY_SEALED_DEVICE)
            .await?
            .is_some()
        {
            return Err(NodeError::Kernel(KernelError::InvalidControlChain));
        }
        let (store_id, cache_policy, mut staged_users, mut staged_domains, mut staged_secrets) = {
            let guard = self.lock_inner()?;
            if !matches!(guard.lifecycle, NodeLifecycle::Uninitialized) {
                return Err(NodeError::Kernel(KernelError::InvalidControlChain));
            }
            (
                guard.store_id,
                guard.cache_policy,
                guard.users.clone(),
                guard.domains.clone(),
                guard.phase_secrets.clone(),
            )
        };
        let master_key = self.key_port.load_or_create_master_key().await?;
        let device = DeviceIdentity::from_seed(user_id, device_seed);

        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let sealed = seal_device_identity(&master_key, &store_id, nonce, user_id, &device_seed)?;
        let mut ops = vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_DEVICE.to_vec(),
            value: Bytes::from(sealed),
        }];

        let mut touched_users: BTreeSet<UserId> = BTreeSet::new();
        for uc in user_controls {
            let entry = staged_users.entry(uc.user).or_default();
            entry.apply(uc.clone())?;
            touched_users.insert(uc.user);
        }
        for u in touched_users {
            if let Some(st) = staged_users.get(&u) {
                for rec in st.records() {
                    ops.push(KvWriteOp::Put {
                        ns: NS_USERS,
                        key: user_control_key(rec.user, rec.seq, rec.record_hash()),
                        value: Bytes::from(rec.to_canonical_bytes()),
                    });
                }
            }
        }
        if !staged_users
            .get(&user_id)
            .is_some_and(|u| u.is_device_active(device.device_id()))
        {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }
        let local_beacon =
            DeviceEndpointBeaconV1::sign(&device, self.net.local_endpoint_id(), 0, Vec::new())?;
        ops.push(KvWriteOp::Put {
            ns: NS_DEVICE_ENDPOINTS,
            key: device_endpoint_key(local_beacon.device_ref()),
            value: Bytes::from(local_beacon.to_canonical_bytes()),
        });
        let mut has_sealed_root = false;
        if let Some(root_entropy) = sealed_root_entropy {
            let is_mgmt = staged_users
                .get(&user_id)
                .is_some_and(|u| u.management_host() == Some(device.device_id()));
            if !is_mgmt {
                return Err(NodeError::Kernel(KernelError::Unauthorized));
            }
            let mut root_nonce = [0u8; 24];
            self.env.fill_random(&mut root_nonce);
            let sealed_root =
                seal_root_entropy(&master_key, &store_id, root_nonce, user_id, &root_entropy)?;
            ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_SEALED_ROOT.to_vec(),
                value: Bytes::from(sealed_root),
            });
            has_sealed_root = true;
        }

        // Sort root domains BEFORE managed child domains so child Genesis never fails with MissingParentControlAnchor.
        let mut root_bundles = Vec::new();
        let mut child_bundles = Vec::new();
        for bundle in domains {
            let is_child = bundle.controls().first().is_some_and(|dc| {
                matches!(&dc.op, DomainControlOp::Genesis { spec, .. } if spec.is_managed_child())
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
            let certified = replica_kernel::certified_replay_prefix_ids(&staged_users, &controls);
            for dc in controls {
                if dc.domain != expected_domain {
                    return Err(NodeError::Kernel(KernelError::InvalidControlChain));
                }
                let cid = dc.control_id();
                let replay = certified.contains(&cid);
                if let Some(mut dom) = staged_domains.remove(&expected_domain) {
                    let parent = dom
                        .genesis()
                        .parent_domain()
                        .and_then(|pid| staged_domains.get(&pid));
                    let res = dom.apply_control_mode(dc.clone(), &staged_users, parent, replay);
                    staged_domains.insert(expected_domain, dom);
                    let _ = res?;
                } else {
                    let parent_id = match &dc.op {
                        DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                        _ => return Err(KernelError::UnknownDomain.into()),
                    };
                    let parent = parent_id.and_then(|pid| staged_domains.get(&pid));
                    let state = DomainState::from_genesis_with_replay(
                        dc.clone(),
                        &staged_users,
                        parent,
                        replay,
                    )?;
                    staged_domains.insert(expected_domain, state);
                }
                ops.push(KvWriteOp::Put {
                    ns: NS_DOMAINS,
                    key: domain_control_key(dc.domain, dc.depth, cid),
                    value: Bytes::from(dc.to_canonical_bytes()),
                });
            }

            let dom = staged_domains
                .get(&expected_domain)
                .ok_or(KernelError::UnknownDomain)?;
            for (phase, secret) in phase_secrets {
                let existing = staged_secrets.get(&(expected_domain, phase));
                if validate_phase_secret(dom, phase, &secret, existing)? {
                    staged_secrets.insert((expected_domain, phase), secret.clone());
                    let mut p_nonce = [0u8; 24];
                    self.env.fill_random(&mut p_nonce);
                    let sealed_row = seal_phase_secret_row(
                        &master_key,
                        &store_id,
                        expected_domain,
                        phase,
                        p_nonce,
                        &secret,
                    )?;
                    ops.push(KvWriteOp::Put {
                        ns: NS_PHASE_SECRETS,
                        key: phase_secret_key(expected_domain, phase),
                        value: sealed_row,
                    });
                }
            }
        }

        self.persist_batch_durable(ops).await?;

        let mut guard = self.lock_inner()?;
        guard.lifecycle = NodeLifecycle::Unlocked(Box::new(UnlockedNodeState::new(
            master_key,
            device.clone(),
            cache_policy,
        )));
        guard.has_sealed_root = has_sealed_root;
        guard.handover_pending_seq = None;
        if let Some(u_state) = staged_users.get(&user_id) {
            let _ = guard.device_endpoints.apply(local_beacon, u_state)?;
        }
        guard.users = staged_users;
        guard.domains = staged_domains;
        guard.replace_phase_secrets(staged_secrets);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(device)
    }

    /// Locks the node in-memory by zeroizing and dropping the master key, device signing key,
    /// LRU caches, active blob sessions, and domain phase secrets from RAM while keeping the
    /// persisted `KeyPort` entry intact so `unlock()` can restore the session.
    pub async fn lock(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mut guard = self.lock_inner()?;
        let prev = std::mem::replace(&mut guard.lifecycle, NodeLifecycle::Locked);
        match prev {
            NodeLifecycle::Unlocked(unlocked) => {
                for (_, sess) in unlocked.blob_sessions {
                    let _ = guard.gc.release_object_lease(sess.lease_id);
                }
                guard.phase_secrets.clear();
                guard.phase_secrets_by_commit.clear();
                guard.gc.clear_ephemeral_session_state();
            }
            NodeLifecycle::Uninitialized => {
                guard.lifecycle = NodeLifecycle::Uninitialized;
            }
            NodeLifecycle::Locked => {}
        }
        Ok(())
    }

    pub async fn unlock(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let (already_unlocked, store_id, cache_policy, existing_pins) = {
            let guard = self.lock_inner()?;
            (
                matches!(guard.lifecycle, NodeLifecycle::Unlocked(_)),
                guard.store_id,
                guard.cache_policy,
                guard
                    .gc
                    .retention_pins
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
        let hot = Self::load_hot_state_from_store(&self.store, &store_id, &key, true).await?;
        let raw_has_sealed_root = self
            .store
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await?
            .is_some();
        let raw_handover_pending_seq = match self
            .store
            .get(NS_META, META_KEY_HANDOVER_PENDING_SEQ)
            .await?
        {
            Some(bytes) => Some(decode_u64_meta(&bytes)?),
            None => None,
        };
        let recovery_backup_exported_at_ms =
            match self.store.get(NS_META, META_KEY_RECOVERY_BACKUP_AT).await? {
                Some(bytes) => Some(decode_u64_meta(&bytes)?),
                None => None,
            };
        let root_reconcile = reconcile_sealed_root_policy(
            Some(device.device_id()),
            hot.users.get(&device.user_id()),
            raw_has_sealed_root,
            raw_handover_pending_seq,
        );
        let mut unlock_ops = Vec::new();
        root_reconcile.push_delete_ops(&mut unlock_ops);
        if !unlock_ops.is_empty() {
            self.persist_batch_durable(unlock_ops).await?;
        }

        let mut guard = self.lock_inner()?;
        guard.has_sealed_root = root_reconcile.new_has_sealed_root;
        guard.handover_pending_seq = root_reconcile.new_pending_seq;
        guard.recovery_backup_exported_at_ms = recovery_backup_exported_at_ms;
        guard.users = hot.users;
        guard.device_endpoints = hot.device_endpoints;
        guard.domains = hot.domains;
        guard.replace_phase_secrets(hot.phase_secrets);
        guard.pending_deps = hot.pending_deps;
        guard.waiting_children_by_parent = hot.waiting_children_by_parent;
        guard.sealed_witness_parents.clear();
        guard.local_works = hot.local_works;
        for pin in existing_pins {
            guard.gc.restore_retention_pin(pin);
        }
        guard.lifecycle =
            NodeLifecycle::Unlocked(Box::new(UnlockedNodeState::new(key, device, cache_policy)));
        Ok(())
    }

    /// Atomically purges every persisted KV row belonging to `domain` across all kernel buckets,
    /// removes domain-owned state from RAM, and runs a best-effort conservative GC sweep to
    /// reclaim orphaned blob chunks.
    pub async fn forget_domain(&self, domain: AccessDomainId) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }

        let start = domain.as_bytes().to_vec();
        let mut end = Vec::with_capacity(32 + 160);
        end.extend_from_slice(domain.as_bytes());
        end.resize(32 + 160, 0xFF);

        let (pending_to_drop, local_work_to_drop, mut pins_to_drop, candidate_untagged_pins) = {
            let guard = self.lock_inner()?;
            let pending: Vec<RecordId> = guard
                .pending_deps
                .iter()
                .filter_map(|(&rid, dep)| (dep.domain == domain).then_some(rid))
                .collect();
            let lw: Vec<RecordId> = guard
                .local_works
                .iter()
                .filter_map(|entry| {
                    (entry.record.context.domain == domain).then_some(entry.record.record_id())
                })
                .collect();
            let lw_set: BTreeSet<RecordId> = lw.iter().copied().collect();
            let mut pins = Vec::new();
            let mut untagged = Vec::new();
            for (&pid, pin) in &guard.gc.retention_pins {
                if pin.belongs_to_domain(domain) || lw_set.contains(&pid) {
                    pins.push(pid);
                } else if pin.domain().is_none() {
                    untagged.push(pid);
                }
            }
            (pending, lw, pins, untagged)
        };

        if !candidate_untagged_pins.is_empty() {
            let keys: Vec<Vec<u8>> = candidate_untagged_pins
                .iter()
                .map(|&pid| record_index_key(domain, pid))
                .collect();
            let vals = self.store.multi_get(NS_RECORD_INDEX, &keys).await?;
            for (pid, val_opt) in candidate_untagged_pins.into_iter().zip(vals) {
                if val_opt.is_some() {
                    pins_to_drop.push(pid);
                }
            }
        }

        // Purge every domain-prefixed kernel bucket via O(range) `delete_range` (zero full-space scans).
        for ns in [
            NS_RECORD_INDEX,
            NS_RECONCILE_INDEX,
            NS_DOMAINS,
            NS_PHASE_SECRETS,
            NS_OBJECTS,
            NS_OBJECT_GENESIS,
            NS_OBJECT_TIPS,
            NS_OBJECT_ACTIVE_REFS,
            NS_RECORDS,
            NS_RECORD_SCOPE_INDEX,
            NS_SCOPE_ORIGIN_INDEX,
            NS_PHASE_RECORDS,
            NS_BLOB_REFCOUNTS,
            NS_TREE_BLOB_OWNERS,
            NS_PENDING_MANIFEST_INDEX,
            NS_KEY_SHARDS,
        ] {
            if let Err(err) = self
                .store
                .delete_range(ns, start.clone(), end.clone())
                .await
            {
                let msg = format!("forget_domain delete_range indeterminate: {err}");
                if let Ok(mut guard) = self.commit_latch.lock() {
                    *guard = Some(msg.clone());
                }
                return Err(NodeError::IndeterminateCommit(msg));
            }
        }

        let mut ops = Vec::with_capacity(
            pending_to_drop.len() + local_work_to_drop.len() + pins_to_drop.len(),
        );
        for rid in &pending_to_drop {
            ops.push(KvWriteOp::Delete {
                ns: NS_PENDING_DEPS,
                key: rid.as_bytes().to_vec(),
            });
        }
        for rid in &local_work_to_drop {
            ops.push(KvWriteOp::Delete {
                ns: NS_LOCAL_WORKS,
                key: rid.as_bytes().to_vec(),
            });
        }
        for rid in &pins_to_drop {
            ops.push(KvWriteOp::Delete {
                ns: NS_RETENTION_PINS,
                key: rid.as_bytes().to_vec(),
            });
        }

        if !ops.is_empty() {
            self.persist_batch_durable(ops).await?;
        } else if let Err(err) = self.store.flush_durable().await {
            let msg = format!("forget_domain flush_durable indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }

        {
            let mut guard = self.lock_inner()?;
            guard.domains.remove(&domain);
            guard
                .sealed_witness_parents
                .retain(|&(d, _), _| d != domain);
            guard.phase_secrets.retain(|&(d, _), _| d != domain);
            guard
                .phase_secrets_by_commit
                .retain(|&(d, _), _| d != domain);
            for rid in pending_to_drop {
                guard.clear_pending_dep(rid);
            }
            guard
                .local_works
                .retain(|entry| entry.record.context.domain != domain);
            for rid in pins_to_drop {
                let _ = guard.gc.release_retention_pin(rid);
            }
            if let Ok(unlocked) = guard.unlocked_mut() {
                unlocked.key_shard_ranges.retain(|&(d, _), _| d != domain);
                unlocked.dedup_index.retain(|&(d, _, _), _| d != domain);
                unlocked.object_cache.retain(|&(d, _), _| d != domain);
                unlocked
                    .record_meta_cache
                    .retain(|&(d, _, _), _| d != domain);
            }
            guard.gc.invalidate_completed_mark();
            let _ = guard.gc.bump_generation();
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }

        drop(_gate);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort conservative GC sweep after domain purge"
        )]
        let _ = self.step_conservative_gc(usize::MAX).await;
        Ok(())
    }

    // ==================== Handshake Verification Bridge ====================

    pub fn start_handshake(
        &self,
        expected_server_endpoint: EndpointId,
        peer_meta: Vec<u8>,
    ) -> Result<(PeerHandshakeInitiator, HandshakeAuth), NodeError> {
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
        expected_client_endpoint: EndpointId,
        peer_meta: Vec<u8>,
        client_auth: HandshakeAuth,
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
            client_auth,
        )?)
    }

    pub fn finish_initiator_handshake(
        &self,
        initiator: PeerHandshakeInitiator,
        server_auth: &HandshakeAuth,
    ) -> Result<(VerifiedPeerLink, Ed25519Signature), NodeError> {
        let guard = self.lock_inner()?;
        let local_device = &guard.unlocked()?.local_device;
        let peer_user = guard.users.get(&server_auth.hello.device.user);
        Ok(initiator.verify_server_and_finish(local_device, server_auth, peer_user)?)
    }

    pub fn finish_responder_handshake(
        &self,
        responder: PeerHandshakeResponder,
        client_sig: &Ed25519Signature,
    ) -> Result<VerifiedPeerLink, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let peer_user = guard.users.get(&responder.client_device().user);
        Ok(responder.verify_client_finish(client_sig, peer_user)?)
    }
}
