//! Atomic control application, retroactive phase-seal/preemption eviction,
//! Group Commit record admission, and read-only dry-run control previews over
//! normalized ACID KV rows (`RawStorePort`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

type PreservedWitnessMap = BTreeMap<(AccessDomainId, ObjectId), Vec<(RecordId, Vec<RecordId>)>>;
type ActiveObjectSeals<'a> = (
    AccessDomainId,
    ObjectId,
    Vec<Arc<PhaseFrontierSeal>>,
    Vec<&'a SignedRecordV1>,
);

use bytes::Bytes;
use replica_kernel::{
    AcceptOutcome, AcceptPlan, AccessDomainId, AdmissionContextView, AdmissionOrigin, BlobChunkId,
    BoundedCanonicalSet, CipherObjectV1, ControlApplyDelta, DeviceEndpointBeaconV1, DeviceRef,
    DomainControlId, DomainControlOp, DomainControlRecordV1, DomainState, GrantAudience,
    JoinGrantSpec, KernelError, KeyShardInclusionProofV1, KeyShardV1, LocalWorkEntry,
    MAX_MERGEABLE_PARENTS, ManifestBranchNodeV1, ManifestBranchRef, ObjectHeadCoreV1, ObjectId,
    PhaseFrontierSeal, PhaseSecret, ReconcileAccumulator, RecordAdmissionState, RecordId,
    RecordMetaV1, RefScope, RetentionRef, Role, SealedMembership, SignedRecordV1, SubkeyId,
    UserControlOp, UserControlRecordV1, UserId, WireValue, certified_replay_prefix_ids,
    harvest_sealed_frontier_witnesses, open_manifest_branch, plan_object_eviction,
    validate_phase_secret, verify_and_plan_accept,
};
use tokio::sync::oneshot;

use crate::hal::{HalError, KeyRange, KvWriteOp, ScanDirection};
use crate::lifecycle::{
    CachedObjectHead, LocalNode, MAX_CACHED_TIPS_PER_OBJECT, NodeError,
    reconcile_sealed_root_policy,
};
use crate::local_kv::FabricKvOp;
use crate::store_schema::{
    MAX_COALESCED_ADMIT_BATCH, NS_BLOB_REFCOUNTS, NS_DEVICE_ENDPOINTS, NS_DOMAINS, NS_KEY_SHARDS,
    NS_LOCAL_WORKS, NS_OBJECT_ACTIVE_REFS, NS_OBJECT_GENESIS, NS_OBJECT_TIPS, NS_OBJECTS,
    NS_PENDING_DEPS, NS_PENDING_MANIFEST_INDEX, NS_PHASE_RECORDS, NS_PHASE_SECRETS,
    NS_RECONCILE_INDEX, NS_RECORD_INDEX, NS_RECORD_SCOPE_INDEX, NS_RECORDS, NS_REJECTED_RECORDS,
    NS_SCOPE_ORIGIN_INDEX, NS_TREE_BLOB_OWNERS, NS_USERS, StoredPendingDepV1, StoredRecordRowV1,
    blob_refcount_key, compute_object_genesis_mac, compute_object_tip_mac,
    decode_reconcile_accumulator, decode_u64_meta, device_endpoint_key, domain_control_key,
    encode_key_shard_bundle, encode_local_work, encode_reconcile_accumulator,
    encode_scope_origin_value, encode_u64_meta, key_shard_key, object_active_ref_key,
    object_head_key, parse_phase_record_key, parse_record_scope_index_key, pending_manifest_key,
    phase_record_key, phase_record_prefix, phase_secret_key, reconcile_bucket_key,
    reconcile_domain_total_key, reconcile_object_key, record_index_key, record_object_prefix,
    record_row_key, record_scope_index_key, record_scope_prefix, scope_origin_index_key,
    seal_active_refs_row, seal_object_head_row, seal_pending_manifest_row, seal_phase_secret_row,
    tree_blob_owner_key, unseal_active_refs_row, user_control_key,
};

type AdmitReplyPayload = Result<(AcceptOutcome, Option<Vec<RetentionRef>>), NodeError>;
type StagedKeyShardRanges = Option<(DomainControlId, Vec<(UserId, UserId, u32)>)>;

pub(crate) struct QueuedAdmitItem {
    pub(crate) record: SignedRecordV1,
    pub(crate) origin: AdmissionOrigin,
    pub(crate) fabric_ops_on_admit: Vec<FabricKvOp>,
    pub(crate) reply: oneshot::Sender<AdmitReplyPayload>,
}

struct PreparedAdmitEntry {
    record: SignedRecordV1,
    origin: AdmissionOrigin,
    fabric_ops_on_admit: Vec<FabricKvOp>,
}

impl LocalNode {
    // ==================== User & Domain Control Application ====================

    pub async fn apply_local_user_control(
        &self,
        op: UserControlOp,
    ) -> Result<UserControlRecordV1, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (record, staged_state, root_reconcile, pruned_endpoints) = {
            let guard = self.lock_inner()?;
            let dev = &guard.unlocked()?.local_device;
            let mut st = guard.users.get(&dev.user_id()).cloned().unwrap_or_default();
            let next_u_seq = st.next_seq();
            let prev_hash = st.head_hash();
            let record =
                UserControlRecordV1::sign_by_device_with_prev(dev, next_u_seq, prev_hash, op);
            st.apply(record.clone())?;
            let mut staged_endpoints = guard.device_endpoints.clone();
            let pruned = staged_endpoints.prune_inactive_for_user(&st);
            let root_reconcile = reconcile_sealed_root_policy(
                Some(dev.device_id()),
                Some(&st),
                guard.has_sealed_root,
                guard.handover_pending_seq,
            );
            (record, st, root_reconcile, pruned)
        };

        let mut ops = vec![KvWriteOp::Put {
            ns: NS_USERS,
            key: user_control_key(record.user, record.seq, record.record_hash()),
            value: Bytes::from(record.to_canonical_bytes()),
        }];
        for pruned_dev in &pruned_endpoints {
            ops.push(KvWriteOp::Delete {
                ns: NS_DEVICE_ENDPOINTS,
                key: device_endpoint_key(*pruned_dev),
            });
        }
        root_reconcile.push_delete_ops(&mut ops);
        self.persist_batch_durable(ops).await?;

        let mut guard = self.lock_inner()?;
        guard.has_sealed_root = root_reconcile.new_has_sealed_root;
        guard.handover_pending_seq = root_reconcile.new_pending_seq;
        let _ = guard
            .device_endpoints
            .prune_inactive_for_user(&staged_state);
        guard.users.insert(record.user, staged_state);
        guard.record_recent_uc_user(record.user);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(record)
    }

    pub async fn apply_user_control(&self, record: UserControlRecordV1) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (already_present, staged_state, root_reconcile, pruned_endpoints) = {
            let guard = self.lock_inner()?;
            let existing = guard.users.get(&record.user).cloned().unwrap_or_default();
            let already = existing.has_record(record.record_hash());
            let mut st = existing;
            st.apply(record.clone())?;
            let mut staged_endpoints = guard.device_endpoints.clone();
            let pruned = staged_endpoints.prune_inactive_for_user(&st);
            let local_dev = guard
                .unlocked()
                .ok()
                .map(|u| (u.local_device.user_id(), u.local_device.device_id()));
            let root_reconcile = match local_dev {
                Some((local_user, local_dev_id)) if local_user == record.user => {
                    Some(reconcile_sealed_root_policy(
                        Some(local_dev_id),
                        Some(&st),
                        guard.has_sealed_root,
                        guard.handover_pending_seq,
                    ))
                }
                _ => None,
            };
            (already, st, root_reconcile, pruned)
        };
        let needs_root_op =
            root_reconcile.is_some_and(|r| r.delete_sealed_root || r.delete_pending_seq);
        if already_present && !needs_root_op && pruned_endpoints.is_empty() {
            return Ok(());
        }

        let mut ops = Vec::with_capacity(1 + pruned_endpoints.len());
        if !already_present {
            ops.push(KvWriteOp::Put {
                ns: NS_USERS,
                key: user_control_key(record.user, record.seq, record.record_hash()),
                value: Bytes::from(record.to_canonical_bytes()),
            });
        }
        for pruned_dev in &pruned_endpoints {
            ops.push(KvWriteOp::Delete {
                ns: NS_DEVICE_ENDPOINTS,
                key: device_endpoint_key(*pruned_dev),
            });
        }
        if let Some(reconcile) = root_reconcile {
            reconcile.push_delete_ops(&mut ops);
        }
        self.persist_batch_durable(ops).await?;

        let mut guard = self.lock_inner()?;
        if let Some(reconcile) = root_reconcile {
            guard.has_sealed_root = reconcile.new_has_sealed_root;
            guard.handover_pending_seq = reconcile.new_pending_seq;
        }
        let _ = guard
            .device_endpoints
            .prune_inactive_for_user(&staged_state);
        guard.users.insert(record.user, staged_state);
        guard.record_recent_uc_user(record.user);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    /// Best-effort batched intake of `UserControlRecordV1`s committing all newly accepted rows in
    /// one atomic durable KV batch (avoids $O(N)$ individual fsyncs when syncing large rosters).
    pub async fn apply_user_controls_batch(
        &self,
        records: Vec<UserControlRecordV1>,
    ) -> Result<usize, NodeError> {
        if records.is_empty() {
            return Ok(0);
        }
        // Fast-path: skip acquiring `write_sweep_gate` if every offered UCR is already present
        // and no pending handover reconciliation is awaiting confirmation.
        {
            let guard = self.lock_inner()?;
            if guard.handover_pending_seq.is_none()
                && records.iter().all(|r| {
                    guard
                        .users
                        .get(&r.user)
                        .is_some_and(|st| st.has_record(r.record_hash()))
                })
            {
                return Ok(0);
            }
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let (staged_users, kv_ops, accepted_count, root_reconcile) = {
            let guard = self.lock_inner()?;
            let mut staged: BTreeMap<UserId, replica_kernel::UserControlState> = BTreeMap::new();
            let mut written_records: Vec<UserControlRecordV1> = Vec::new();
            let mut accepted = 0usize;

            for record in records {
                let st = staged
                    .entry(record.user)
                    .or_insert_with(|| guard.users.get(&record.user).cloned().unwrap_or_default());
                if st.has_record(record.record_hash()) {
                    continue;
                }
                if st.apply(record.clone()).is_ok() {
                    written_records.push(record);
                    accepted = accepted.saturating_add(1);
                }
            }

            let mut staged_endpoints = guard.device_endpoints.clone();
            let mut pruned_endpoints: Vec<DeviceRef> = Vec::new();
            for st in staged.values() {
                pruned_endpoints.extend(staged_endpoints.prune_inactive_for_user(st));
            }

            let local_dev = guard
                .unlocked()
                .ok()
                .map(|u| (u.local_device.user_id(), u.local_device.device_id()));
            let root_reconcile = match local_dev {
                Some((local_user, local_dev_id)) => {
                    let effective_state = staged
                        .get(&local_user)
                        .or_else(|| guard.users.get(&local_user));
                    Some(reconcile_sealed_root_policy(
                        Some(local_dev_id),
                        effective_state,
                        guard.has_sealed_root,
                        guard.handover_pending_seq,
                    ))
                }
                None => None,
            };
            let needs_root_op =
                root_reconcile.is_some_and(|r| r.delete_sealed_root || r.delete_pending_seq);

            if accepted == 0 && !needs_root_op && pruned_endpoints.is_empty() {
                return Ok(0);
            }
            let mut ops = Vec::with_capacity(written_records.len() + pruned_endpoints.len() + 2);
            for record in written_records {
                ops.push(KvWriteOp::Put {
                    ns: NS_USERS,
                    key: user_control_key(record.user, record.seq, record.record_hash()),
                    value: Bytes::from(record.to_canonical_bytes()),
                });
            }
            for pruned_dev in pruned_endpoints {
                ops.push(KvWriteOp::Delete {
                    ns: NS_DEVICE_ENDPOINTS,
                    key: device_endpoint_key(pruned_dev),
                });
            }
            if let Some(reconcile) = root_reconcile {
                reconcile.push_delete_ops(&mut ops);
            }
            (staged, ops, accepted, root_reconcile)
        };

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }
        let mut guard = self.lock_inner()?;
        if let Some(reconcile) = root_reconcile {
            guard.has_sealed_root = reconcile.new_has_sealed_root;
            guard.handover_pending_seq = reconcile.new_pending_seq;
        }
        for (user, st) in staged_users {
            let _ = guard.device_endpoints.prune_inactive_for_user(&st);
            guard.users.insert(user, st);
            guard.record_recent_uc_user(user);
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(accepted_count)
    }

    /// Verifies and persists a device-signed mutable `DeviceEndpointBeaconV1` outside the
    /// immutable `UserControlState` authority chain (latest `(monotonic_seq, hash)` wins).
    pub async fn apply_device_endpoint_beacon(
        &self,
        beacon: DeviceEndpointBeaconV1,
    ) -> Result<bool, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let updated = {
            let guard = self.lock_inner()?;
            let user_state = guard
                .users
                .get(&beacon.user)
                .ok_or(KernelError::UnknownUser)?;
            let mut staged = guard.device_endpoints.clone();
            staged.apply(beacon.clone(), user_state)?
        };
        if !updated {
            return Ok(false);
        }
        let ops = vec![KvWriteOp::Put {
            ns: NS_DEVICE_ENDPOINTS,
            key: device_endpoint_key(beacon.device_ref()),
            value: Bytes::from(beacon.to_canonical_bytes()),
        }];
        self.persist_batch_durable(ops).await?;
        let mut guard = self.lock_inner()?;
        if let Some(user_state) = guard.users.get(&beacon.user).cloned() {
            let _ = guard.device_endpoints.apply(beacon, &user_state)?;
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(true)
    }

    /// Best-effort batched intake of `DeviceEndpointBeaconV1`s committing all newer valid beacons
    /// in one atomic durable KV batch.
    pub async fn apply_device_endpoint_beacons_batch(
        &self,
        beacons: Vec<DeviceEndpointBeaconV1>,
    ) -> Result<usize, NodeError> {
        if beacons.is_empty() {
            return Ok(0);
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (accepted_beacons, ops) = {
            let guard = self.lock_inner()?;
            let mut staged = guard.device_endpoints.clone();
            let mut accepted: BTreeMap<DeviceRef, DeviceEndpointBeaconV1> = BTreeMap::new();
            for beacon in beacons {
                let Some(user_state) = guard.users.get(&beacon.user) else {
                    continue;
                };
                if staged.apply(beacon.clone(), user_state) == Ok(true) {
                    accepted.insert(beacon.device_ref(), beacon);
                }
            }
            if accepted.is_empty() {
                return Ok(0);
            }
            let kv_ops: Vec<KvWriteOp> = accepted
                .values()
                .map(|b| KvWriteOp::Put {
                    ns: NS_DEVICE_ENDPOINTS,
                    key: device_endpoint_key(b.device_ref()),
                    value: Bytes::from(b.to_canonical_bytes()),
                })
                .collect();
            (accepted, kv_ops)
        };
        let count = accepted_beacons.len();
        self.persist_batch_durable(ops).await?;
        let mut guard = self.lock_inner()?;
        for (_, beacon) in accepted_beacons {
            if let Some(user_state) = guard.users.get(&beacon.user).cloned() {
                let _ = guard.device_endpoints.apply(beacon, &user_state)?;
            }
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(count)
    }

    /// Signs and persists a fresh `DeviceEndpointBeaconV1` for the local device's current
    /// transport `EndpointId` and optional dialable address hints.
    pub async fn publish_local_endpoint_beacon(
        &self,
        addrs: Vec<String>,
    ) -> Result<DeviceEndpointBeaconV1, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let endpoint = self.net.local_endpoint_id();
        let beacon = {
            let guard = self.lock_inner()?;
            let dev = &guard.unlocked()?.local_device;
            let user_state = guard
                .users
                .get(&dev.user_id())
                .ok_or(KernelError::UnknownUser)?;
            let next_seq = guard
                .device_endpoints
                .beacon_for(dev.device_ref(), user_state)
                .map_or(0, |b| b.monotonic_seq.saturating_add(1));
            let signed = DeviceEndpointBeaconV1::sign(dev, endpoint, next_seq, addrs)?;
            let mut staged = guard.device_endpoints.clone();
            let _ = staged.apply(signed.clone(), user_state)?;
            signed
        };
        let ops = vec![KvWriteOp::Put {
            ns: NS_DEVICE_ENDPOINTS,
            key: device_endpoint_key(beacon.device_ref()),
            value: Bytes::from(beacon.to_canonical_bytes()),
        }];
        self.persist_batch_durable(ops).await?;
        let mut guard = self.lock_inner()?;
        if let Some(user_state) = guard.users.get(&beacon.user).cloned() {
            let _ = guard.device_endpoints.apply(beacon.clone(), &user_state)?;
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(beacon)
    }

    pub async fn apply_domain_control(
        &self,
        record: DomainControlRecordV1,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_controls_atomic_with_fabric_ops_mode(vec![record], Vec::new(), false)
            .await
    }

    /// Atomically stages and commits a same-domain sequence of `DomainControlRecordV1`s
    /// (such as multi-chunk `SealHistoryChunk` chains followed by the consuming seal record)
    /// in a single durable ACID KV batch so a crash or validation failure never advances the
    /// domain head partially.
    pub async fn apply_domain_controls_atomic(
        &self,
        records: Vec<DomainControlRecordV1>,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_controls_atomic_with_fabric_ops_mode(records, Vec::new(), false)
            .await
    }

    pub async fn apply_domain_control_with_fabric_ops(
        &self,
        record: DomainControlRecordV1,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_controls_atomic_with_fabric_ops_mode(vec![record], fabric_ops, false)
            .await
    }

    pub async fn apply_domain_control_with_fabric_ops_mode(
        &self,
        record: DomainControlRecordV1,
        fabric_ops: Vec<FabricKvOp>,
        replay_prefix: bool,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_controls_atomic_with_fabric_ops_mode(
            vec![record],
            fabric_ops,
            replay_prefix,
        )
        .await
    }

    pub async fn apply_domain_controls_atomic_with_fabric_ops_mode(
        &self,
        records: Vec<DomainControlRecordV1>,
        fabric_ops: Vec<FabricKvOp>,
        replay_prefix: bool,
    ) -> Result<DomainControlId, NodeError> {
        self.apply_domain_controls_atomic_with_crypto(records, None, &[], fabric_ops, replay_prefix)
            .await
    }

    /// Atomically stages and commits a same-domain sequence of `DomainControlRecordV1`s together
    /// with an optional `PhaseSecret` and optional sharded HPKE `KeyShardV1` payloads for the
    /// final control head (plus optional `FabricKvOp`s) inside ONE single ACID `commit_batch`
    /// transaction. Eliminates any crash window where a committed `phase_secret_commit` lacks its
    /// local `PhaseSecret` or key distribution shards.
    pub async fn apply_domain_controls_atomic_with_crypto(
        &self,
        records: Vec<DomainControlRecordV1>,
        phase_secret: Option<PhaseSecret>,
        key_shards: &[(KeyShardV1, KeyShardInclusionProofV1)],
        fabric_ops: Vec<FabricKvOp>,
        replay_prefix: bool,
    ) -> Result<DomainControlId, NodeError> {
        let Some(first) = records.first() else {
            return Err(KernelError::InvalidControlChain.into());
        };
        let domain_id = first.domain;
        let last_cid = records
            .last()
            .map(DomainControlRecordV1::control_id)
            .ok_or(KernelError::InvalidControlChain)?;
        let tagged: Vec<(DomainControlRecordV1, bool)> =
            records.into_iter().map(|r| (r, replay_prefix)).collect();
        let phase_secret_pair = phase_secret.map(|s| (last_cid, s));
        let key_shards_bundle = (!key_shards.is_empty()).then_some((last_cid, key_shards));
        let _ = self
            .apply_domain_controls_inner(
                domain_id,
                tagged,
                phase_secret_pair,
                key_shards_bundle,
                fabric_ops,
                true,
            )
            .await?;
        Ok(last_cid)
    }

    /// Best-effort batched intake of same-domain `DomainControlRecordV1`s (each paired with its
    /// certified `replay_prefix` flag), skipping invalid entries while committing all newly
    /// accepted controls and retroactive evictions in a single durable ACID KV batch.
    pub async fn apply_domain_controls_best_effort_batch(
        &self,
        domain_id: AccessDomainId,
        records: Vec<(DomainControlRecordV1, bool)>,
    ) -> Result<Vec<DomainControlId>, NodeError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        self.apply_domain_controls_inner(domain_id, records, None, None, Vec::new(), false)
            .await
    }

    async fn apply_domain_controls_inner(
        &self,
        domain_id: AccessDomainId,
        records: Vec<(DomainControlRecordV1, bool)>,
        phase_secret: Option<(DomainControlId, PhaseSecret)>,
        key_shards: Option<(DomainControlId, &[(KeyShardV1, KeyShardInclusionProofV1)])>,
        fabric_ops: Vec<FabricKvOp>,
        fail_fast: bool,
    ) -> Result<Vec<DomainControlId>, NodeError> {
        if fail_fast && records.iter().any(|(r, _)| r.domain != domain_id) {
            return Err(KernelError::InvalidControlChain.into());
        }
        // Zero-clone fast-path: if no auxiliary crypto/fabric ops are attached and every record
        // for `domain_id` is already admitted, avoid acquiring `write_sweep_gate` or cloning `DomainState`.
        if fabric_ops.is_empty() && phase_secret.is_none() && key_shards.is_none() {
            let guard = self.lock_inner()?;
            if let Some(existing) = guard.domains.get(&domain_id)
                && records
                    .iter()
                    .all(|(r, _)| r.domain != domain_id || existing.has_control(r.control_id()))
            {
                let ids = records
                    .iter()
                    .filter(|(r, _)| r.domain == domain_id)
                    .map(|(r, _)| r.control_id())
                    .collect();
                return Ok(ids);
            }
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let (
            new_records,
            applied_ids,
            staged_domain_opt,
            delta_opt,
            staged_children,
            store_id,
            master_key_opt,
            validated_phase_secret,
            stale_secret_pending,
        ) = {
            let guard = self.lock_inner()?;
            let mk_opt = guard.unlocked().ok().map(|u| u.master_key.clone());
            let mut staged_opt: Option<DomainState> = guard.domains.get(&domain_id).cloned();
            let mut new_records: Vec<(DomainControlId, DomainControlRecordV1)> = Vec::new();
            let mut applied_ids: Vec<DomainControlId> = Vec::new();
            let mut merged_invalidated: BTreeSet<DomainControlId> = BTreeSet::new();
            let mut merged_sealed: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> =
                BTreeMap::new();
            let mut last_delta: Option<ControlApplyDelta> = None;

            for (rec, replay_prefix) in records {
                if rec.domain != domain_id {
                    continue;
                }
                let cid = rec.control_id();
                if let Some(existing) = staged_opt.as_mut() {
                    if existing.has_control(cid) {
                        applied_ids.push(cid);
                        continue;
                    }
                    let parent = guard.parent_domain_of(existing);
                    match existing.apply_control_mode(
                        rec.clone(),
                        &guard.users,
                        parent,
                        replay_prefix,
                    ) {
                        Ok(delta) => {
                            merged_invalidated
                                .extend(delta.newly_invalidated_phases.iter().copied());
                            for (phase, set) in &delta.updated_sealed_phases {
                                merged_sealed.insert(*phase, std::sync::Arc::clone(set));
                            }
                            last_delta = Some(delta);
                            new_records.push((cid, rec));
                            applied_ids.push(cid);
                        }
                        Err(err) if fail_fast => return Err(err.into()),
                        Err(_) => {}
                    }
                } else {
                    let parent_id = match &rec.op {
                        DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                        _ => {
                            if fail_fast {
                                return Err(KernelError::UnknownDomain.into());
                            }
                            continue;
                        }
                    };
                    let parent = parent_id.and_then(|pid| guard.domains.get(&pid));
                    match DomainState::from_genesis_with_replay(
                        rec.clone(),
                        &guard.users,
                        parent,
                        replay_prefix,
                    ) {
                        Ok(state) => {
                            staged_opt = Some(state);
                            new_records.push((cid, rec));
                            applied_ids.push(cid);
                        }
                        Err(err) if fail_fast => return Err(err.into()),
                        Err(_) => {}
                    }
                }
            }

            if fail_fast && staged_opt.is_none() {
                return Err(KernelError::UnknownDomain.into());
            }

            let mut validated_secret: Option<(DomainControlId, PhaseSecret)> = None;
            let mut stale_pending: Vec<RecordId> = Vec::new();
            if let Some((phase, secret)) = phase_secret {
                let staged_dom = staged_opt.as_ref().ok_or(KernelError::UnknownDomain)?;
                if mk_opt.is_none() {
                    return Err(NodeError::Locked);
                }
                let existing = guard.resolve_phase_secret(domain_id, phase);
                let is_new = validate_phase_secret(staged_dom, phase, &secret, existing)?;
                let secret_commit = replica_kernel::derive_phase_secret_commit(domain_id, &secret);
                stale_pending = guard
                    .pending_deps
                    .iter()
                    .filter_map(|(&rid, dep)| {
                        let matches_phase = dep.policy_phase == phase
                            || staged_dom.effective_phase_secret_commit(dep.policy_phase)
                                == Some(secret_commit);
                        (dep.domain == domain_id && matches_phase && dep.missing_parents.is_empty())
                            .then_some(rid)
                    })
                    .collect();
                if is_new {
                    validated_secret = Some((phase, secret));
                }
            }

            let mut children = Vec::new();
            if let Some(ref staged_domain) = staged_opt
                && !new_records.is_empty()
            {
                for (&child_id, child_state) in &guard.domains {
                    if child_state.genesis().parent_domain() == Some(domain_id) {
                        let mut staged_child = child_state.clone();
                        let child_delta = staged_child.refresh_with_parent(Some(staged_domain));
                        children.push((child_id, staged_child, child_delta));
                    }
                }
            }
            let merged_delta = last_delta.map(|mut delta| {
                delta.newly_invalidated_phases = merged_invalidated.into_iter().collect();
                delta.updated_sealed_phases = merged_sealed;
                delta
            });
            (
                new_records,
                applied_ids,
                staged_opt,
                merged_delta,
                children,
                guard.store_id,
                mk_opt,
                validated_secret,
                stale_pending,
            )
        };

        let already_present = new_records.is_empty();
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        for (cid, record) in new_records {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_DOMAINS,
                key: domain_control_key(domain_id, record.depth, cid),
                value: Bytes::from(record.to_canonical_bytes()),
            });
        }
        if let Some((phase, ref secret)) = validated_phase_secret {
            let Some(master_key) = master_key_opt.as_ref() else {
                return Err(NodeError::Locked);
            };
            let mut nonce = [0u8; 24];
            self.env.fill_random(&mut nonce);
            let sealed_row =
                seal_phase_secret_row(master_key, &store_id, domain_id, phase, nonce, secret)?;
            kv_ops.push(KvWriteOp::Put {
                ns: NS_PHASE_SECRETS,
                key: phase_secret_key(domain_id, phase),
                value: sealed_row,
            });
        }
        for &rid in &stale_secret_pending {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_PENDING_DEPS,
                key: rid.as_bytes().to_vec(),
            });
        }
        let staged_shard_ranges: StagedKeyShardRanges = if let Some((phase, shards)) = key_shards {
            let mut ranges = Vec::with_capacity(shards.len());
            for (shard, proof) in shards {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_KEY_SHARDS,
                    key: key_shard_key(domain_id, phase, shard.shard_index()),
                    value: Bytes::from(encode_key_shard_bundle(shard, proof)),
                });
                ranges.push((shard.first_user(), shard.last_user(), shard.shard_index()));
            }
            ranges.sort_by_key(|(first, _, _)| *first);
            Some((phase, ranges))
        } else {
            None
        };

        // Track post-commit in-memory cache/pending updates for retroactive eviction across both
        // `domain_id` and any `ManagedChild` domains invalidated by parent refresh.
        let mut evicted_cache_heads: BTreeMap<
            (AccessDomainId, ObjectId),
            Option<CachedObjectHead>,
        > = BTreeMap::new();
        let mut evicted_record_keys: Vec<(AccessDomainId, ObjectId, RecordId)> = Vec::new();
        let mut cascade_rejected_pending: BTreeSet<RecordId> = BTreeSet::new();
        let mut preserved_witnesses: PreservedWitnessMap = BTreeMap::new();

        if let Some(delta) = &delta_opt
            && delta.requires_record_reconciliation()
        {
            let Some(master_key) = master_key_opt.as_ref() else {
                return Err(NodeError::Locked);
            };
            let mut domain_heads = BTreeMap::new();
            let mut domain_keys = Vec::new();
            self.plan_domain_control_eviction_ops(
                domain_id,
                delta,
                None,
                &store_id,
                master_key,
                &mut kv_ops,
                &mut domain_heads,
                &mut domain_keys,
                &mut cascade_rejected_pending,
                &mut preserved_witnesses,
            )
            .await?;
            for (oid, head_opt) in domain_heads {
                evicted_cache_heads.insert((domain_id, oid), head_opt);
            }
            for (oid, rid) in domain_keys {
                evicted_record_keys.push((domain_id, oid, rid));
            }
        }

        for (child_id, _, child_delta_opt) in &staged_children {
            if let Some(child_delta) = child_delta_opt
                && child_delta.requires_record_reconciliation()
            {
                let Some(master_key) = master_key_opt.as_ref() else {
                    return Err(NodeError::Locked);
                };
                let mut child_heads = BTreeMap::new();
                let mut child_keys = Vec::new();
                self.plan_domain_control_eviction_ops(
                    *child_id,
                    child_delta,
                    None,
                    &store_id,
                    master_key,
                    &mut kv_ops,
                    &mut child_heads,
                    &mut child_keys,
                    &mut cascade_rejected_pending,
                    &mut preserved_witnesses,
                )
                .await?;
                for (oid, head_opt) in child_heads {
                    evicted_cache_heads.insert((*child_id, oid), head_opt);
                }
                for (oid, rid) in child_keys {
                    evicted_record_keys.push((*child_id, oid, rid));
                }
            }
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let has_crypto_updates = validated_phase_secret.is_some()
            || !stale_secret_pending.is_empty()
            || staged_shard_ranges.is_some();
        if (!already_present && staged_domain_opt.is_some()) || has_crypto_updates {
            let mut guard = self.lock_inner()?;
            if !already_present && let Some(staged_domain) = staged_domain_opt {
                let prev_roots = guard
                    .domains
                    .get(&domain_id)
                    .map(|d| d.domain_roots().clone());
                let new_roots = staged_domain.domain_roots();
                if let Some(prev) = prev_roots {
                    if !prev.is_empty() && new_roots.is_empty() {
                        // Switching from explicit domain roots to implicit all-objects-rooted
                        // broadens reachability across the whole domain; invalidate cached mark.
                        guard.gc.invalidate_completed_mark();
                    } else {
                        let added_roots: Vec<(AccessDomainId, ObjectId)> = new_roots
                            .iter()
                            .filter(|oid| !prev.contains(*oid))
                            .map(|&oid| (domain_id, oid))
                            .collect();
                        guard.gc.record_write_barrier_objects(added_roots);
                    }
                } else {
                    guard.gc.record_write_barrier_objects(
                        new_roots.iter().map(|&oid| (domain_id, oid)),
                    );
                }
                guard.domains.insert(domain_id, staged_domain);
                for (child_id, staged_child, _) in staged_children {
                    guard.domains.insert(child_id, staged_child);
                }
                for ((w_dom, w_obj), edges) in preserved_witnesses {
                    let entry = guard
                        .sealed_witness_parents
                        .entry((w_dom, w_obj))
                        .or_default();
                    for (rid, parents) in edges {
                        entry.insert(rid, parents);
                    }
                }

                for rid in cascade_rejected_pending {
                    guard.clear_pending_dep(rid);
                }
                if let Ok(unlocked) = guard.unlocked_mut() {
                    for ((ev_dom, oid), head_opt) in evicted_cache_heads {
                        match head_opt {
                            Some(head) => unlocked.object_cache.insert((ev_dom, oid), head),
                            None => unlocked.object_cache.remove(&(ev_dom, oid)),
                        }
                    }
                    for (ev_dom, oid, rid) in evicted_record_keys {
                        unlocked.record_meta_cache.remove(&(ev_dom, oid, rid));
                    }
                }
                let _ = guard.gc.bump_generation();
            }
            if let Some((phase, secret)) = validated_phase_secret {
                guard.insert_phase_secret_indexed(domain_id, phase, secret);
            }
            for rid in stale_secret_pending {
                guard.clear_pending_dep(rid);
            }
            if let Some((phase, ranges)) = staged_shard_ranges
                && let Ok(unlocked) = guard.unlocked_mut()
            {
                unlocked.key_shard_ranges.insert((domain_id, phase), ranges);
            }
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }

        Ok(applied_ids)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "eviction planner stages atomic KV ops and exact in-memory cache deltas"
    )]
    async fn plan_domain_control_eviction_ops(
        &self,
        domain_id: AccessDomainId,
        delta: &ControlApplyDelta,
        restrict_objects: Option<&BTreeSet<ObjectId>>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        kv_ops: &mut Vec<KvWriteOp>,
        evicted_cache_heads: &mut BTreeMap<ObjectId, Option<CachedObjectHead>>,
        evicted_record_keys: &mut Vec<(ObjectId, RecordId)>,
        cascade_rejected_pending: &mut BTreeSet<RecordId>,
        preserved_witnesses: &mut PreservedWitnessMap,
    ) -> Result<(), NodeError> {
        let invalidated: BTreeSet<DomainControlId> =
            delta.newly_invalidated_phases.iter().copied().collect();

        // 1. Discover ONLY objects touched by invalidated or newly sealed phases via `NS_PHASE_RECORDS`.
        let affected_objects: BTreeSet<ObjectId> = if let Some(subset) = restrict_objects {
            subset.clone()
        } else {
            let mut found = BTreeSet::new();
            for &phase in invalidated.iter().chain(delta.updated_sealed_phases.keys()) {
                let rows = Self::scan_prefix_all(
                    &self.store,
                    NS_PHASE_RECORDS,
                    phase_record_prefix(domain_id, phase),
                )
                .await?;
                for (k, _) in rows {
                    let (d, p, oid, _rid) = parse_phase_record_key(&k)?;
                    if d == domain_id && p == phase {
                        found.insert(oid);
                    }
                }
            }
            found
        };

        // 2. For each affected object, load verified head + records and invoke pure `plan_object_eviction`.
        let mut blob_deltas: BTreeMap<BlobChunkId, i64> = BTreeMap::new();
        let mut tree_roots_by_chunk: BTreeMap<(AccessDomainId, BlobChunkId), ManifestBranchRef> =
            BTreeMap::new();
        let mut all_evicted_rids: BTreeSet<RecordId> = BTreeSet::new();
        let mut loaded_obj_parents: BTreeMap<ObjectId, BTreeMap<RecordId, Vec<RecordId>>> =
            BTreeMap::new();

        for obj_id in affected_objects {
            let Some(head) = self.load_object_head_cached(domain_id, obj_id).await? else {
                continue;
            };
            let raw_rows = Self::scan_prefix_all(
                &self.store,
                NS_RECORDS,
                record_object_prefix(domain_id, obj_id),
            )
            .await?;
            let mut all_metas: BTreeMap<RecordId, RecordMetaV1> = BTreeMap::new();
            for (k, raw) in raw_rows {
                if k.len() != 96 {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "corrupt record key length".into(),
                    )));
                }
                let mut rid_bytes = [0u8; 32];
                rid_bytes.copy_from_slice(&k[64..96]);
                let rid = RecordId::from_bytes(rid_bytes);
                let row =
                    StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                row.verify_authenticated(master_key, store_id, domain_id, obj_id, rid)?;
                all_metas.insert(rid, row.meta);
            }
            loaded_obj_parents.insert(
                obj_id,
                all_metas
                    .iter()
                    .map(|(&rid, m)| (rid, m.parents.as_slice().to_vec()))
                    .collect(),
            );

            let witness_map: BTreeMap<RecordId, Vec<RecordId>> = {
                let guard = self.lock_inner()?;
                guard
                    .sealed_witness_parents
                    .get(&(domain_id, obj_id))
                    .cloned()
                    .unwrap_or_default()
            };

            let Some(evict) = plan_object_eviction(
                &head,
                &all_metas,
                &witness_map,
                &invalidated,
                &delta.updated_sealed_phases,
            ) else {
                continue;
            };

            let mut needed_witnesses = BTreeSet::new();
            for seal in delta.updated_sealed_phases.values() {
                if seal.object_has_frontier(obj_id) {
                    let mut stack: Vec<RecordId> =
                        seal.frontier_tips_for_object(obj_id).into_iter().collect();
                    while let Some(cur) = stack.pop() {
                        if !needed_witnesses.insert(cur) {
                            continue;
                        }
                        if let Some(meta) = all_metas.get(&cur) {
                            for &p in meta.parents.iter() {
                                if !needed_witnesses.contains(&p) {
                                    stack.push(p);
                                }
                            }
                        } else if let Some(parents) = witness_map.get(&cur) {
                            for &p in parents {
                                if !needed_witnesses.contains(&p) {
                                    stack.push(p);
                                }
                            }
                        }
                    }
                }
            }
            let obj_preserved: Vec<(RecordId, Vec<RecordId>)> = evict
                .evicted_record_ids
                .iter()
                .filter(|rid| needed_witnesses.contains(rid))
                .filter_map(|rid| {
                    all_metas
                        .get(rid)
                        .map(|m| (*rid, m.parents.as_slice().to_vec()))
                })
                .collect();
            if !obj_preserved.is_empty() {
                preserved_witnesses
                    .entry((domain_id, obj_id))
                    .or_default()
                    .extend(obj_preserved);
            }

            for root in head.live_manifest_roots() {
                tree_roots_by_chunk
                    .entry((domain_id, root.chunk_id()))
                    .or_insert(root);
            }
            for (&cid, &d) in &evict.blob_refcount_deltas {
                let entry = blob_deltas.entry(cid).or_insert(0);
                *entry = entry.saturating_add(d);
            }

            for &rid in &evict.evicted_record_ids {
                all_evicted_rids.insert(rid);
                evicted_record_keys.push((obj_id, rid));
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_RECORDS,
                    key: record_row_key(domain_id, obj_id, rid),
                });
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_RECORD_INDEX,
                    key: record_index_key(domain_id, rid),
                });
                if let Some(meta) = all_metas.get(&rid) {
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_PHASE_RECORDS,
                        key: phase_record_key(domain_id, meta.policy_phase, obj_id, rid),
                    });
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_RECORD_SCOPE_INDEX,
                        key: record_scope_index_key(
                            domain_id,
                            obj_id,
                            meta.scope,
                            meta.causal_height,
                            rid,
                        ),
                    });
                }
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_REJECTED_RECORDS,
                    key: rid.as_bytes().to_vec(),
                    value: Bytes::from_static(&[1]),
                });
            }

            let mut old_subkey_origins: BTreeMap<SubkeyId, (u64, RecordId)> = BTreeMap::new();
            let mut new_subkey_origins: BTreeMap<SubkeyId, (u64, RecordId)> = BTreeMap::new();
            for (&rid, meta) in &all_metas {
                if let RefScope::Subkey(sid) = meta.scope {
                    let origin = (meta.causal_height, rid);
                    old_subkey_origins
                        .entry(sid)
                        .and_modify(|cur| {
                            if origin < *cur {
                                *cur = origin;
                            }
                        })
                        .or_insert(origin);
                    if !evict.evicted_record_ids.contains(&rid) {
                        new_subkey_origins
                            .entry(sid)
                            .and_modify(|cur| {
                                if origin < *cur {
                                    *cur = origin;
                                }
                            })
                            .or_insert(origin);
                    }
                }
            }
            for (sid, old_origin) in &old_subkey_origins {
                if new_subkey_origins.get(sid) != Some(old_origin) {
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_SCOPE_ORIGIN_INDEX,
                        key: scope_origin_index_key(domain_id, obj_id, old_origin.0, old_origin.1),
                    });
                    if let Some(&(new_h, new_rid)) = new_subkey_origins.get(sid) {
                        kv_ops.push(KvWriteOp::Put {
                            ns: NS_SCOPE_ORIGIN_INDEX,
                            key: scope_origin_index_key(domain_id, obj_id, new_h, new_rid),
                            value: encode_scope_origin_value(
                                master_key, store_id, domain_id, obj_id, new_h, new_rid, *sid,
                            ),
                        });
                    }
                }
            }

            match evict.updated_head {
                Some(new_head) => {
                    for root in new_head.live_manifest_roots() {
                        tree_roots_by_chunk
                            .entry((domain_id, root.chunk_id()))
                            .or_insert(root);
                    }
                    let new_core = new_head.core();
                    let mut nonce = [0u8; 24];
                    self.env.fill_random(&mut nonce);
                    let sealed = seal_object_head_row(master_key, store_id, nonce, &new_core)?;
                    kv_ops.push(KvWriteOp::Put {
                        ns: NS_OBJECTS,
                        key: object_head_key(domain_id, obj_id),
                        value: sealed,
                    });
                    // Diff NS_OBJECT_GENESIS
                    for &old_g in &head.genesis_record_ids {
                        if !new_head.genesis_record_ids.contains(&old_g) {
                            kv_ops.push(KvWriteOp::Delete {
                                ns: NS_OBJECT_GENESIS,
                                key: record_row_key(domain_id, obj_id, old_g),
                            });
                        }
                    }
                    for &new_g in &new_head.genesis_record_ids {
                        if !head.genesis_record_ids.contains(&new_g) {
                            kv_ops.push(KvWriteOp::Put {
                                ns: NS_OBJECT_GENESIS,
                                key: record_row_key(domain_id, obj_id, new_g),
                                value: compute_object_genesis_mac(
                                    master_key, store_id, domain_id, obj_id, new_g,
                                ),
                            });
                        }
                    }
                    // Diff NS_OBJECT_TIPS
                    for &old_t in &head.tips {
                        if !new_head.tips.contains(&old_t) {
                            kv_ops.push(KvWriteOp::Delete {
                                ns: NS_OBJECT_TIPS,
                                key: record_row_key(domain_id, obj_id, old_t),
                            });
                        }
                    }
                    for &new_t in &new_head.tips {
                        if !head.tips.contains(&new_t) {
                            kv_ops.push(KvWriteOp::Put {
                                ns: NS_OBJECT_TIPS,
                                key: record_row_key(domain_id, obj_id, new_t),
                                value: compute_object_tip_mac(
                                    master_key, store_id, domain_id, obj_id, new_t,
                                ),
                            });
                        }
                    }
                    // Diff NS_OBJECT_ACTIVE_REFS
                    for &(scope, rid) in head.active_refs.keys() {
                        if !new_head.active_refs.contains_key(&(scope, rid)) {
                            kv_ops.push(KvWriteOp::Delete {
                                ns: NS_OBJECT_ACTIVE_REFS,
                                key: object_active_ref_key(domain_id, obj_id, scope, rid),
                            });
                        }
                    }
                    for (&(scope, rid), refs) in &new_head.active_refs {
                        if head.active_refs.get(&(scope, rid)) != Some(refs) {
                            let mut r_nonce = [0u8; 24];
                            self.env.fill_random(&mut r_nonce);
                            let sealed_refs = seal_active_refs_row(
                                master_key, store_id, domain_id, obj_id, scope, rid, r_nonce, refs,
                            )?;
                            kv_ops.push(KvWriteOp::Put {
                                ns: NS_OBJECT_ACTIVE_REFS,
                                key: object_active_ref_key(domain_id, obj_id, scope, rid),
                                value: sealed_refs,
                            });
                        }
                    }
                    let small_tips = (new_head.tips.len() <= MAX_CACHED_TIPS_PER_OBJECT)
                        .then_some(new_head.tips);
                    evicted_cache_heads.insert(
                        obj_id,
                        Some(CachedObjectHead {
                            core: new_core,
                            small_tips,
                        }),
                    );
                }
                None => {
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_OBJECTS,
                        key: object_head_key(domain_id, obj_id),
                    });
                    for &old_g in &head.genesis_record_ids {
                        kv_ops.push(KvWriteOp::Delete {
                            ns: NS_OBJECT_GENESIS,
                            key: record_row_key(domain_id, obj_id, old_g),
                        });
                    }
                    for &old_t in &head.tips {
                        kv_ops.push(KvWriteOp::Delete {
                            ns: NS_OBJECT_TIPS,
                            key: record_row_key(domain_id, obj_id, old_t),
                        });
                    }
                    for &(scope, rid) in head.active_refs.keys() {
                        kv_ops.push(KvWriteOp::Delete {
                            ns: NS_OBJECT_ACTIVE_REFS,
                            key: object_active_ref_key(domain_id, obj_id, scope, rid),
                        });
                    }
                    evicted_cache_heads.insert(obj_id, None);
                }
            }
        }

        // 3. Reject pending records in invalidated/sealed phases + transitive waiting descendants.
        //    For any sealed phase that still has pending dependencies, resolve whether ALL objects
        //    in the seal's frontier are locally complete; if so, any pending record not in the
        //    resulting `⋃ past(F_i[o])` is provably `Excluded` and immediately rejected.
        let pending_sealed_phases: BTreeSet<DomainControlId> = {
            let guard = self.lock_inner()?;
            guard
                .pending_deps
                .values()
                .filter(|dep| {
                    dep.domain == domain_id
                        && delta.updated_sealed_phases.contains_key(&dep.policy_phase)
                })
                .map(|dep| dep.policy_phase)
                .collect()
        };
        let mut complete_seal_allowed: BTreeMap<DomainControlId, BTreeSet<RecordId>> =
            BTreeMap::new();
        for phase in pending_sealed_phases {
            let Some(seal) = delta.updated_sealed_phases.get(&phase) else {
                continue;
            };
            if seal.is_empty() {
                complete_seal_allowed.insert(phase, BTreeSet::new());
                continue;
            }
            let seal_objects: BTreeSet<ObjectId> = seal
                .clauses()
                .first()
                .map(|c| c.keys().copied().collect())
                .unwrap_or_default();
            let mut all_complete = true;
            let mut allowed_union = BTreeSet::new();
            for obj_id in seal_objects {
                if let std::collections::btree_map::Entry::Vacant(e) =
                    loaded_obj_parents.entry(obj_id)
                {
                    let raw_rows = Self::scan_prefix_all(
                        &self.store,
                        NS_RECORDS,
                        record_object_prefix(domain_id, obj_id),
                    )
                    .await?;
                    let mut pmap = BTreeMap::new();
                    for (k, raw) in raw_rows {
                        if k.len() != 96 {
                            return Err(NodeError::Hal(HalError::Corrupt(
                                "corrupt record key length".into(),
                            )));
                        }
                        let mut rid_bytes = [0u8; 32];
                        rid_bytes.copy_from_slice(&k[64..96]);
                        let rid = RecordId::from_bytes(rid_bytes);
                        let row = StoredRecordRowV1::from_canonical_bytes(&raw)
                            .map_err(KernelError::from)?;
                        row.verify_authenticated(master_key, store_id, domain_id, obj_id, rid)?;
                        pmap.insert(rid, row.meta.parents.as_slice().to_vec());
                    }
                    e.insert(pmap);
                }
                let pmap = &loaded_obj_parents[&obj_id];
                let guard = self.lock_inner()?;
                let witness_map = guard.sealed_witness_parents.get(&(domain_id, obj_id));
                let eval = seal.evaluate_object(obj_id, |rid| {
                    pmap.get(&rid)
                        .or_else(|| witness_map.and_then(|w| w.get(&rid)))
                        .map(Vec::as_slice)
                });
                if !eval.complete {
                    all_complete = false;
                    break;
                }
                allowed_union.extend(eval.included);
            }
            if all_complete {
                complete_seal_allowed.insert(phase, allowed_union);
            }
        }
        {
            let guard = self.lock_inner()?;
            let mut queue: Vec<RecordId> = all_evicted_rids.iter().copied().collect();
            for (&rid, dep) in &guard.pending_deps {
                if dep.domain != domain_id {
                    continue;
                }
                let bad = invalidated.contains(&dep.policy_phase)
                    || complete_seal_allowed
                        .get(&dep.policy_phase)
                        .is_some_and(|allowed| !allowed.contains(&rid));
                if bad && cascade_rejected_pending.insert(rid) {
                    queue.push(rid);
                }
            }
            while let Some(cur) = queue.pop() {
                if let Some(waiters) = guard.waiting_children_by_parent.get(&cur) {
                    for &child in waiters {
                        if cascade_rejected_pending.insert(child) {
                            queue.push(child);
                        }
                    }
                }
            }
        }
        for &rid in cascade_rejected_pending.iter() {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_PENDING_DEPS,
                key: rid.as_bytes().to_vec(),
            });
            kv_ops.push(KvWriteOp::Put {
                ns: NS_REJECTED_RECORDS,
                key: rid.as_bytes().to_vec(),
                value: Bytes::from_static(&[1]),
            });
        }

        // 4. Materialize `NS_BLOB_REFCOUNTS` + Merkle tree ownership index updates for all non-zero eviction deltas.
        blob_deltas.retain(|_, v| *v != 0);
        if !blob_deltas.is_empty() {
            let mut map = BTreeMap::new();
            for (cid, d) in blob_deltas {
                map.insert((domain_id, cid), d);
            }
            self.append_blob_refcount_and_tree_kv_ops(
                &map,
                &tree_roots_by_chunk,
                store_id,
                master_key,
                kv_ops,
            )
            .await?;
        }

        // 5. Subtract all evicted records from the persisted incremental range-fingerprint index.
        if !evicted_record_keys.is_empty() {
            let removed: Vec<(AccessDomainId, ObjectId, RecordId)> = evicted_record_keys
                .iter()
                .map(|&(oid, rid)| (domain_id, oid, rid))
                .collect();
            self.append_reconcile_index_delta_ops(&[], &removed, kv_ops)
                .await?;
        }

        Ok(())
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

        let (is_new, store_id, master_key, stale_empty_pending) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked()?.master_key.clone();
            let dom = guard
                .domains
                .get(&domain)
                .ok_or(KernelError::UnknownDomain)?;
            let existing = guard.resolve_phase_secret(domain, phase);
            let is_new = validate_phase_secret(dom, phase, &secret, existing)?;
            let secret_commit = replica_kernel::derive_phase_secret_commit(domain, &secret);
            // Any pending dependency waiting solely on this phase secret (`missing_parents` empty)
            // is unblocked once the secret is persisted; clear stale tombstones atomically so an
            // un-replayed or malformed ciphertext can never permanently paralyze GC.
            let stale_pending: Vec<RecordId> = guard
                .pending_deps
                .iter()
                .filter_map(|(&rid, dep)| {
                    let matches_phase = dep.policy_phase == phase
                        || dom.effective_phase_secret_commit(dep.policy_phase)
                            == Some(secret_commit);
                    (dep.domain == domain && matches_phase && dep.missing_parents.is_empty())
                        .then_some(rid)
                })
                .collect();
            (is_new, guard.store_id, mk, stale_pending)
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        if is_new {
            let mut nonce = [0u8; 24];
            self.env.fill_random(&mut nonce);
            let sealed_row =
                seal_phase_secret_row(&master_key, &store_id, domain, phase, nonce, &secret)?;
            kv_ops.push(KvWriteOp::Put {
                ns: NS_PHASE_SECRETS,
                key: phase_secret_key(domain, phase),
                value: sealed_row,
            });
        }
        for &rid in &stale_empty_pending {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_PENDING_DEPS,
                key: rid.as_bytes().to_vec(),
            });
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        if is_new || !stale_empty_pending.is_empty() {
            let mut guard = self.lock_inner()?;
            if is_new {
                guard.insert_phase_secret_indexed(domain, phase, secret);
            }
            for rid in stale_empty_pending {
                guard.clear_pending_dep(rid);
            }
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(())
    }

    // ==================== Read-Only Control Dry-Run Previews ====================

    pub fn certified_replay_prefix_ids(
        &self,
        records: &[DomainControlRecordV1],
    ) -> Result<BTreeSet<DomainControlId>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(certified_replay_prefix_ids(&guard.users, records))
    }

    /// Pure read-only dry-run applying `controls` against a minimal cloned slice of control
    /// chains without mutating `LocalNode` or `RawStorePort`, returning `user`'s resulting
    /// effective role.
    pub fn preview_domain_controls_effective_role(
        &self,
        domain: AccessDomainId,
        controls: &[DomainControlRecordV1],
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let (users, mut domains) =
            self.clone_minimal_control_preview_slice(domain, None, &[user], &[], controls)?;
        let certified = certified_replay_prefix_ids(&users, controls);
        for dc in controls {
            let replay = certified.contains(&dc.control_id());
            apply_staged_domain_control(&users, &mut domains, dc.clone(), replay)?;
        }
        let Some(dom) = domains.get(&domain) else {
            return Ok(None);
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| domains.get(&pid));
        Ok(dom.effective_role(user, parent))
    }

    /// Pure read-only dry-run verifying an invitation admission response BEFORE mutating local state.
    pub fn preview_invitation_admission(
        &self,
        domain: AccessDomainId,
        expected_grant: &JoinGrantSpec,
        claimer: UserId,
        member_user_controls: &[UserControlRecordV1],
        domain_controls: &[DomainControlRecordV1],
    ) -> Result<BTreeSet<DomainControlId>, NodeError> {
        let mut extra_users = vec![claimer, expected_grant.issuer.user];
        if let GrantAudience::Targeted(target_user) = expected_grant.audience {
            extra_users.push(target_user);
        }
        let (mut users, mut domains) = self.clone_minimal_control_preview_slice(
            domain,
            None,
            &extra_users,
            member_user_controls,
            domain_controls,
        )?;
        for uc in member_user_controls {
            let _res = users.entry(uc.user).or_default().apply(uc.clone());
        }
        let certified = certified_replay_prefix_ids(&users, domain_controls);
        for dc in domain_controls {
            let replay = certified.contains(&dc.control_id());
            apply_staged_domain_control(&users, &mut domains, dc.clone(), replay)?;
        }
        let dom = domains
            .get(&domain)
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
            .and_then(|pid| domains.get(&pid));
        if dom.effective_role(claimer, parent).is_none() {
            return Err(NodeError::Kernel(KernelError::Unauthorized));
        }
        Ok(certified)
    }

    #[expect(
        clippy::type_complexity,
        reason = "returns isolated preview slices of UserControlState and DomainState"
    )]
    fn clone_minimal_control_preview_slice(
        &self,
        domain: AccessDomainId,
        explicit_parent: Option<AccessDomainId>,
        extra_users: &[UserId],
        candidate_user_controls: &[UserControlRecordV1],
        candidate_domain_controls: &[DomainControlRecordV1],
    ) -> Result<
        (
            BTreeMap<UserId, replica_kernel::UserControlState>,
            BTreeMap<AccessDomainId, DomainState>,
        ),
        NodeError,
    > {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let mut target_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        target_domains.insert(domain);
        if let Some(pid) = explicit_parent {
            target_domains.insert(pid);
        }
        if let Some(d) = guard.domains.get(&domain)
            && let Some(pid) = d.genesis().parent_domain()
        {
            target_domains.insert(pid);
        }
        for dc in candidate_domain_controls {
            target_domains.insert(dc.domain);
            if let DomainControlOp::Genesis { spec, .. } = &dc.op
                && let Some(pid) = spec.parent_domain()
            {
                target_domains.insert(pid);
            }
            if let Some(d) = guard.domains.get(&dc.domain)
                && let Some(pid) = d.genesis().parent_domain()
            {
                target_domains.insert(pid);
            }
        }

        let mut staged_domains: BTreeMap<AccessDomainId, DomainState> = BTreeMap::new();
        let mut needed_users: BTreeSet<UserId> = extra_users.iter().copied().collect();
        for dom_id in target_domains {
            if let Some(d) = guard.domains.get(&dom_id) {
                needed_users.insert(d.genesis().founder);
                needed_users.insert(d.current_owner());
                staged_domains.insert(dom_id, d.clone());
            }
        }
        for uc in candidate_user_controls {
            needed_users.insert(uc.user);
        }
        for dc in candidate_domain_controls {
            needed_users.insert(dc.author.user);
            if let Some(replica_kernel::KeyDistributionPayloadV1::Inline { shard, .. }) =
                dc.key_distribution()
            {
                for entry in shard.entries() {
                    needed_users.insert(entry.recipient.user);
                }
            }
            match &dc.op {
                DomainControlOp::Genesis {
                    spec,
                    initial_members,
                } => {
                    needed_users.insert(spec.founder);
                    needed_users.extend(initial_members.keys().copied());
                }
                DomainControlOp::SetMemberRole { user, .. }
                | DomainControlOp::RemoveMember { user }
                | DomainControlOp::SetGroupMember { user, .. }
                | DomainControlOp::AdmitByGrant { user, .. } => {
                    needed_users.insert(*user);
                }
                DomainControlOp::TransferOwnership { new_owner } => {
                    needed_users.insert(*new_owner);
                }
                DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                    needed_users.insert(recipient.user);
                }
                DomainControlOp::IssueJoinGrant { grant } => {
                    needed_users.insert(grant.issuer.user);
                    if let GrantAudience::Targeted(u) = grant.audience {
                        needed_users.insert(u);
                    }
                }
                _ => {}
            }
        }
        let mut staged_users: BTreeMap<UserId, replica_kernel::UserControlState> = BTreeMap::new();
        for u in needed_users {
            if let Some(st) = guard.users.get(&u) {
                staged_users.insert(u, st.clone());
            }
        }
        Ok((staged_users, staged_domains))
    }

    /// Pure read-only dry-run staging candidate controls to filter which `UserId`s are referenced
    /// by cryptographically accepted domain controls.
    pub fn preview_accepted_control_sync_users(
        &self,
        domain: AccessDomainId,
        parent_domain: Option<AccessDomainId>,
        candidate_user_controls: &[UserControlRecordV1],
        candidate_domain_controls: &[DomainControlRecordV1],
    ) -> Result<(BTreeSet<UserId>, BTreeSet<DomainControlId>), NodeError> {
        // Clone only the target domain, its optional parent domain, and the bounded set of users
        // referenced by those domains' headers or the current sync page (avoids O(M^2) whole-node clones).
        let (mut users, mut domains) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let mut staged_domains: BTreeMap<AccessDomainId, DomainState> = BTreeMap::new();
            let mut needed_users: BTreeSet<UserId> = BTreeSet::new();
            for dom_id in std::iter::once(domain).chain(parent_domain) {
                if let Some(d) = guard.domains.get(&dom_id) {
                    needed_users.insert(d.genesis().founder);
                    needed_users.insert(d.current_owner());
                    staged_domains.insert(dom_id, d.clone());
                }
            }
            for uc in candidate_user_controls {
                needed_users.insert(uc.user);
            }
            for dc in candidate_domain_controls {
                if dc.domain != domain && Some(dc.domain) != parent_domain {
                    continue;
                }
                needed_users.insert(dc.author.user);
                if let Some(replica_kernel::KeyDistributionPayloadV1::Inline { shard, .. }) =
                    dc.key_distribution()
                {
                    for entry in shard.entries() {
                        needed_users.insert(entry.recipient.user);
                    }
                }
                match &dc.op {
                    DomainControlOp::Genesis {
                        spec,
                        initial_members,
                    } => {
                        needed_users.insert(spec.founder);
                        needed_users.extend(initial_members.keys().copied());
                    }
                    DomainControlOp::SetMemberRole { user, .. }
                    | DomainControlOp::RemoveMember { user }
                    | DomainControlOp::SetGroupMember { user, .. }
                    | DomainControlOp::AdmitByGrant { user, .. } => {
                        needed_users.insert(*user);
                    }
                    DomainControlOp::TransferOwnership { new_owner } => {
                        needed_users.insert(*new_owner);
                    }
                    DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                        needed_users.insert(recipient.user);
                    }
                    _ => {}
                }
            }
            let mut staged_users: BTreeMap<UserId, replica_kernel::UserControlState> =
                BTreeMap::new();
            for u in needed_users {
                if let Some(st) = guard.users.get(&u) {
                    staged_users.insert(u, st.clone());
                }
            }
            (staged_users, staged_domains)
        };
        for uc in candidate_user_controls {
            let _res = users.entry(uc.user).or_default().apply(uc.clone());
        }
        let certified = certified_replay_prefix_ids(&users, candidate_domain_controls);
        let mut accepted_users = BTreeSet::new();
        for dc in candidate_domain_controls {
            if dc.domain != domain && Some(dc.domain) != parent_domain {
                continue;
            }
            let cid = dc.control_id();
            let already_present = domains
                .get(&dc.domain)
                .is_some_and(|existing| existing.has_control(cid));
            let replay = certified.contains(&cid);
            if apply_staged_domain_control(&users, &mut domains, dc.clone(), replay).is_ok()
                && !already_present
            {
                accepted_users.insert(dc.author.user);
                match &dc.op {
                    DomainControlOp::Genesis {
                        spec,
                        initial_members,
                    } => {
                        accepted_users.insert(spec.founder);
                        for &u in initial_members.keys() {
                            accepted_users.insert(u);
                        }
                    }
                    DomainControlOp::SetMemberRole { user, .. }
                    | DomainControlOp::RemoveMember { user }
                    | DomainControlOp::SetGroupMember { user, .. }
                    | DomainControlOp::AdmitByGrant { user, .. } => {
                        accepted_users.insert(*user);
                    }
                    DomainControlOp::TransferOwnership { new_owner } => {
                        accepted_users.insert(*new_owner);
                    }
                    DomainControlOp::GrantPhaseAccess { recipient, .. } => {
                        accepted_users.insert(recipient.user);
                    }
                    _ => {}
                }
            }
        }
        Ok((accepted_users, certified))
    }

    // ==================== Atomic Group Commit Record Admission ====================

    /// Concurrent callers automatically coalesce into a single Group Commit transaction under
    /// `write_sweep_gate` with zero artificial delay when uncontended.
    pub async fn admit_record_with_fabric_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        fabric_ops_on_admit: Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let (outcome, _) = self
            .admit_record_with_fabric_ops_and_refs(record, origin, fabric_ops_on_admit)
            .await?;
        Ok(outcome)
    }

    /// Admits a single record with optional atomic `FabricKvOp`s via group commit, returning
    /// both the [`AcceptOutcome`] and (when admitted) its already-verified `retained_refs`
    /// without a redundant disk read or second AEAD decryption.
    pub async fn admit_record_with_fabric_ops_and_refs(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        fabric_ops_on_admit: Vec<FabricKvOp>,
    ) -> Result<(AcceptOutcome, Option<Vec<RetentionRef>>), NodeError> {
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
                let mut entries = Vec::with_capacity(drained.len());
                let mut replies = Vec::with_capacity(drained.len());
                for item in drained {
                    entries.push(PreparedAdmitEntry {
                        record: item.record,
                        origin: item.origin,
                        fabric_ops_on_admit: item.fabric_ops_on_admit,
                    });
                    replies.push(item.reply);
                }
                let batch_res = self
                    .admit_entries_locked_with_refs(entries, Vec::new())
                    .await;
                match batch_res {
                    Ok(outcomes) => {
                        for (reply, outcome) in replies.into_iter().zip(outcomes) {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "caller future may have been cancelled while waiting for group commit"
                            )]
                            let _ = reply.send(Ok(outcome));
                        }
                    }
                    Err(err) => {
                        for reply in replies {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "caller future may have been cancelled while waiting for group commit"
                            )]
                            let _ = reply.send(Err(err.clone()));
                        }
                    }
                }
            }
            drop(gate);
        }
    }

    /// Explicit Group Commit batch admission: validates and commits all `records` in ONE atomic
    /// `commit_batch` + `flush_durable` transaction directly to normalized KV rows.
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
        let entries = records
            .into_iter()
            .map(|record| PreparedAdmitEntry {
                record,
                origin,
                fabric_ops_on_admit: Vec::new(),
            })
            .collect();
        self.admit_entries_locked(entries, fabric_ops).await
    }

    /// Generalized single ACID Persist-Before-Commit admission allowing callers to bind
    /// outcome-dependent `FabricKvOp`s to any `AcceptOutcome` inside the exact same transaction.
    pub async fn admit_record_with_outcome_ops(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        ops_for_outcome: impl FnOnce(&AcceptOutcome) -> Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        self.admit_single_with_outcome_ops_locked(record, origin, ops_for_outcome)
            .await
    }

    /// Authenticates and harvests backward `(RecordId -> parents)` witness edges from `candidates`
    /// for any object referenced by an active `PhaseFrontierSeal`, returning the number of newly
    /// learned witness edges (and reconciling any object whose sealed frontier just completed).
    pub async fn harvest_sealed_witnesses(
        &self,
        candidates: &[SignedRecordV1],
    ) -> Result<usize, NodeError> {
        if candidates.is_empty() {
            return Ok(0);
        }
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };
        let refs: Vec<&SignedRecordV1> = candidates.iter().collect();
        let (count, touched) = self
            .harvest_sealed_witnesses_locked(&refs, &store_id, &master_key)
            .await?;
        if !touched.is_empty() {
            self.reconcile_sealed_objects_locked(&touched, &store_id, &master_key)
                .await?;
        }
        Ok(count)
    }

    async fn harvest_sealed_witnesses_locked(
        &self,
        candidates: &[&SignedRecordV1],
        store_id: &[u8; 32],
        master_key: &[u8; 32],
    ) -> Result<(usize, BTreeSet<(AccessDomainId, ObjectId)>), NodeError> {
        if candidates.is_empty() {
            return Ok((0, BTreeSet::new()));
        }
        let mut by_dom_obj: BTreeMap<(AccessDomainId, ObjectId), Vec<&SignedRecordV1>> =
            BTreeMap::new();
        for &rec in candidates {
            by_dom_obj
                .entry((rec.context.domain, rec.context.object))
                .or_default()
                .push(rec);
        }
        let active_seals_by_obj: Vec<ActiveObjectSeals<'_>> = {
            let guard = self.lock_inner()?;
            let mut work = Vec::new();
            for ((dom_id, obj_id), recs) in by_dom_obj {
                let Some(dom) = guard.domains.get(&dom_id) else {
                    continue;
                };
                if dom.sealed_phases().is_empty() {
                    continue;
                }
                let matching: Vec<Arc<PhaseFrontierSeal>> = dom
                    .sealed_phases()
                    .values()
                    .filter(|s| s.object_has_frontier(obj_id))
                    .cloned()
                    .collect();
                if !matching.is_empty() {
                    work.push((dom_id, obj_id, matching, recs));
                }
            }
            work
        };
        if active_seals_by_obj.is_empty() {
            return Ok((0, BTreeSet::new()));
        }

        let mut total_harvested = 0usize;
        let mut touched_objects = BTreeSet::new();
        for (dom_id, obj_id, seals, recs) in active_seals_by_obj {
            let raw_rows = Self::scan_prefix_all(
                &self.store,
                NS_RECORDS,
                record_object_prefix(dom_id, obj_id),
            )
            .await?;
            let mut admitted_parents: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
            for (k, raw) in raw_rows {
                if k.len() != 96 {
                    return Err(NodeError::Hal(HalError::Corrupt(
                        "corrupt record key length".into(),
                    )));
                }
                let mut rid_bytes = [0u8; 32];
                rid_bytes.copy_from_slice(&k[64..96]);
                let rid = RecordId::from_bytes(rid_bytes);
                let row =
                    StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                row.verify_authenticated(master_key, store_id, dom_id, obj_id, rid)?;
                admitted_parents.insert(rid, row.meta.parents.as_slice().to_vec());
            }

            let mut guard = self.lock_inner()?;
            let entry = guard
                .sealed_witness_parents
                .entry((dom_id, obj_id))
                .or_default();
            let mut obj_harvested = 0usize;
            for seal in &seals {
                obj_harvested = obj_harvested.saturating_add(harvest_sealed_frontier_witnesses(
                    seal,
                    obj_id,
                    &admitted_parents,
                    &recs,
                    entry,
                ));
            }
            if entry.is_empty() {
                guard.sealed_witness_parents.remove(&(dom_id, obj_id));
            }
            if obj_harvested > 0 {
                total_harvested = total_harvested.saturating_add(obj_harvested);
                touched_objects.insert((dom_id, obj_id));
            }
        }
        Ok((total_harvested, touched_objects))
    }

    async fn reconcile_sealed_objects_locked(
        &self,
        objects: &BTreeSet<(AccessDomainId, ObjectId)>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
    ) -> Result<(), NodeError> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut by_domain: BTreeMap<AccessDomainId, BTreeSet<ObjectId>> = BTreeMap::new();
        for &(dom, obj) in objects {
            by_domain.entry(dom).or_default().insert(obj);
        }

        let mut kv_ops: Vec<KvWriteOp> = Vec::new();
        let mut evicted_cache_heads: BTreeMap<
            (AccessDomainId, ObjectId),
            Option<CachedObjectHead>,
        > = BTreeMap::new();
        let mut evicted_record_keys: Vec<(AccessDomainId, ObjectId, RecordId)> = Vec::new();
        let mut cascade_rejected_pending: BTreeSet<RecordId> = BTreeSet::new();
        let mut preserved_witnesses: PreservedWitnessMap = BTreeMap::new();

        for (dom_id, obj_set) in by_domain {
            let active_seals: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> = {
                let guard = self.lock_inner()?;
                let Some(dom) = guard.domains.get(&dom_id) else {
                    continue;
                };
                dom.sealed_phases()
                    .iter()
                    .filter(|(_, seal)| obj_set.iter().any(|&o| seal.object_has_frontier(o)))
                    .map(|(&p, s)| (p, Arc::clone(s)))
                    .collect()
            };
            if active_seals.is_empty() {
                continue;
            }
            let synthetic_delta = ControlApplyDelta {
                control_id: DomainControlId::from_bytes([0u8; 32]),
                newly_invalidated_phases: Vec::new(),
                updated_sealed_phases: active_seals,
                rotation_context: replica_kernel::RotationContext {
                    domain: dom_id,
                    parents_digest: replica_kernel::derive_parents_digest(&[]),
                    owner_epoch: 0,
                    requires_rotation: false,
                    invalidates_admin_state: false,
                    owner: UserId::from_bytes([0u8; 32]),
                    post_members: BTreeSet::new(),
                    revoked_users: BTreeSet::new(),
                    added_users: BTreeSet::new(),
                },
            };
            let mut domain_heads = BTreeMap::new();
            let mut domain_keys = Vec::new();
            self.plan_domain_control_eviction_ops(
                dom_id,
                &synthetic_delta,
                Some(&obj_set),
                store_id,
                master_key,
                &mut kv_ops,
                &mut domain_heads,
                &mut domain_keys,
                &mut cascade_rejected_pending,
                &mut preserved_witnesses,
            )
            .await?;
            for (oid, head_opt) in domain_heads {
                evicted_cache_heads.insert((dom_id, oid), head_opt);
            }
            for (oid, rid) in domain_keys {
                evicted_record_keys.push((dom_id, oid, rid));
            }
        }

        if kv_ops.is_empty() && preserved_witnesses.is_empty() {
            return Ok(());
        }
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }
        let mut guard = self.lock_inner()?;
        for ((w_dom, w_obj), edges) in preserved_witnesses {
            let entry = guard
                .sealed_witness_parents
                .entry((w_dom, w_obj))
                .or_default();
            for (rid, parents) in edges {
                entry.insert(rid, parents);
            }
        }
        for rid in cascade_rejected_pending {
            guard.clear_pending_dep(rid);
        }
        if let Ok(unlocked) = guard.unlocked_mut() {
            for ((ev_dom, oid), head_opt) in evicted_cache_heads {
                match head_opt {
                    Some(head) => unlocked.object_cache.insert((ev_dom, oid), head),
                    None => unlocked.object_cache.remove(&(ev_dom, oid)),
                }
            }
            for (ev_dom, oid, rid) in evicted_record_keys {
                unlocked.record_meta_cache.remove(&(ev_dom, oid, rid));
            }
        }
        let _ = guard.gc.bump_generation();
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    async fn admit_single_with_outcome_ops_locked(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        ops_for_outcome: impl FnOnce(&AcceptOutcome) -> Vec<FabricKvOp>,
    ) -> Result<AcceptOutcome, NodeError> {
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };

        let (_, mut sealed_reconcile_objects) = self
            .harvest_sealed_witnesses_locked(&[&record], &store_id, &master_key)
            .await?;

        let dom_id = record.context.domain;
        let obj_id = record.context.object;
        let mut overlay = BatchOverlay::default();
        let (outcome, _) = self
            .stage_one_record(record, origin, &store_id, &master_key, &mut overlay)
            .await?;

        if matches!(outcome, AcceptOutcome::Admitted { .. }) {
            sealed_reconcile_objects.insert((dom_id, obj_id));
        }

        let extra_fabric_ops = ops_for_outcome(&outcome);
        self.commit_overlay_locked(overlay, extra_fabric_ops, &store_id, &master_key)
            .await?;
        if !sealed_reconcile_objects.is_empty() {
            self.reconcile_sealed_objects_locked(&sealed_reconcile_objects, &store_id, &master_key)
                .await?;
        }
        Ok(outcome)
    }

    async fn admit_entries_locked(
        &self,
        entries: Vec<PreparedAdmitEntry>,
        batch_fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<AcceptOutcome>, NodeError> {
        Ok(self
            .admit_entries_locked_with_refs(entries, batch_fabric_ops)
            .await?
            .into_iter()
            .map(|(outcome, _)| outcome)
            .collect())
    }

    async fn admit_entries_locked_with_refs(
        &self,
        entries: Vec<PreparedAdmitEntry>,
        batch_fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<(AcceptOutcome, Option<Vec<RetentionRef>>)>, NodeError> {
        self.check_commit_healthy()?;
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };

        let candidate_refs: Vec<&SignedRecordV1> = entries.iter().map(|e| &e.record).collect();
        let (_, mut sealed_reconcile_objects) = self
            .harvest_sealed_witnesses_locked(&candidate_refs, &store_id, &master_key)
            .await?;

        let mut overlay = BatchOverlay::default();
        let mut outcomes = Vec::with_capacity(entries.len());

        for entry in entries {
            let dom_id = entry.record.context.domain;
            let obj_id = entry.record.context.object;
            let (outcome, refs) = self
                .stage_one_record(
                    entry.record,
                    entry.origin,
                    &store_id,
                    &master_key,
                    &mut overlay,
                )
                .await?;
            if let AcceptOutcome::Admitted { .. } = &outcome {
                sealed_reconcile_objects.insert((dom_id, obj_id));
                overlay.kv_ops.extend(
                    entry
                        .fabric_ops_on_admit
                        .into_iter()
                        .map(FabricKvOp::into_kv_op),
                );
            }
            outcomes.push((outcome, refs));
        }

        self.commit_overlay_locked(overlay, batch_fabric_ops, &store_id, &master_key)
            .await?;
        if !sealed_reconcile_objects.is_empty() {
            self.reconcile_sealed_objects_locked(&sealed_reconcile_objects, &store_id, &master_key)
                .await?;
        }
        Ok(outcomes)
    }

    async fn stage_one_record(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        overlay: &mut BatchOverlay,
    ) -> Result<(AcceptOutcome, Option<Vec<RetentionRef>>), NodeError> {
        let domain_id = record.context.domain;
        let object_id = record.context.object;
        let record_id = record.record_id();

        // 1. Resolve current fixed-size object core (overlay -> LRU -> NS_OBJECTS).
        let current_core: Option<ObjectHeadCoreV1> =
            if let Some(c) = overlay.cores.get(&(domain_id, object_id)) {
                Some(c.clone())
            } else {
                self.load_object_core_cached(domain_id, object_id).await?
            };

        // 2. Resolve existing state of `record_id` + every parent in `record.context.parents` via
        //    batched `multi_get` against `NS_RECORDS` and `NS_REJECTED_RECORDS`.
        let mut ids_to_check: Vec<RecordId> = Vec::with_capacity(1 + record.context.parents.len());
        ids_to_check.push(record_id);
        for &p in record.context.parents.iter() {
            ids_to_check.push(p);
        }

        let mut states_map: BTreeMap<RecordId, (RecordAdmissionState, Option<RefScope>)> =
            BTreeMap::new();
        let mut parent_metas: BTreeMap<RecordId, RecordMetaV1> = BTreeMap::new();
        let mut missing_from_mem: Vec<RecordId> = Vec::new();

        {
            let mut guard = self.lock_inner()?;
            let unlocked = guard.unlocked_mut()?;
            let mut unresolved = Vec::new();
            for &rid in &ids_to_check {
                if let Some(&st) = overlay.record_states.get(&rid) {
                    states_map.insert(rid, st);
                    if let Some(m) = overlay.record_metas.get(&(domain_id, object_id, rid)) {
                        parent_metas.insert(rid, m.clone());
                    }
                    continue;
                }
                if let Some(m) = unlocked.record_meta_cache.get(&(domain_id, object_id, rid)) {
                    states_map.insert(rid, (RecordAdmissionState::Admitted, Some(m.scope)));
                    parent_metas.insert(rid, m.clone());
                    continue;
                }
                unresolved.push(rid);
            }
            for rid in unresolved {
                if !overlay.pending_removes.contains(&rid)
                    && let Some(dep) = guard.pending_deps.get(&rid)
                {
                    states_map.insert(
                        rid,
                        (
                            RecordAdmissionState::PendingDependency {
                                domain: dep.domain,
                                policy_phase: dep.policy_phase,
                            },
                            None,
                        ),
                    );
                } else {
                    missing_from_mem.push(rid);
                }
            }
        }

        if !missing_from_mem.is_empty() {
            let rec_keys: Vec<Vec<u8>> = missing_from_mem
                .iter()
                .map(|&rid| record_row_key(domain_id, object_id, rid))
                .collect();
            let rej_keys: Vec<Vec<u8>> = missing_from_mem
                .iter()
                .map(|&rid| rid.as_bytes().to_vec())
                .collect();

            let rec_vals = self.store.multi_get(NS_RECORDS, &rec_keys).await?;
            let rej_vals = self.store.multi_get(NS_REJECTED_RECORDS, &rej_keys).await?;

            let mut newly_cached_metas = Vec::new();
            for ((rid, rec_opt), rej_opt) in
                missing_from_mem.into_iter().zip(rec_vals).zip(rej_vals)
            {
                if let Some(raw) = rec_opt {
                    let row =
                        StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    row.verify_authenticated(master_key, store_id, domain_id, object_id, rid)?;
                    states_map.insert(rid, (RecordAdmissionState::Admitted, Some(row.meta.scope)));
                    newly_cached_metas.push((rid, row.meta.clone()));
                    parent_metas.insert(rid, row.meta);
                } else if rej_opt.is_some() {
                    states_map.insert(rid, (RecordAdmissionState::DeterministicallyRejected, None));
                }
            }
            if !newly_cached_metas.is_empty() {
                let mut guard = self.lock_inner()?;
                if let Ok(unlocked) = guard.unlocked_mut() {
                    for (rid, meta) in newly_cached_metas {
                        unlocked
                            .record_meta_cache
                            .insert((domain_id, object_id, rid), meta);
                    }
                }
            }
        }

        let existing_record_state = states_map.get(&record_id).copied();
        let mut parent_states: BTreeMap<RecordId, RecordAdmissionState> = BTreeMap::new();
        for &p in record.context.parents.iter() {
            if let Some(&(st, _)) = states_map.get(&p) {
                parent_states.insert(p, st);
            }
        }

        // 2b. Load ONLY candidate superseded `active_refs` rows (at most parents.len() + 1)
        //     from overlay or via ONE batched `multi_get` on `NS_OBJECT_ACTIVE_REFS`.
        let mut parent_active_refs: BTreeMap<(RefScope, RecordId), Vec<RetentionRef>> =
            BTreeMap::new();
        let mut active_ref_candidates: Vec<(RefScope, RecordId)> = Vec::new();
        let mut seen_candidates: BTreeSet<(RefScope, RecordId)> = BTreeSet::new();
        for &p in record.context.parents.iter() {
            if let Some(p_meta) = parent_metas.get(&p)
                && seen_candidates.insert((p_meta.scope, p))
            {
                active_ref_candidates.push((p_meta.scope, p));
            }
        }
        if let Some(core) = &current_core
            && let Some(gid) = core.genesis_active_ref_id
            && seen_candidates.insert((RefScope::Object, gid))
        {
            active_ref_candidates.push((RefScope::Object, gid));
        }

        let mut refs_to_fetch: Vec<(RefScope, RecordId)> = Vec::new();
        for (scope, rid) in active_ref_candidates {
            if let Some(ov_opt) = overlay.active_refs.get(&(domain_id, object_id, scope, rid)) {
                if let Some(refs) = ov_opt {
                    parent_active_refs.insert((scope, rid), refs.clone());
                }
            } else {
                refs_to_fetch.push((scope, rid));
            }
        }
        if !refs_to_fetch.is_empty() {
            let ref_keys: Vec<Vec<u8>> = refs_to_fetch
                .iter()
                .map(|&(scope, rid)| object_active_ref_key(domain_id, object_id, scope, rid))
                .collect();
            let fetched = self
                .store
                .multi_get(NS_OBJECT_ACTIVE_REFS, &ref_keys)
                .await?;
            for ((scope, rid), raw_opt) in refs_to_fetch.into_iter().zip(fetched) {
                if let Some(raw) = raw_opt {
                    let refs = unseal_active_refs_row(
                        master_key, store_id, domain_id, object_id, scope, rid, &raw,
                    )?;
                    parent_active_refs.insert((scope, rid), refs);
                }
            }
        }

        // 2c. If `policy_phase` is frontier-sealed, evaluate `SealedMembership` over admitted
        //     object records + overlay records + authenticated `sealed_witness_parents`.
        let seal_opt: Option<Arc<PhaseFrontierSeal>> = {
            let guard = self.lock_inner()?;
            guard
                .domains
                .get(&domain_id)
                .and_then(|d| d.sealed_phases().get(&record.context.policy_phase))
                .cloned()
        };
        let sealed_membership = if let Some(seal) = seal_opt {
            if seal.is_direct_tip_in_all_clauses(object_id, record_id) {
                Some(SealedMembership::Included)
            } else if !seal.object_has_frontier(object_id) {
                Some(SealedMembership::Excluded)
            } else {
                let raw_rows = Self::scan_prefix_all(
                    &self.store,
                    NS_RECORDS,
                    record_object_prefix(domain_id, object_id),
                )
                .await?;
                let mut admitted_parents: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
                for (k, raw) in raw_rows {
                    if k.len() != 96 {
                        return Err(NodeError::Hal(HalError::Corrupt(
                            "corrupt record key length".into(),
                        )));
                    }
                    let mut rid_bytes = [0u8; 32];
                    rid_bytes.copy_from_slice(&k[64..96]);
                    let rid = RecordId::from_bytes(rid_bytes);
                    let row =
                        StoredRecordRowV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    row.verify_authenticated(master_key, store_id, domain_id, object_id, rid)?;
                    admitted_parents.insert(rid, row.meta.parents.as_slice().to_vec());
                }
                for (&(d, o, rid), meta) in &overlay.record_metas {
                    if d == domain_id && o == object_id {
                        admitted_parents.insert(rid, meta.parents.as_slice().to_vec());
                    }
                }
                let guard = self.lock_inner()?;
                let witness_map = guard.sealed_witness_parents.get(&(domain_id, object_id));
                let eval = seal.evaluate_object(object_id, |rid| {
                    admitted_parents
                        .get(&rid)
                        .or_else(|| witness_map.and_then(|m| m.get(&rid)))
                        .map(Vec::as_slice)
                });
                Some(eval.membership(record_id))
            }
        } else {
            None
        };

        // 3. Run pure synchronous single-step verifier under a brief hot-state lock.
        let plan = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let domain = guard.domains.get(&domain_id);
            let parent_domain = domain.and_then(|d| guard.parent_domain_of(d));
            let author_user = guard.users.get(&record.context.author.user);
            let phase_secret = guard.resolve_phase_secret(domain_id, record.context.policy_phase);
            let view = AdmissionContextView {
                domain,
                parent_domain,
                author_user,
                phase_secret,
                object_core: current_core.as_ref(),
                existing_record_state,
                parent_states: &parent_states,
                parent_metas: &parent_metas,
                parent_active_refs: &parent_active_refs,
                sealed_membership,
            };
            verify_and_plan_accept(&view, record, origin)
        };

        let outcome = plan.to_outcome();
        let mut admitted_refs: Option<Vec<RetentionRef>> = None;

        // 4. Translate `AcceptPlan` into overlay mutations + KV write ops.
        match plan {
            AcceptPlan::AlreadyAdmitted { .. } | AcceptPlan::PendingTransient { .. } => {}
            AcceptPlan::PendingRecorded {
                record_id,
                domain,
                policy_phase,
                missing_parents,
            } => {
                // Hard-bound persisted pending dependencies per domain and globally so a rogue
                // member cannot bloat RAM/disk with fake missing-parent floods; once the cap is
                // hit, the domain already has >= MAX_PENDING_DEPS_PER_DOMAIN entries blocking GC.
                const MAX_PENDING_DEPS_PER_DOMAIN: usize = 4_096;
                const MAX_PENDING_DEPS_TOTAL: usize = 16_384;
                let within_cap = {
                    let guard = self.lock_inner()?;
                    let already_tracked = guard.pending_deps.contains_key(&record_id)
                        || overlay.pending_inserts.contains_key(&record_id);
                    if already_tracked {
                        true
                    } else {
                        let existing_total = guard
                            .pending_deps
                            .len()
                            .saturating_add(overlay.pending_inserts.len());
                        let existing_domain = guard
                            .pending_deps
                            .values()
                            .filter(|d| d.domain == domain)
                            .count()
                            .saturating_add(
                                overlay
                                    .pending_inserts
                                    .values()
                                    .filter(|d| d.domain == domain)
                                    .count(),
                            );
                        existing_total < MAX_PENDING_DEPS_TOTAL
                            && existing_domain < MAX_PENDING_DEPS_PER_DOMAIN
                    }
                };
                if within_cap {
                    let mp_set: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }> =
                        BoundedCanonicalSet::try_new(missing_parents).map_err(KernelError::from)?;
                    let dep = StoredPendingDepV1 {
                        domain,
                        policy_phase,
                        missing_parents: mp_set,
                    };
                    overlay.kv_ops.push(KvWriteOp::Put {
                        ns: NS_PENDING_DEPS,
                        key: record_id.as_bytes().to_vec(),
                        value: Bytes::from(dep.to_canonical_bytes()),
                    });
                    overlay.pending_removes.remove(&record_id);
                    overlay.pending_inserts.insert(record_id, dep);
                    overlay.record_states.insert(
                        record_id,
                        (
                            RecordAdmissionState::PendingDependency {
                                domain,
                                policy_phase,
                            },
                            None,
                        ),
                    );
                    overlay.mutated_state = true;
                }
            }
            AcceptPlan::LocalWork(entry) => {
                let rid = entry.record.record_id();
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_LOCAL_WORKS,
                    key: rid.as_bytes().to_vec(),
                    value: encode_local_work(&entry),
                });
                overlay.local_works.push(*entry);
                overlay.mutated_state = true;
            }
            AcceptPlan::Rejected { record_id, .. } => {
                // Cascade-reject `record_id` and any waiting pending children.
                let mut to_reject = Vec::new();
                let mut seen = BTreeSet::new();
                if seen.insert(record_id) {
                    to_reject.push(record_id);
                }
                {
                    let guard = self.lock_inner()?;
                    let mut idx = 0usize;
                    while idx < to_reject.len() {
                        let cur = to_reject[idx];
                        idx = idx.saturating_add(1);
                        if let Some(waiters) = guard.waiting_children_by_parent.get(&cur) {
                            for &child in waiters {
                                if seen.insert(child) {
                                    to_reject.push(child);
                                }
                            }
                        }
                        for (&child, dep) in &overlay.pending_inserts {
                            if dep.missing_parents.iter().any(|&p| p == cur) && seen.insert(child) {
                                to_reject.push(child);
                            }
                        }
                    }
                }
                for rid in to_reject {
                    overlay.pending_inserts.remove(&rid);
                    overlay.pending_removes.insert(rid);
                    overlay
                        .record_states
                        .insert(rid, (RecordAdmissionState::DeterministicallyRejected, None));
                    overlay.kv_ops.push(KvWriteOp::Delete {
                        ns: NS_PENDING_DEPS,
                        key: rid.as_bytes().to_vec(),
                    });
                    overlay.kv_ops.push(KvWriteOp::Put {
                        ns: NS_REJECTED_RECORDS,
                        key: rid.as_bytes().to_vec(),
                        value: Bytes::from_static(&[1]),
                    });
                }
                overlay.mutated_state = true;
            }
            AcceptPlan::Admit(delta) => {
                let rid = delta.record_id;
                let phase = delta.meta.policy_phase;
                let scope = delta.meta.scope;

                if overlay.pending_inserts.remove(&rid).is_some() {
                    overlay.pending_removes.insert(rid);
                    overlay.kv_ops.push(KvWriteOp::Delete {
                        ns: NS_PENDING_DEPS,
                        key: rid.as_bytes().to_vec(),
                    });
                } else {
                    let was_pending = self.lock_inner()?.pending_deps.contains_key(&rid);
                    if was_pending {
                        overlay.pending_removes.insert(rid);
                        overlay.kv_ops.push(KvWriteOp::Delete {
                            ns: NS_PENDING_DEPS,
                            key: rid.as_bytes().to_vec(),
                        });
                    }
                }

                let row = StoredRecordRowV1::new_authenticated(
                    master_key,
                    store_id,
                    *delta.record,
                    delta.meta.clone(),
                );
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_RECORDS,
                    key: record_row_key(domain_id, object_id, rid),
                    value: Bytes::from(row.to_canonical_bytes()),
                });
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_PHASE_RECORDS,
                    key: phase_record_key(domain_id, phase, object_id, rid),
                    value: Bytes::new(),
                });
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_RECORD_INDEX,
                    key: record_index_key(domain_id, rid),
                    value: Bytes::copy_from_slice(object_id.as_bytes()),
                });
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_RECORD_SCOPE_INDEX,
                    key: record_scope_index_key(
                        domain_id,
                        object_id,
                        scope,
                        delta.meta.causal_height,
                        rid,
                    ),
                    value: Bytes::new(),
                });
                if let RefScope::Subkey(sid) = scope {
                    let origin_key = (domain_id, object_id, sid);
                    let entry = match overlay.scope_origins.entry(origin_key) {
                        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::btree_map::Entry::Vacant(e) => {
                            let first_page = self
                                .store
                                .scan_range_dir(
                                    NS_RECORD_SCOPE_INDEX,
                                    KeyRange {
                                        prefix: record_scope_prefix(domain_id, object_id, scope),
                                    },
                                    ScanDirection::Forward,
                                    None,
                                    NonZeroU32::MIN,
                                )
                                .await?;
                            let persisted = match first_page.entries().first() {
                                Some((k, _)) => {
                                    let (d, o, sc, h, r) = parse_record_scope_index_key(k)?;
                                    if d != domain_id || o != object_id || sc != scope {
                                        return Err(NodeError::Hal(HalError::Corrupt(
                                            "corrupt record scope index prefix binding".into(),
                                        )));
                                    }
                                    Some((h, r))
                                }
                                None => None,
                            };
                            e.insert(ScopeOriginEntry {
                                persisted,
                                staged: persisted,
                            })
                        }
                    };
                    let candidate = (delta.meta.causal_height, rid);
                    if entry.staged.is_none_or(|cur| candidate < cur) {
                        entry.staged = Some(candidate);
                    }
                }

                if let Some(gid) = delta.genesis_added {
                    overlay.genesis_added.insert((domain_id, object_id, gid));
                }
                for old_tip in delta.tips_removed {
                    overlay.tips.insert((domain_id, object_id, old_tip), false);
                }
                for new_tip in delta.tips_added {
                    overlay.tips.insert((domain_id, object_id, new_tip), true);
                }
                for (rem_scope, rem_rid) in delta.active_refs_removed {
                    overlay
                        .active_refs
                        .insert((domain_id, object_id, rem_scope, rem_rid), None);
                }
                if let Some(((add_scope, add_rid), refs)) = delta.active_refs_added {
                    admitted_refs = Some(refs.as_slice().to_vec());
                    overlay
                        .active_refs
                        .insert((domain_id, object_id, add_scope, add_rid), Some(refs));
                }
                for root in delta.added_tree_roots {
                    overlay
                        .tree_roots_by_chunk
                        .entry((domain_id, root.chunk_id()))
                        .or_insert(root);
                }
                for root in delta.removed_tree_roots {
                    overlay
                        .tree_roots_by_chunk
                        .entry((domain_id, root.chunk_id()))
                        .or_insert(root);
                }

                for (&cid, &d) in &delta.blob_refcount_deltas {
                    let entry = overlay.blob_deltas.entry((domain_id, cid)).or_insert(0);
                    *entry = entry.saturating_add(d);
                }

                overlay
                    .cores
                    .insert((domain_id, object_id), delta.updated_core);
                overlay
                    .record_metas
                    .insert((domain_id, object_id, rid), delta.meta);
                overlay
                    .record_states
                    .insert(rid, (RecordAdmissionState::Admitted, Some(scope)));
                overlay
                    .admitted_for_reconcile
                    .push((domain_id, object_id, rid));
                overlay.mutated_state = true;
            }
        }

        Ok((outcome, admitted_refs))
    }

    async fn commit_overlay_locked(
        &self,
        mut overlay: BatchOverlay,
        extra_fabric_ops: Vec<FabricKvOp>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
    ) -> Result<(), NodeError> {
        overlay
            .kv_ops
            .extend(extra_fabric_ops.into_iter().map(FabricKvOp::into_kv_op));

        // Coalesce each modified fixed-size `ObjectHeadCoreV1` into ONE AEAD-sealed `NS_OBJECTS` write.
        for (&(dom, obj), core) in &overlay.cores {
            let mut nonce = [0u8; 24];
            self.env.fill_random(&mut nonce);
            let sealed = seal_object_head_row(master_key, store_id, nonce, core)?;
            overlay.kv_ops.push(KvWriteOp::Put {
                ns: NS_OBJECTS,
                key: object_head_key(dom, obj),
                value: sealed,
            });
        }

        // Materialize fine-grained `NS_OBJECT_GENESIS`, `NS_OBJECT_TIPS`, and `NS_OBJECT_ACTIVE_REFS` writes.
        for (dom, obj, gid) in overlay.genesis_added {
            overlay.kv_ops.push(KvWriteOp::Put {
                ns: NS_OBJECT_GENESIS,
                key: record_row_key(dom, obj, gid),
                value: compute_object_genesis_mac(master_key, store_id, dom, obj, gid),
            });
        }
        let mut tips_by_obj: BTreeMap<(AccessDomainId, ObjectId), Vec<(RecordId, bool)>> =
            BTreeMap::new();
        for ((dom, obj, rid), present) in overlay.tips {
            tips_by_obj
                .entry((dom, obj))
                .or_default()
                .push((rid, present));
            if present {
                overlay.kv_ops.push(KvWriteOp::Put {
                    ns: NS_OBJECT_TIPS,
                    key: record_row_key(dom, obj, rid),
                    value: compute_object_tip_mac(master_key, store_id, dom, obj, rid),
                });
            } else {
                overlay.kv_ops.push(KvWriteOp::Delete {
                    ns: NS_OBJECT_TIPS,
                    key: record_row_key(dom, obj, rid),
                });
            }
        }
        let mut barrier_chunks: Vec<BlobChunkId> = Vec::new();
        let mut barrier_manifest_roots: Vec<ManifestBranchRef> = Vec::new();
        let mut barrier_objects: Vec<(AccessDomainId, ObjectId)> = Vec::new();
        for ((dom, obj, scope, rid), refs_opt) in overlay.active_refs {
            let key = object_active_ref_key(dom, obj, scope, rid);
            match refs_opt {
                Some(refs) => {
                    for r in &refs {
                        match r {
                            RetentionRef::Blob(blob) => {
                                barrier_chunks.extend(blob.chunk_ids());
                                if let Some(root) = blob.tree_root() {
                                    barrier_manifest_roots.push(root.clone());
                                }
                            }
                            RetentionRef::Object { domain, object } => {
                                barrier_objects.push((*domain, *object));
                            }
                        }
                    }
                    let mut nonce = [0u8; 24];
                    self.env.fill_random(&mut nonce);
                    let sealed = seal_active_refs_row(
                        master_key, store_id, dom, obj, scope, rid, nonce, &refs,
                    )?;
                    overlay.kv_ops.push(KvWriteOp::Put {
                        ns: NS_OBJECT_ACTIVE_REFS,
                        key,
                        value: sealed,
                    });
                }
                None => {
                    overlay.kv_ops.push(KvWriteOp::Delete {
                        ns: NS_OBJECT_ACTIVE_REFS,
                        key,
                    });
                }
            }
        }

        for ((dom, obj, sid), entry) in overlay.scope_origins {
            if entry.persisted != entry.staged {
                if let Some((old_h, old_rid)) = entry.persisted {
                    overlay.kv_ops.push(KvWriteOp::Delete {
                        ns: NS_SCOPE_ORIGIN_INDEX,
                        key: scope_origin_index_key(dom, obj, old_h, old_rid),
                    });
                }
                if let Some((new_h, new_rid)) = entry.staged {
                    overlay.kv_ops.push(KvWriteOp::Put {
                        ns: NS_SCOPE_ORIGIN_INDEX,
                        key: scope_origin_index_key(dom, obj, new_h, new_rid),
                        value: encode_scope_origin_value(
                            master_key, store_id, dom, obj, new_h, new_rid, sid,
                        ),
                    });
                }
            }
        }

        // Materialize exact non-zero `NS_BLOB_REFCOUNTS` + Merkle tree ownership updates.
        overlay.blob_deltas.retain(|_, v| *v != 0);
        if !overlay.blob_deltas.is_empty() {
            self.append_blob_refcount_and_tree_kv_ops(
                &overlay.blob_deltas,
                &overlay.tree_roots_by_chunk,
                store_id,
                master_key,
                &mut overlay.kv_ops,
            )
            .await?;
        }

        // Maintain persisted incremental range-fingerprint accumulators in the SAME ACID batch.
        if !overlay.admitted_for_reconcile.is_empty() {
            self.append_reconcile_index_delta_ops(
                &overlay.admitted_for_reconcile,
                &[],
                &mut overlay.kv_ops,
            )
            .await?;
        }

        if !overlay.kv_ops.is_empty() {
            self.persist_batch_durable(overlay.kv_ops).await?;
        }

        if overlay.mutated_state {
            let mut guard = self.lock_inner()?;
            for (&(_, cid), &delta) in &overlay.blob_deltas {
                if delta > 0 {
                    barrier_chunks.push(cid);
                }
            }
            guard.gc.record_write_barrier_chunks(barrier_chunks);
            guard
                .gc
                .record_write_barrier_manifest_roots(barrier_manifest_roots);
            guard.gc.record_write_barrier_objects(barrier_objects);
            for rid in overlay.pending_removes {
                guard.clear_pending_dep(rid);
            }
            for (rid, dep) in overlay.pending_inserts {
                guard.insert_pending_dep(rid, dep);
            }
            for entry in overlay.local_works {
                if !guard
                    .local_works
                    .iter()
                    .any(|e| e.record.record_id() == entry.record.record_id())
                {
                    guard.local_works.push(entry);
                }
            }
            for &(dom_id, obj_id, rid) in overlay.record_metas.keys() {
                if let Some(wmap) = guard.sealed_witness_parents.get_mut(&(dom_id, obj_id)) {
                    wmap.remove(&rid);
                    if wmap.is_empty() {
                        guard.sealed_witness_parents.remove(&(dom_id, obj_id));
                    }
                }
            }
            if let Ok(unlocked) = guard.unlocked_mut() {
                for (key, core) in overlay.cores {
                    let prev_tips = unlocked
                        .object_cache
                        .get(&key)
                        .and_then(|c| c.small_tips.clone());
                    let next_small_tips = match prev_tips {
                        Some(mut tips) => {
                            if let Some(changes) = tips_by_obj.get(&key) {
                                for &(rid, present) in changes {
                                    if present {
                                        tips.insert(rid);
                                    } else {
                                        tips.remove(&rid);
                                    }
                                }
                            }
                            (tips.len() <= MAX_CACHED_TIPS_PER_OBJECT).then_some(tips)
                        }
                        None => {
                            if core.admitted_count == core.genesis_count {
                                Some(BTreeSet::from([core.canonical_genesis_id]))
                            } else {
                                None
                            }
                        }
                    };
                    unlocked.object_cache.insert(
                        key,
                        CachedObjectHead {
                            core,
                            small_tips: next_small_tips,
                        },
                    );
                }
                for (key, meta) in overlay.record_metas {
                    unlocked.record_meta_cache.insert(key, meta);
                }
            }
            let _ = guard.gc.bump_generation();
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }

        Ok(())
    }

    async fn append_blob_refcount_and_tree_kv_ops(
        &self,
        deltas: &BTreeMap<(AccessDomainId, BlobChunkId), i64>,
        tree_roots_by_chunk: &BTreeMap<(AccessDomainId, BlobChunkId), ManifestBranchRef>,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        kv_ops: &mut Vec<KvWriteOp>,
    ) -> Result<(), NodeError> {
        let keys: Vec<Vec<u8>> = deltas
            .keys()
            .map(|&(dom, cid)| blob_refcount_key(dom, cid))
            .collect();
        let existing_vals = self.store.multi_get(NS_BLOB_REFCOUNTS, &keys).await?;

        let mut newly_active_trees: BTreeMap<AccessDomainId, Vec<ManifestBranchRef>> =
            BTreeMap::new();
        let mut newly_inactive_trees: BTreeMap<AccessDomainId, Vec<ManifestBranchRef>> =
            BTreeMap::new();

        for (((&(dom, cid), &delta), key), existing_opt) in
            deltas.iter().zip(keys).zip(existing_vals)
        {
            let cur: u64 = match existing_opt {
                Some(raw) => decode_u64_meta(&raw)?,
                None => 0,
            };
            let next = if delta >= 0 {
                cur.saturating_add(delta.unsigned_abs())
            } else {
                cur.saturating_sub(delta.unsigned_abs())
            };
            if next > 0 {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_BLOB_REFCOUNTS,
                    key,
                    value: encode_u64_meta(next),
                });
                if cur == 0
                    && let Some(root_ref) = tree_roots_by_chunk.get(&(dom, cid))
                {
                    newly_active_trees
                        .entry(dom)
                        .or_default()
                        .push(root_ref.clone());
                }
            } else if cur > 0 {
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_BLOB_REFCOUNTS,
                    key,
                });
                if let Some(root_ref) = tree_roots_by_chunk.get(&(dom, cid)) {
                    newly_inactive_trees
                        .entry(dom)
                        .or_default()
                        .push(root_ref.clone());
                }
            }
        }

        let mut tree_deltas: BTreeMap<(AccessDomainId, BlobChunkId), i64> = BTreeMap::new();
        for (dom, roots) in newly_active_trees {
            self.plan_tree_manifest_index_delta(
                dom,
                &roots,
                1,
                store_id,
                master_key,
                &mut tree_deltas,
                kv_ops,
            )
            .await?;
        }
        for (dom, roots) in newly_inactive_trees {
            self.plan_tree_manifest_index_delta(
                dom,
                &roots,
                -1,
                store_id,
                master_key,
                &mut tree_deltas,
                kv_ops,
            )
            .await?;
        }
        self.append_tree_blob_owner_kv_ops(&tree_deltas, kv_ops)
            .await?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "tree manifest indexer batches ownership refcount deltas and pending manifest pointers"
    )]
    pub(crate) async fn plan_tree_manifest_index_delta(
        &self,
        domain: AccessDomainId,
        roots: &[ManifestBranchRef],
        sign: i64,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        tree_deltas: &mut BTreeMap<(AccessDomainId, BlobChunkId), i64>,
        kv_ops: &mut Vec<KvWriteOp>,
    ) -> Result<(), NodeError> {
        let mut stack: Vec<ManifestBranchRef> = roots.to_vec();
        let mut visited: BTreeSet<BlobChunkId> = BTreeSet::new();
        while let Some(branch_ref) = stack.pop() {
            let cid = branch_ref.chunk_id();
            if !visited.insert(cid) {
                continue;
            }
            if sign < 0 {
                let pkey = pending_manifest_key(domain, cid);
                if self
                    .store
                    .get(NS_PENDING_MANIFEST_INDEX, &pkey)
                    .await?
                    .is_some()
                {
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_PENDING_MANIFEST_INDEX,
                        key: pkey,
                    });
                    continue;
                }
            }
            let Some(raw) = self.store.get_blob_chunk(cid).await? else {
                if sign > 0 {
                    let mut nonce = [0u8; 24];
                    self.env.fill_random(&mut nonce);
                    let sealed = seal_pending_manifest_row(
                        master_key,
                        store_id,
                        domain,
                        nonce,
                        &branch_ref,
                    )?;
                    kv_ops.push(KvWriteOp::Put {
                        ns: NS_PENDING_MANIFEST_INDEX,
                        key: pending_manifest_key(domain, cid),
                        value: sealed,
                    });
                }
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
                    for desc in chunks {
                        let entry = tree_deltas.entry((domain, desc.chunk_id())).or_insert(0);
                        *entry = entry.saturating_add(sign);
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        let entry = tree_deltas.entry((domain, child.chunk_id())).or_insert(0);
                        *entry = entry.saturating_add(sign);
                        if !visited.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn append_tree_blob_owner_kv_ops(
        &self,
        deltas: &BTreeMap<(AccessDomainId, BlobChunkId), i64>,
        kv_ops: &mut Vec<KvWriteOp>,
    ) -> Result<(), NodeError> {
        let non_zero: Vec<((AccessDomainId, BlobChunkId), i64)> = deltas
            .iter()
            .filter_map(|(&k, &d)| (d != 0).then_some((k, d)))
            .collect();
        if non_zero.is_empty() {
            return Ok(());
        }
        let keys: Vec<Vec<u8>> = non_zero
            .iter()
            .map(|&((dom, cid), _)| tree_blob_owner_key(dom, cid))
            .collect();
        let existing_vals = self.store.multi_get(NS_TREE_BLOB_OWNERS, &keys).await?;
        for (((_, delta), key), existing_opt) in non_zero.into_iter().zip(keys).zip(existing_vals) {
            let cur: u64 = match existing_opt {
                Some(raw) => decode_u64_meta(&raw)?,
                None => 0,
            };
            let next = if delta >= 0 {
                cur.saturating_add(delta.unsigned_abs())
            } else {
                cur.saturating_sub(delta.unsigned_abs())
            };
            if next > 0 {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_TREE_BLOB_OWNERS,
                    key,
                    value: encode_u64_meta(next),
                });
            } else if cur > 0 {
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_TREE_BLOB_OWNERS,
                    key,
                });
            }
        }
        Ok(())
    }

    async fn append_reconcile_index_delta_ops(
        &self,
        added: &[(AccessDomainId, ObjectId, RecordId)],
        removed: &[(AccessDomainId, ObjectId, RecordId)],
        kv_ops: &mut Vec<KvWriteOp>,
    ) -> Result<(), NodeError> {
        if added.is_empty() && removed.is_empty() {
            return Ok(());
        }
        let mut keys_set: BTreeSet<Vec<u8>> = BTreeSet::new();
        for &(dom, obj, rid) in added.iter().chain(removed.iter()) {
            keys_set.insert(reconcile_domain_total_key(dom));
            keys_set.insert(reconcile_bucket_key(dom, rid.as_bytes()[0]));
            keys_set.insert(reconcile_object_key(dom, obj));
        }
        let keys: Vec<Vec<u8>> = keys_set.into_iter().collect();
        let existing_vals = self.store.multi_get(NS_RECONCILE_INDEX, &keys).await?;
        let mut accs: BTreeMap<Vec<u8>, (ReconcileAccumulator, bool)> = BTreeMap::new();
        for (key, raw_opt) in keys.into_iter().zip(existing_vals) {
            let (acc, existed) = match raw_opt {
                Some(raw) => (decode_reconcile_accumulator(&raw)?, true),
                None => (ReconcileAccumulator::ZERO, false),
            };
            accs.insert(key, (acc, existed));
        }
        for &(dom, obj, rid) in added {
            for k in [
                reconcile_domain_total_key(dom),
                reconcile_bucket_key(dom, rid.as_bytes()[0]),
                reconcile_object_key(dom, obj),
            ] {
                if let Some((acc, _)) = accs.get_mut(&k) {
                    acc.add_id(rid);
                }
            }
        }
        for &(dom, obj, rid) in removed {
            for k in [
                reconcile_domain_total_key(dom),
                reconcile_bucket_key(dom, rid.as_bytes()[0]),
                reconcile_object_key(dom, obj),
            ] {
                if let Some((acc, _)) = accs.get_mut(&k) {
                    acc.sub_id(rid);
                }
            }
        }
        for (key, (acc, existed)) in accs {
            if acc.count() > 0 {
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_RECONCILE_INDEX,
                    key,
                    value: encode_reconcile_accumulator(acc),
                });
            } else if existed {
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_RECONCILE_INDEX,
                    key,
                });
            }
        }
        Ok(())
    }
}

struct ScopeOriginEntry {
    persisted: Option<(u64, RecordId)>,
    staged: Option<(u64, RecordId)>,
}

#[derive(Default)]
struct BatchOverlay {
    cores: BTreeMap<(AccessDomainId, ObjectId), ObjectHeadCoreV1>,
    genesis_added: BTreeSet<(AccessDomainId, ObjectId, RecordId)>,
    tips: BTreeMap<(AccessDomainId, ObjectId, RecordId), bool>,
    active_refs:
        BTreeMap<(AccessDomainId, ObjectId, RefScope, RecordId), Option<Vec<RetentionRef>>>,
    scope_origins: BTreeMap<(AccessDomainId, ObjectId, SubkeyId), ScopeOriginEntry>,
    tree_roots_by_chunk: BTreeMap<(AccessDomainId, BlobChunkId), ManifestBranchRef>,
    record_metas: BTreeMap<(AccessDomainId, ObjectId, RecordId), RecordMetaV1>,
    record_states: BTreeMap<RecordId, (RecordAdmissionState, Option<RefScope>)>,
    admitted_for_reconcile: Vec<(AccessDomainId, ObjectId, RecordId)>,
    blob_deltas: BTreeMap<(AccessDomainId, BlobChunkId), i64>,
    pending_inserts: BTreeMap<RecordId, StoredPendingDepV1>,
    pending_removes: BTreeSet<RecordId>,
    local_works: Vec<LocalWorkEntry>,
    kv_ops: Vec<KvWriteOp>,
    mutated_state: bool,
}

fn apply_staged_domain_control(
    users: &BTreeMap<UserId, replica_kernel::UserControlState>,
    domains: &mut BTreeMap<AccessDomainId, DomainState>,
    record: DomainControlRecordV1,
    replay_prefix: bool,
) -> Result<DomainControlId, NodeError> {
    let dom_id = record.domain;
    let cid = record.control_id();
    if let Some(mut existing) = domains.remove(&dom_id) {
        let parent = existing
            .genesis()
            .parent_domain()
            .and_then(|pid| domains.get(&pid));
        let res = existing.apply_control_mode(record, users, parent, replay_prefix);
        domains.insert(dom_id, existing);
        let _ = res?;
    } else {
        let parent_id = match &record.op {
            DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
            _ => return Err(KernelError::UnknownDomain.into()),
        };
        let parent = parent_id.and_then(|pid| domains.get(&pid));
        let state = DomainState::from_genesis_with_replay(record, users, parent, replay_prefix)?;
        domains.insert(dom_id, state);
    }
    Ok(cid)
}
