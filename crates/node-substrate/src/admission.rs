//! Atomic control application, retroactive phase-seal/preemption eviction,
//! Group Commit record admission, and read-only dry-run control previews over
//! normalized ACID KV rows (`RawStorePort`).

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use replica_kernel::{
    AcceptOutcome, AcceptPlan, AccessDomainId, AdmissionContextView, AdmissionOrigin, BlobChunkId,
    BoundedCanonicalSet, ControlApplyDelta, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainState, JoinGrantSpec, KernelError, LocalWorkEntry,
    MAX_MERGEABLE_PARENTS, ObjectHeadStateV1, ObjectId, PhaseSecret, RecordAdmissionState,
    RecordId, RecordMetaV1, RefScope, Role, SignedRecordV1, UserControlOp, UserControlRecordV1,
    UserId, WireValue, certified_replay_prefix_ids, plan_object_eviction, validate_phase_secret,
    verify_and_plan_accept,
};
use tokio::sync::oneshot;

use crate::hal::{HalError, KvWriteOp};
use crate::lifecycle::{LocalNode, NodeError};
use crate::local_kv::FabricKvOp;
use crate::store_schema::{
    MAX_COALESCED_ADMIT_BATCH, NS_BLOB_REFCOUNTS, NS_DOMAINS, NS_LOCAL_WORKS, NS_OBJECTS,
    NS_PENDING_DEPS, NS_PHASE_RECORDS, NS_PHASE_SECRETS, NS_RECORD_INDEX, NS_RECORDS,
    NS_REJECTED_RECORDS, NS_USERS, StoredPendingDepV1, StoredRecordRowV1, blob_refcount_key,
    decode_u64_meta, domain_control_key, encode_local_work, encode_u64_meta, object_head_key,
    parse_phase_record_key, phase_record_key, phase_record_prefix, phase_secret_key,
    record_index_key, record_object_prefix, record_row_key, seal_object_head_row,
    seal_phase_secret_row, user_control_key,
};

pub(crate) struct QueuedAdmitItem {
    pub(crate) record: SignedRecordV1,
    pub(crate) origin: AdmissionOrigin,
    pub(crate) fabric_ops_on_admit: Vec<FabricKvOp>,
    pub(crate) reply: oneshot::Sender<Result<AcceptOutcome, NodeError>>,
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
        let (record, staged_state) = {
            let guard = self.lock_inner()?;
            let dev = &guard.unlocked()?.local_device;
            let mut st = guard.users.get(&dev.user_id()).cloned().unwrap_or_default();
            let next_u_seq = st.next_seq();
            let prev_hash = st.head_hash();
            let record =
                UserControlRecordV1::sign_by_device_with_prev(dev, next_u_seq, prev_hash, op);
            st.apply(record.clone())?;
            (record, st)
        };

        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_USERS,
            key: user_control_key(record.user, record.seq),
            value: Bytes::from(record.to_canonical_bytes()),
        }])
        .await?;

        let mut guard = self.lock_inner()?;
        guard.users.insert(record.user, staged_state);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(record)
    }

    pub async fn apply_user_control(&self, record: UserControlRecordV1) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (already_present, old_len, staged_state) = {
            let guard = self.lock_inner()?;
            let existing = guard.users.get(&record.user).cloned().unwrap_or_default();
            let old_len = existing.records().len();
            let already = existing
                .records()
                .get(usize::try_from(record.seq).unwrap_or(usize::MAX))
                .is_some_and(|r| r == &record);
            let mut st = existing;
            st.apply(record.clone())?;
            (already, old_len, st)
        };
        if already_present {
            return Ok(());
        }

        let new_len = staged_state.records().len();
        let mut ops = Vec::with_capacity(1 + old_len.saturating_sub(new_len));
        ops.push(KvWriteOp::Put {
            ns: NS_USERS,
            key: user_control_key(record.user, record.seq),
            value: Bytes::from(record.to_canonical_bytes()),
        });
        for stale_seq in new_len..old_len {
            ops.push(KvWriteOp::Delete {
                ns: NS_USERS,
                key: user_control_key(record.user, stale_seq as u64),
            });
        }
        self.persist_batch_durable(ops).await?;

        let mut guard = self.lock_inner()?;
        guard.users.insert(record.user, staged_state);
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

        let domain_id = record.domain;
        let cid = record.control_id();

        let (already_present, staged_domain, delta_opt, staged_children, store_id, master_key_opt) = {
            let guard = self.lock_inner()?;
            let mk_opt = guard.unlocked().ok().map(|u| u.master_key.clone());
            if let Some(existing) = guard.domains.get(&domain_id) {
                if existing.has_control(cid) {
                    (
                        true,
                        existing.clone(),
                        None,
                        Vec::new(),
                        guard.store_id,
                        mk_opt,
                    )
                } else {
                    let parent = guard.parent_domain_of(existing);
                    let mut staged = existing.clone();
                    let delta = staged.apply_control_mode(
                        record.clone(),
                        &guard.users,
                        parent,
                        replay_prefix,
                    )?;
                    let mut children = Vec::new();
                    for (&child_id, child_state) in &guard.domains {
                        if child_state.genesis().parent_domain() == Some(domain_id) {
                            let mut staged_child = child_state.clone();
                            let child_delta = staged_child.refresh_with_parent(Some(&staged));
                            children.push((child_id, staged_child, child_delta));
                        }
                    }
                    (false, staged, Some(delta), children, guard.store_id, mk_opt)
                }
            } else {
                let parent_id = match &record.op {
                    DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                    _ => return Err(KernelError::UnknownDomain.into()),
                };
                let parent = parent_id.and_then(|pid| guard.domains.get(&pid));
                let staged = DomainState::from_genesis_with_replay(
                    record.clone(),
                    &guard.users,
                    parent,
                    replay_prefix,
                )?;
                (false, staged, None, Vec::new(), guard.store_id, mk_opt)
            }
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        if !already_present {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_DOMAINS,
                key: domain_control_key(domain_id, record.depth, cid),
                value: Bytes::from(record.to_canonical_bytes()),
            });
        }

        // Track post-commit in-memory cache/pending updates for retroactive eviction across both
        // `domain_id` and any `ManagedChild` domains invalidated by parent refresh.
        let mut evicted_cache_heads: BTreeMap<
            (AccessDomainId, ObjectId),
            Option<ObjectHeadStateV1>,
        > = BTreeMap::new();
        let mut evicted_record_keys: Vec<(AccessDomainId, ObjectId, RecordId)> = Vec::new();
        let mut cascade_rejected_pending: BTreeSet<RecordId> = BTreeSet::new();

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
                &store_id,
                master_key,
                &mut kv_ops,
                &mut domain_heads,
                &mut domain_keys,
                &mut cascade_rejected_pending,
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
                    &store_id,
                    master_key,
                    &mut kv_ops,
                    &mut child_heads,
                    &mut child_keys,
                    &mut cascade_rejected_pending,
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

        if !already_present {
            let mut guard = self.lock_inner()?;
            guard.domains.insert(domain_id, staged_domain);
            for (child_id, staged_child, _) in staged_children {
                guard.domains.insert(child_id, staged_child);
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
        }

        Ok(cid)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "eviction planner stages atomic KV ops and exact in-memory cache deltas"
    )]
    async fn plan_domain_control_eviction_ops(
        &self,
        domain_id: AccessDomainId,
        delta: &ControlApplyDelta,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        kv_ops: &mut Vec<KvWriteOp>,
        evicted_cache_heads: &mut BTreeMap<ObjectId, Option<ObjectHeadStateV1>>,
        evicted_record_keys: &mut Vec<(ObjectId, RecordId)>,
        cascade_rejected_pending: &mut BTreeSet<RecordId>,
    ) -> Result<(), NodeError> {
        let invalidated: BTreeSet<DomainControlId> =
            delta.newly_invalidated_phases.iter().copied().collect();

        // 1. Discover ONLY objects touched by invalidated or newly sealed phases via `NS_PHASE_RECORDS`.
        let mut affected_objects = BTreeSet::new();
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
                    affected_objects.insert(oid);
                }
            }
        }

        // 2. For each affected object, load verified head + records and invoke pure `plan_object_eviction`.
        let mut blob_deltas: BTreeMap<BlobChunkId, i64> = BTreeMap::new();
        let mut all_evicted_rids: BTreeSet<RecordId> = BTreeSet::new();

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

            let Some(evict) = plan_object_eviction(
                &head,
                &all_metas,
                &invalidated,
                &delta.updated_sealed_phases,
            ) else {
                continue;
            };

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
                }
                kv_ops.push(KvWriteOp::Put {
                    ns: NS_REJECTED_RECORDS,
                    key: rid.as_bytes().to_vec(),
                    value: Bytes::from_static(&[1]),
                });
            }

            match evict.updated_head {
                Some(new_head) => {
                    let mut nonce = [0u8; 24];
                    self.env.fill_random(&mut nonce);
                    let sealed = seal_object_head_row(master_key, store_id, nonce, &new_head)?;
                    kv_ops.push(KvWriteOp::Put {
                        ns: NS_OBJECTS,
                        key: object_head_key(domain_id, obj_id),
                        value: sealed,
                    });
                    evicted_cache_heads.insert(obj_id, Some(new_head));
                }
                None => {
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_OBJECTS,
                        key: object_head_key(domain_id, obj_id),
                    });
                    evicted_cache_heads.insert(obj_id, None);
                }
            }
        }

        // 3. Reject pending records in invalidated/sealed phases + transitive waiting descendants.
        {
            let guard = self.lock_inner()?;
            let mut queue: Vec<RecordId> = all_evicted_rids.iter().copied().collect();
            for (&rid, dep) in &guard.pending_deps {
                if dep.domain != domain_id {
                    continue;
                }
                let bad = invalidated.contains(&dep.policy_phase)
                    || delta
                        .updated_sealed_phases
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

        // 4. Materialize `NS_BLOB_REFCOUNTS` updates for all non-zero eviction deltas.
        blob_deltas.retain(|_, v| *v != 0);
        if !blob_deltas.is_empty() {
            let mut map = BTreeMap::new();
            for (cid, d) in blob_deltas {
                map.insert((domain_id, cid), d);
            }
            self.append_blob_refcount_kv_ops(&map, kv_ops).await?;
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
            let existing = guard.phase_secrets.get(&(domain, phase));
            let is_new = validate_phase_secret(dom, phase, &secret, existing)?;
            // Any pending dependency waiting solely on this phase secret (`missing_parents` empty)
            // is unblocked once the secret is persisted; clear stale tombstones atomically so an
            // un-replayed or malformed ciphertext can never permanently paralyze GC.
            let stale_pending: Vec<RecordId> = guard
                .pending_deps
                .iter()
                .filter_map(|(&rid, dep)| {
                    (dep.domain == domain
                        && dep.policy_phase == phase
                        && dep.missing_parents.is_empty())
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
                guard.phase_secrets.insert((domain, phase), secret);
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

    /// Pure read-only dry-run applying `controls` against cloned control chains without
    /// mutating `LocalNode` or `RawStorePort`, returning `user`'s resulting effective role.
    pub fn preview_domain_controls_effective_role(
        &self,
        domain: AccessDomainId,
        controls: &[DomainControlRecordV1],
        user: UserId,
    ) -> Result<Option<Role>, NodeError> {
        let (users, mut domains) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            (guard.users.clone(), guard.domains.clone())
        };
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
        let (mut users, mut domains) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            (guard.users.clone(), guard.domains.clone())
        };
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
                    dc.key_distribution.as_deref()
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
                let batch_res = self.admit_entries_locked(entries, Vec::new()).await;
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

        let mut overlay = BatchOverlay::default();
        let outcome = self
            .stage_one_record(record, origin, &store_id, &master_key, &mut overlay)
            .await?;

        let extra_fabric_ops = ops_for_outcome(&outcome);
        self.commit_overlay_locked(overlay, extra_fabric_ops, &store_id, &master_key)
            .await?;
        Ok(outcome)
    }

    async fn admit_entries_locked(
        &self,
        entries: Vec<PreparedAdmitEntry>,
        batch_fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<AcceptOutcome>, NodeError> {
        self.check_commit_healthy()?;
        let (store_id, master_key) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (guard.store_id, unlocked.master_key.clone())
        };

        let mut overlay = BatchOverlay::default();
        let mut outcomes = Vec::with_capacity(entries.len());

        for entry in entries {
            let outcome = self
                .stage_one_record(
                    entry.record,
                    entry.origin,
                    &store_id,
                    &master_key,
                    &mut overlay,
                )
                .await?;
            if matches!(outcome, AcceptOutcome::Admitted { .. }) {
                overlay.kv_ops.extend(
                    entry
                        .fabric_ops_on_admit
                        .into_iter()
                        .map(FabricKvOp::into_kv_op),
                );
            }
            outcomes.push(outcome);
        }

        self.commit_overlay_locked(overlay, batch_fabric_ops, &store_id, &master_key)
            .await?;
        Ok(outcomes)
    }

    async fn stage_one_record(
        &self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
        store_id: &[u8; 32],
        master_key: &[u8; 32],
        overlay: &mut BatchOverlay,
    ) -> Result<AcceptOutcome, NodeError> {
        let domain_id = record.context.domain;
        let object_id = record.context.object;
        let record_id = record.record_id();

        // 1. Resolve current object head (overlay -> LRU -> NS_OBJECTS).
        let current_head: Option<ObjectHeadStateV1> =
            if let Some(h) = overlay.heads.get(&(domain_id, object_id)) {
                Some(h.clone())
            } else {
                self.load_object_head_cached(domain_id, object_id).await?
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

        // 3. Run pure synchronous single-step verifier under a brief hot-state lock.
        let plan = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let domain = guard.domains.get(&domain_id);
            let parent_domain = domain.and_then(|d| guard.parent_domain_of(d));
            let author_user = guard.users.get(&record.context.author.user);
            let phase_secret = guard
                .phase_secrets
                .get(&(domain_id, record.context.policy_phase));
            let view = AdmissionContextView {
                domain,
                parent_domain,
                author_user,
                phase_secret,
                object_head: current_head.as_ref(),
                existing_record_state,
                parent_states: &parent_states,
                parent_metas: &parent_metas,
            };
            verify_and_plan_accept(&view, record, origin)
        };

        let outcome = plan.to_outcome();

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

                for (&cid, &d) in &delta.blob_refcount_deltas {
                    let entry = overlay.blob_deltas.entry((domain_id, cid)).or_insert(0);
                    *entry = entry.saturating_add(d);
                }

                overlay
                    .heads
                    .insert((domain_id, object_id), delta.updated_head);
                overlay
                    .record_metas
                    .insert((domain_id, object_id, rid), delta.meta);
                overlay
                    .record_states
                    .insert(rid, (RecordAdmissionState::Admitted, Some(scope)));
                overlay.mutated_state = true;
            }
        }

        Ok(outcome)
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

        // Coalesce each modified `ObjectHeadStateV1` into ONE AEAD-sealed `NS_OBJECTS` row write.
        for (&(dom, obj), head) in &overlay.heads {
            let mut nonce = [0u8; 24];
            self.env.fill_random(&mut nonce);
            let sealed = seal_object_head_row(master_key, store_id, nonce, head)?;
            overlay.kv_ops.push(KvWriteOp::Put {
                ns: NS_OBJECTS,
                key: object_head_key(dom, obj),
                value: sealed,
            });
        }

        // Materialize exact non-zero `NS_BLOB_REFCOUNTS` updates in ONE batched `multi_get`.
        overlay.blob_deltas.retain(|_, v| *v != 0);
        if !overlay.blob_deltas.is_empty() {
            self.append_blob_refcount_kv_ops(&overlay.blob_deltas, &mut overlay.kv_ops)
                .await?;
        }

        if !overlay.kv_ops.is_empty() {
            self.persist_batch_durable(overlay.kv_ops).await?;
        }

        if overlay.mutated_state {
            let mut guard = self.lock_inner()?;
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
            if let Ok(unlocked) = guard.unlocked_mut() {
                for (key, head) in overlay.heads {
                    unlocked.object_cache.insert(key, head);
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

    async fn append_blob_refcount_kv_ops(
        &self,
        deltas: &BTreeMap<(AccessDomainId, BlobChunkId), i64>,
        kv_ops: &mut Vec<KvWriteOp>,
    ) -> Result<(), NodeError> {
        let keys: Vec<Vec<u8>> = deltas
            .keys()
            .map(|&(dom, cid)| blob_refcount_key(dom, cid))
            .collect();
        let existing_vals = self.store.multi_get(NS_BLOB_REFCOUNTS, &keys).await?;

        for (((&(_dom, _cid), &delta), key), existing_opt) in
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
            } else if cur > 0 {
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_BLOB_REFCOUNTS,
                    key,
                });
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct BatchOverlay {
    heads: BTreeMap<(AccessDomainId, ObjectId), ObjectHeadStateV1>,
    record_metas: BTreeMap<(AccessDomainId, ObjectId, RecordId), RecordMetaV1>,
    record_states: BTreeMap<RecordId, (RecordAdmissionState, Option<RefScope>)>,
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
