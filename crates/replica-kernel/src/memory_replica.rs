//! Lightweight pure in-memory reference driver over `authority` and `causal` single-step
//! transitions (`verify_and_plan_accept` + `plan_object_eviction`).
//!
//! Used by unit tests, $7!$ arrival-order exhaustive convergence proofs, and stateful fuzzing
//! to verify the pure single-step kernel contract without storage/WAL/GC infrastructure.

use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    AccessDomainId, BlobChunkId, ContentHash, DomainControlId, ObjectId, PhaseSecret, RecordId,
    UserId, derive_phase_secret_commit,
};

use std::sync::Arc;

use crate::authority::{
    ControlApplyDelta, DomainControlOp, DomainControlRecordV1, DomainState, ObjectFrontierTipV1,
    PhaseFrontierSeal,
};
use crate::causal::{
    AcceptOutcome, AcceptPlan, AdmissionContextView, AdmissionOrigin, LocalWorkEntry,
    ObjectHeadStateV1, RecordAdmissionState, RecordMetaV1, RecordPlaintextV1, SignedRecordV1,
    can_user_edit_object, harvest_sealed_frontier_witnesses, plan_object_eviction,
    validate_phase_secret, verify_and_plan_accept,
};
use crate::error::KernelError;
use crate::identity::{UserControlRecordV1, UserControlState};

/// Minimal pure in-memory replica implementing the exact state-delta protocol expected of the storage substrate.
#[derive(Clone, Default)]
pub struct MemoryReplica {
    users: BTreeMap<UserId, UserControlState>,
    domains: BTreeMap<AccessDomainId, DomainState>,
    phase_secrets: BTreeMap<(AccessDomainId, DomainControlId), PhaseSecret>,
    phase_secrets_by_commit: BTreeMap<(AccessDomainId, ContentHash), PhaseSecret>,
    object_heads: BTreeMap<(AccessDomainId, ObjectId), ObjectHeadStateV1>,
    records: BTreeMap<
        (AccessDomainId, ObjectId, RecordId),
        (SignedRecordV1, RecordPlaintextV1, RecordMetaV1),
    >,
    phase_objects: BTreeMap<(AccessDomainId, DomainControlId), BTreeSet<ObjectId>>,
    blob_refcounts: BTreeMap<(AccessDomainId, BlobChunkId), u64>,
    record_states: BTreeMap<RecordId, RecordAdmissionState>,
    record_scopes: BTreeMap<RecordId, crate::causal::RefScope>,
    pending_parent_deps: BTreeMap<RecordId, Vec<RecordId>>,
    waiting_children_by_parent: BTreeMap<RecordId, BTreeSet<RecordId>>,
    /// Authenticated transient `(RecordId -> parents)` witness edges reachable backward from
    /// active `PhaseFrontierSeal` tips for out-of-order sealed-phase replay.
    sealed_witness_parents: BTreeMap<(AccessDomainId, ObjectId), BTreeMap<RecordId, Vec<RecordId>>>,
    local_works: Vec<LocalWorkEntry>,
}

impl MemoryReplica {
    pub fn user(&self, user: UserId) -> Option<&UserControlState> {
        self.users.get(&user)
    }

    pub fn domain(&self, domain: AccessDomainId) -> Option<&DomainState> {
        self.domains.get(&domain)
    }

    pub fn object_head(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> Option<&ObjectHeadStateV1> {
        self.object_heads.get(&(domain, object))
    }

    pub fn record_meta(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        rid: RecordId,
    ) -> Option<&RecordMetaV1> {
        self.records.get(&(domain, object, rid)).map(|(_, _, m)| m)
    }

    pub fn record_state(&self, rid: RecordId) -> Option<RecordAdmissionState> {
        self.record_states.get(&rid).copied()
    }

    pub fn local_works(&self) -> &[LocalWorkEntry] {
        &self.local_works
    }

    pub fn domain_live_blob_chunks(&self, domain: AccessDomainId) -> BTreeSet<BlobChunkId> {
        let start = (domain, BlobChunkId::from_bytes([0u8; 32]));
        let end = (domain, BlobChunkId::from_bytes([0xFF; 32]));
        self.blob_refcounts
            .range(start..=end)
            .map(|(&(_, cid), _)| cid)
            .collect()
    }

    pub fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> bool {
        let Some(dom) = self.domains.get(&domain) else {
            return false;
        };
        let parent = dom
            .genesis()
            .parent_domain()
            .and_then(|pid| self.domains.get(&pid));
        let Some(head) = self.object_heads.get(&(domain, object)) else {
            return false;
        };
        can_user_edit_object(dom, parent, &head.genesis, user)
    }

    pub fn admitted_records_in_phase(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
    ) -> Vec<RecordId> {
        let mut out = Vec::new();
        if let Some(objs) = self.phase_objects.get(&(domain, phase)) {
            for &oid in objs {
                let start = (domain, oid, RecordId::from_bytes([0u8; 32]));
                let end = (domain, oid, RecordId::from_bytes([0xFF; 32]));
                for (&(_, _, rid), (_, _, meta)) in self.records.range(start..=end) {
                    if meta.policy_phase == phase {
                        out.push(rid);
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Computes compact per-object causal frontier tips covering all admitted records in `phases`.
    pub fn admitted_frontier_tips_in_phases(
        &self,
        domain: AccessDomainId,
        phases: &BTreeSet<DomainControlId>,
    ) -> Vec<ObjectFrontierTipV1> {
        let mut objects = BTreeSet::new();
        for &phase in phases {
            if let Some(objs) = self.phase_objects.get(&(domain, phase)) {
                objects.extend(objs.iter().copied());
            }
        }
        let mut out = Vec::new();
        for oid in objects {
            let start = (domain, oid, RecordId::from_bytes([0u8; 32]));
            let end = (domain, oid, RecordId::from_bytes([0xFF; 32]));
            let mut in_phases: BTreeSet<RecordId> = BTreeSet::new();
            let mut referenced_parents: BTreeSet<RecordId> = BTreeSet::new();
            for (&(_, _, rid), (_, _, meta)) in self.records.range(start..=end) {
                if phases.contains(&meta.policy_phase) {
                    in_phases.insert(rid);
                    for &p in meta.parents.iter() {
                        referenced_parents.insert(p);
                    }
                }
            }
            for rid in in_phases {
                if !referenced_parents.contains(&rid) {
                    out.push(ObjectFrontierTipV1 {
                        object: oid,
                        tip: rid,
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn apply_user_control(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        self.users.entry(record.user).or_default().apply(record)
    }

    fn resolve_phase_secret(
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

    pub fn register_phase_secret(
        &mut self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<(), KernelError> {
        let dom = self
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        let existing = self.resolve_phase_secret(domain, phase);
        if validate_phase_secret(dom, phase, &secret, existing)? {
            let commit = derive_phase_secret_commit(domain, &secret);
            self.phase_secrets_by_commit
                .entry((domain, commit))
                .or_insert_with(|| secret.clone());
            self.phase_secrets.insert((domain, phase), secret);
        }
        Ok(())
    }

    pub fn apply_domain_control(
        &mut self,
        record: DomainControlRecordV1,
    ) -> Result<ControlApplyDelta, KernelError> {
        self.apply_domain_control_mode(record, false)
    }

    pub fn apply_domain_control_mode(
        &mut self,
        record: DomainControlRecordV1,
        replay_prefix: bool,
    ) -> Result<ControlApplyDelta, KernelError> {
        let domain_id = record.domain;
        let delta = if let Some(mut existing) = self.domains.remove(&domain_id) {
            let parent = existing
                .genesis()
                .parent_domain()
                .and_then(|pid| self.domains.get(&pid));
            let res = existing.apply_control_mode(record, &self.users, parent, replay_prefix);
            self.domains.insert(domain_id, existing);
            let delta = res?;
            if delta.requires_record_reconciliation() {
                self.reconcile_domain_records(domain_id, &delta);
            }
            // Refresh any ManagedChild domains pointing to `domain_id`.
            let child_ids: Vec<AccessDomainId> = self
                .domains
                .iter()
                .filter_map(|(&id, d)| {
                    (d.genesis().parent_domain() == Some(domain_id)).then_some(id)
                })
                .collect();
            for cid in child_ids {
                if let Some(mut child) = self.domains.remove(&cid) {
                    let parent_ref = self.domains.get(&domain_id);
                    let child_delta = child.refresh_with_parent(parent_ref);
                    self.domains.insert(cid, child);
                    if let Some(cd) = child_delta
                        && cd.requires_record_reconciliation()
                    {
                        self.reconcile_domain_records(cid, &cd);
                    }
                }
            }
            delta
        } else {
            let parent_id = match &record.op {
                DomainControlOp::Genesis { spec, .. } => spec.parent_domain(),
                _ => return Err(KernelError::UnknownDomain),
            };
            let parent = parent_id.and_then(|pid| self.domains.get(&pid));
            let state =
                DomainState::from_genesis_with_replay(record, &self.users, parent, replay_prefix)?;
            let cid = state.genesis_id();
            let post_members: BTreeSet<UserId> = state.members().keys().copied().collect();
            let delta = ControlApplyDelta {
                control_id: cid,
                newly_invalidated_phases: Vec::new(),
                updated_sealed_phases: BTreeMap::new(),
                rotation_context: crate::key_distribution::RotationContext {
                    domain: domain_id,
                    parents_digest: crate::key_distribution::derive_parents_digest(&[]),
                    owner_epoch: state.owner_epoch(),
                    requires_rotation: true,
                    invalidates_admin_state: false,
                    owner: state.current_owner(),
                    post_members: post_members.clone(),
                    revoked_users: BTreeSet::new(),
                    added_users: post_members,
                },
            };
            self.domains.insert(domain_id, state);
            delta
        };
        Ok(delta)
    }

    /// Harvests authenticated backward `(RecordId -> parents)` witness edges from a batch of
    /// candidate records for any currently frontier-sealed phase, returning the count of newly
    /// learned witness edges (and running retroactive eviction on any affected object).
    pub fn harvest_sealed_witnesses(&mut self, candidates: &[SignedRecordV1]) -> usize {
        let mut by_dom_obj: BTreeMap<(AccessDomainId, ObjectId), Vec<&SignedRecordV1>> =
            BTreeMap::new();
        for rec in candidates {
            by_dom_obj
                .entry((rec.context.domain, rec.context.object))
                .or_default()
                .push(rec);
        }
        let mut total_harvested = 0usize;
        for ((domain_id, object_id), recs) in by_dom_obj {
            let seals: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> = self
                .domains
                .get(&domain_id)
                .map(|d| {
                    d.sealed_phases()
                        .iter()
                        .filter(|(_, s)| s.object_has_frontier(object_id))
                        .map(|(&p, s)| (p, Arc::clone(s)))
                        .collect()
                })
                .unwrap_or_default();
            if seals.is_empty() {
                continue;
            }
            let start = (domain_id, object_id, RecordId::from_bytes([0u8; 32]));
            let end = (domain_id, object_id, RecordId::from_bytes([0xFF; 32]));
            let admitted_parents: BTreeMap<RecordId, Vec<RecordId>> = self
                .records
                .range(start..=end)
                .map(|(&(_, _, rid), (_, _, m))| (rid, m.parents.as_slice().to_vec()))
                .collect();
            let witness_entry = self
                .sealed_witness_parents
                .entry((domain_id, object_id))
                .or_default();
            let mut obj_harvested = 0usize;
            for seal in seals.values() {
                obj_harvested = obj_harvested.saturating_add(harvest_sealed_frontier_witnesses(
                    seal,
                    object_id,
                    &admitted_parents,
                    &recs,
                    witness_entry,
                ));
            }
            if witness_entry.is_empty() {
                self.sealed_witness_parents.remove(&(domain_id, object_id));
            }
            if obj_harvested > 0 {
                total_harvested = total_harvested.saturating_add(obj_harvested);
                self.reconcile_single_object(domain_id, object_id, &BTreeSet::new(), &seals);
            }
        }
        total_harvested
    }

    pub fn accept_record(
        &mut self,
        record: SignedRecordV1,
        origin: AdmissionOrigin,
    ) -> AcceptOutcome {
        let domain_id = record.context.domain;
        let object_id = record.context.object;
        let record_id = record.record_id();

        // Harvest authenticated parent-witness edges when `policy_phase` is frontier-sealed so
        // out-of-order top-down or bottom-up sealed replay resolves `⋂ past(F_i[object])`.
        let mut harvested_witnesses = 0usize;
        let sealed_membership = if let Some(seal) = self
            .domains
            .get(&domain_id)
            .and_then(|d| d.sealed_phases().get(&record.context.policy_phase))
            .cloned()
        {
            let start = (domain_id, object_id, RecordId::from_bytes([0u8; 32]));
            let end = (domain_id, object_id, RecordId::from_bytes([0xFF; 32]));
            let admitted_parents: BTreeMap<RecordId, Vec<RecordId>> = self
                .records
                .range(start..=end)
                .map(|(&(_, _, rid), (_, _, m))| (rid, m.parents.as_slice().to_vec()))
                .collect();
            let witness_entry = self
                .sealed_witness_parents
                .entry((domain_id, object_id))
                .or_default();
            harvested_witnesses = harvest_sealed_frontier_witnesses(
                &seal,
                object_id,
                &admitted_parents,
                &[&record],
                witness_entry,
            );
            let eval = seal.evaluate_object(object_id, |rid| {
                admitted_parents
                    .get(&rid)
                    .or_else(|| witness_entry.get(&rid))
                    .map(Vec::as_slice)
            });
            if witness_entry.is_empty() {
                self.sealed_witness_parents.remove(&(domain_id, object_id));
            }
            Some(eval.membership(record_id))
        } else {
            None
        };

        let domain = self.domains.get(&domain_id);
        let parent_domain = domain
            .and_then(|d| d.genesis().parent_domain())
            .and_then(|pid| self.domains.get(&pid));
        let author_user = self.users.get(&record.context.author.user);
        let phase_secret = self.resolve_phase_secret(domain_id, record.context.policy_phase);
        let object_head = self.object_heads.get(&(domain_id, object_id));
        let object_core = object_head.map(ObjectHeadStateV1::core);
        let existing_record_state = self
            .record_states
            .get(&record_id)
            .copied()
            .map(|st| (st, self.record_scopes.get(&record_id).copied()));

        let mut parent_states = BTreeMap::new();
        let mut parent_metas = BTreeMap::new();
        let mut parent_active_refs = BTreeMap::new();
        for &p in record.context.parents.iter() {
            if let Some(&st) = self.record_states.get(&p) {
                parent_states.insert(p, st);
            }
            if let Some((_, _, meta)) = self.records.get(&(domain_id, object_id, p)) {
                if let Some(head) = object_head
                    && let Some(refs) = head.active_refs.get(&(meta.scope, p))
                {
                    parent_active_refs.insert((meta.scope, p), refs.clone());
                }
                parent_metas.insert(p, meta.clone());
            }
        }
        if let Some(core) = &object_core
            && let Some(gid) = core.genesis_active_ref_id
            && let Some(head) = object_head
            && let Some(refs) = head
                .active_refs
                .get(&(crate::causal::RefScope::Object, gid))
        {
            parent_active_refs.insert((crate::causal::RefScope::Object, gid), refs.clone());
        }

        let view = AdmissionContextView {
            domain,
            parent_domain,
            author_user,
            phase_secret,
            object_core: object_core.as_ref(),
            existing_record_state,
            parent_states: &parent_states,
            parent_metas: &parent_metas,
            parent_active_refs: &parent_active_refs,
            sealed_membership,
        };
        let plan = verify_and_plan_accept(&view, record, origin);
        let outcome = plan.to_outcome();

        match plan {
            AcceptPlan::AlreadyAdmitted { .. } | AcceptPlan::PendingTransient { .. } => {}
            AcceptPlan::PendingRecorded {
                record_id,
                domain,
                policy_phase,
                missing_parents,
            } => {
                self.mark_pending_dependency(record_id, domain, policy_phase, missing_parents);
            }
            AcceptPlan::LocalWork(entry) => {
                self.local_works.push(*entry);
            }
            AcceptPlan::Rejected { record_id, .. } => {
                self.mark_deterministically_rejected(record_id);
            }
            AcceptPlan::Admit(delta) => {
                self.clear_pending_entry(delta.record_id);
                if let Some(wmap) = self.sealed_witness_parents.get_mut(&(domain_id, object_id)) {
                    wmap.remove(&delta.record_id);
                    if wmap.is_empty() {
                        self.sealed_witness_parents.remove(&(domain_id, object_id));
                    }
                }
                self.record_states
                    .insert(delta.record_id, RecordAdmissionState::Admitted);
                self.record_scopes.insert(delta.record_id, delta.meta.scope);
                self.apply_blob_refcount_deltas(domain_id, &delta.blob_refcount_deltas);
                self.phase_objects
                    .entry((domain_id, delta.meta.policy_phase))
                    .or_default()
                    .insert(object_id);
                if let Some(existing_head) = self.object_heads.get_mut(&(domain_id, object_id)) {
                    existing_head.apply_accept_delta(&delta);
                } else {
                    self.object_heads.insert(
                        (domain_id, object_id),
                        ObjectHeadStateV1::from_first_accept_delta(&delta),
                    );
                }
                self.records.insert(
                    (domain_id, object_id, delta.record_id),
                    (*delta.record, *delta.plaintext, delta.meta),
                );
                // If admitting this record completed any previously-unresolved `PhaseFrontierSeal`
                // clause for `object_id`, immediately run retroactive eviction on `object_id` so
                // previously-admitted out-of-seal siblings are evicted identically across all orders!
                let active_seals: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> = self
                    .domains
                    .get(&domain_id)
                    .map(|d| {
                        d.sealed_phases()
                            .iter()
                            .filter(|(_, s)| s.object_has_frontier(object_id))
                            .map(|(&p, s)| (p, Arc::clone(s)))
                            .collect()
                    })
                    .unwrap_or_default();
                if !active_seals.is_empty() {
                    self.reconcile_single_object(
                        domain_id,
                        object_id,
                        &BTreeSet::new(),
                        &active_seals,
                    );
                }
            }
        }

        if harvested_witnesses > 0 && !matches!(outcome, AcceptOutcome::Admitted { .. }) {
            let active_seals: BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>> = self
                .domains
                .get(&domain_id)
                .map(|d| {
                    d.sealed_phases()
                        .iter()
                        .filter(|(_, s)| s.object_has_frontier(object_id))
                        .map(|(&p, s)| (p, Arc::clone(s)))
                        .collect()
                })
                .unwrap_or_default();
            if !active_seals.is_empty() {
                self.reconcile_single_object(domain_id, object_id, &BTreeSet::new(), &active_seals);
            }
        }

        outcome
    }

    fn apply_blob_refcount_deltas(
        &mut self,
        domain: AccessDomainId,
        deltas: &BTreeMap<BlobChunkId, i64>,
    ) {
        for (&cid, &d) in deltas {
            let key = (domain, cid);
            if d > 0 {
                let inc = u64::try_from(d).unwrap_or(0);
                let cur = self.blob_refcounts.entry(key).or_insert(0);
                *cur = cur.saturating_add(inc);
            } else if d < 0 {
                let dec = d.unsigned_abs();
                if let Some(cur) = self.blob_refcounts.get_mut(&key) {
                    *cur = cur.saturating_sub(dec);
                    if *cur == 0 {
                        self.blob_refcounts.remove(&key);
                    }
                }
            }
        }
    }

    fn reconcile_single_object(
        &mut self,
        domain_id: AccessDomainId,
        obj_id: ObjectId,
        invalidated: &BTreeSet<DomainControlId>,
        sealed_phases: &BTreeMap<DomainControlId, Arc<PhaseFrontierSeal>>,
    ) {
        let Some(head) = self.object_heads.get(&(domain_id, obj_id)).cloned() else {
            return;
        };
        let start = (domain_id, obj_id, RecordId::from_bytes([0u8; 32]));
        let end = (domain_id, obj_id, RecordId::from_bytes([0xFF; 32]));
        let all_metas: BTreeMap<RecordId, RecordMetaV1> = self
            .records
            .range(start..=end)
            .map(|(&(_, _, rid), (_, _, m))| (rid, m.clone()))
            .collect();
        let empty_witnesses = BTreeMap::new();
        let witness_ref = self
            .sealed_witness_parents
            .get(&(domain_id, obj_id))
            .unwrap_or(&empty_witnesses);
        let Some(evict) =
            plan_object_eviction(&head, &all_metas, witness_ref, invalidated, sealed_phases)
        else {
            return;
        };
        // Preserve parent-witness edges for any evicted record that is still referenced backward
        // from an active frontier tip (e.g. a concurrent sealer tip excluded by clause intersection).
        let mut needed_witnesses = BTreeSet::new();
        for seal in sealed_phases.values() {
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
                    } else if let Some(parents) = witness_ref.get(&cur) {
                        for &p in parents {
                            if !needed_witnesses.contains(&p) {
                                stack.push(p);
                            }
                        }
                    }
                }
            }
        }
        let preserved: Vec<(RecordId, Vec<RecordId>)> = evict
            .evicted_record_ids
            .iter()
            .filter(|rid| needed_witnesses.contains(rid))
            .filter_map(|rid| {
                all_metas
                    .get(rid)
                    .map(|m| (*rid, m.parents.as_slice().to_vec()))
            })
            .collect();
        if !preserved.is_empty() {
            let entry = self
                .sealed_witness_parents
                .entry((domain_id, obj_id))
                .or_default();
            for (rid, parents) in preserved {
                entry.insert(rid, parents);
            }
        }
        self.apply_blob_refcount_deltas(domain_id, &evict.blob_refcount_deltas);
        let mut evicted_ids = Vec::new();
        for rid in &evict.evicted_record_ids {
            self.records.remove(&(domain_id, obj_id, *rid));
            self.record_scopes.remove(rid);
            evicted_ids.push(*rid);
        }
        match evict.updated_head {
            Some(new_head) => {
                self.object_heads.insert((domain_id, obj_id), new_head);
            }
            None => {
                self.object_heads.remove(&(domain_id, obj_id));
            }
        }
        for rid in evicted_ids {
            self.mark_deterministically_rejected(rid);
        }
    }

    fn reconcile_domain_records(&mut self, domain_id: AccessDomainId, delta: &ControlApplyDelta) {
        let invalidated: BTreeSet<DomainControlId> =
            delta.newly_invalidated_phases.iter().copied().collect();
        let mut affected_objects = BTreeSet::new();
        for &p in invalidated.iter().chain(delta.updated_sealed_phases.keys()) {
            if let Some(objs) = self.phase_objects.get(&(domain_id, p)) {
                affected_objects.extend(objs.iter().copied());
            }
        }

        for obj_id in affected_objects {
            self.reconcile_single_object(
                domain_id,
                obj_id,
                &invalidated,
                &delta.updated_sealed_phases,
            );
        }

        // Reject any pending records whose policy_phase was invalidated or closed with an empty seal.
        let pending_to_reject: Vec<RecordId> = self
            .record_states
            .iter()
            .filter_map(|(&rid, &st)| match st {
                RecordAdmissionState::PendingDependency {
                    domain,
                    policy_phase,
                } if domain == domain_id => {
                    let bad = invalidated.contains(&policy_phase)
                        || delta
                            .updated_sealed_phases
                            .get(&policy_phase)
                            .is_some_and(|seal| seal.is_empty());
                    bad.then_some(rid)
                }
                _ => None,
            })
            .collect();
        for rid in pending_to_reject {
            self.mark_deterministically_rejected(rid);
        }
    }

    fn clear_pending_entry(&mut self, rid: RecordId) {
        if let Some(parents) = self.pending_parent_deps.remove(&rid) {
            for p in parents {
                if let Some(waiters) = self.waiting_children_by_parent.get_mut(&p) {
                    waiters.remove(&rid);
                    if waiters.is_empty() {
                        self.waiting_children_by_parent.remove(&p);
                    }
                }
            }
        }
    }

    fn mark_deterministically_rejected(&mut self, rid: RecordId) {
        let mut queue = vec![rid];
        while let Some(rejected) = queue.pop() {
            self.record_states
                .insert(rejected, RecordAdmissionState::DeterministicallyRejected);
            self.clear_pending_entry(rejected);
            if let Some(dependents) = self.waiting_children_by_parent.remove(&rejected) {
                for child in dependents {
                    self.clear_pending_entry(child);
                    queue.push(child);
                }
            }
        }
    }

    fn mark_pending_dependency(
        &mut self,
        rid: RecordId,
        domain: AccessDomainId,
        policy_phase: DomainControlId,
        missing_parents: Vec<RecordId>,
    ) {
        self.clear_pending_entry(rid);
        self.record_states.insert(
            rid,
            RecordAdmissionState::PendingDependency {
                domain,
                policy_phase,
            },
        );
        if !missing_parents.is_empty() {
            for &p in &missing_parents {
                self.waiting_children_by_parent
                    .entry(p)
                    .or_default()
                    .insert(rid);
            }
            self.pending_parent_deps.insert(rid, missing_parents);
        }
    }
}
