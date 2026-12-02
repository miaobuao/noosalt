//! Causal control DAG synchronization, sharded HPKE phase-secret exchange anchored to
//! `(parents_digest, owner_epoch)`, incremental `GrantPhaseAccess`, and Owner concurrent-tip
//! auto-merge rotation.

use std::collections::BTreeSet;

use node_substrate::{
    AccessDomainId, ContentHash, DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainState, HpkeBox, KernelError, KeyDistributionPayloadV1,
    KeyShardInclusionProofV1, NodeError, PhaseSecret, UserControlRecordV1, UserId,
    derive_parents_digest, domain_separated_hash, hpke_seal, open_grant_phase_access_envelope,
    open_key_distribution_shard, seal_grant_phase_access_envelope,
};
use zeroize::Zeroizing;

use crate::engine::{
    FabricError, FabricNode, MAX_CONTROL_SYNC_PAGES, PURPOSE_SYNC_PHASE_SECRET_AAD,
    PURPOSE_SYNC_PHASE_SECRET_INFO,
};
use crate::facade::{FabricDataPlane, FabricEvent};
use crate::wire::{
    MAX_SYNC_CONTROL_PAGE_ITEMS, MAX_SYNC_PHASE_SECRET_ENVELOPES, ObjectScope, PeerLinkReq,
    PeerLinkResp, SyncControlsResponsePayload, VerifiedFabricPeerLink,
};

/// Canonical frontier identifier for a control DAG: returns the single tip ID when linear, or a
/// collision-resistant 256-bit digest over all canonical sorted tips when concurrent branches exist.
pub(crate) fn domain_frontier_id(dom: &DomainState) -> DomainControlId {
    if dom.tips().len() == 1
        && let Some(&only) = dom.tips().iter().next()
    {
        return only;
    }
    let tips: Vec<DomainControlId> = dom.tips().iter().copied().collect();
    DomainControlId::from_bytes(*derive_parents_digest(&tips).as_bytes())
}

pub(crate) fn frontier_id_from_tips(tips: &[DomainControlId]) -> Option<DomainControlId> {
    if tips.is_empty() {
        return None;
    }
    if tips.len() == 1 {
        return Some(tips[0]);
    }
    Some(DomainControlId::from_bytes(
        *derive_parents_digest(tips).as_bytes(),
    ))
}

fn sync_phase_secret_aad(
    domain: AccessDomainId,
    phase: DomainControlId,
    recipient: DeviceRef,
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_SYNC_PHASE_SECRET_AAD,
        &[
            domain.as_bytes(),
            phase.as_bytes(),
            recipient.user.as_bytes(),
            recipient.device.as_bytes(),
        ],
    )
}

pub(crate) struct ExternalKeyFetchTask {
    pub(crate) phase_id: DomainControlId,
    pub(crate) parents_digest: ContentHash,
    pub(crate) owner_epoch: u64,
    pub(crate) commit: ContentHash,
    pub(crate) plan_root: ContentHash,
    pub(crate) shards_root: ContentHash,
}

impl FabricNode {
    pub(crate) fn seal_authorized_phase_secrets(
        &self,
        domain: AccessDomainId,
        peer: DeviceRef,
        phases: impl IntoIterator<Item = DomainControlId>,
    ) -> Result<Vec<(DomainControlId, HpkeBox)>, FabricError> {
        let mut out = Vec::new();
        let Some(dom) = self.node.domain_state(domain)? else {
            return Ok(out);
        };
        let parent_state = match dom.genesis().parent_domain() {
            Some(pid) => self.node.domain_state(pid)?,
            None => None,
        };
        if dom.has_unrotated_parent_revocation(parent_state.as_ref()) {
            return Ok(out);
        }
        if dom
            .effective_role(peer.user, parent_state.as_ref())
            .is_none()
        {
            return Ok(out);
        }
        let Some(peer_hpke) = self.node.active_device_hpke_key(peer)? else {
            return Ok(out);
        };
        let unique: BTreeSet<DomainControlId> = phases.into_iter().collect();
        let mut seen_commits: BTreeSet<ContentHash> = BTreeSet::new();
        for phase_cid in unique {
            if out.len() >= MAX_SYNC_PHASE_SECRET_ENVELOPES {
                break;
            }
            if dom.is_phase_preempted(phase_cid) {
                continue;
            }
            if let Some(commit) = dom
                .control_record_by_id(phase_cid)
                .and_then(|dc| dc.phase_secret_commit)
                && !seen_commits.insert(commit)
            {
                continue;
            }
            if let Some(secret) = self.node.domain_phase_secret(domain, phase_cid)? {
                let mut eph_seed = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *eph_seed);
                let aad = sync_phase_secret_aad(domain, phase_cid, peer);
                if let Ok(boxed) = hpke_seal(
                    &peer_hpke,
                    PURPOSE_SYNC_PHASE_SECRET_INFO,
                    &aad,
                    secret.expose_secret(),
                    *eph_seed,
                ) {
                    out.push((phase_cid, boxed));
                }
            }
        }
        Ok(out)
    }

    pub(crate) async fn register_phase_secret_with_commit_propagation(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        secret: PhaseSecret,
    ) -> Result<bool, FabricError> {
        let existed = self.node.domain_phase_secret(domain, phase)?.is_some();
        if self
            .node
            .register_phase_secret(domain, phase, secret)
            .await
            .is_ok()
        {
            return Ok(!existed);
        }
        Ok(false)
    }

    /// Returns `true` iff `head`'s control record carries a `KeyDistributionPayloadV1` that THIS
    /// responder can actually serve without falling back to single-peer `phase_secret_envelopes`.
    pub(crate) async fn responder_can_serve_head_key_dist(
        &self,
        domain: AccessDomainId,
        dom_opt: Option<&DomainState>,
    ) -> Result<bool, FabricError> {
        let Some(dom) = dom_opt else {
            return Ok(false);
        };
        let Some(head_dc) = dom.control_record_by_id(dom.head()) else {
            return Ok(false);
        };
        let Some(kdist) = head_dc.key_distribution.as_deref() else {
            return Ok(false);
        };
        match kdist {
            KeyDistributionPayloadV1::Inline { .. } => Ok(true),
            KeyDistributionPayloadV1::External { .. } => Ok(self
                .node
                .has_key_shards_for_phase(domain, head_dc.control_id())
                .await?),
        }
    }

    pub(crate) async fn open_and_register_phase_secrets(
        &self,
        domain: AccessDomainId,
        envelopes: Vec<(DomainControlId, HpkeBox)>,
    ) -> Result<bool, FabricError> {
        let mut updated = false;
        if envelopes.is_empty() {
            return Ok(false);
        }
        if let Ok(local_dev) = self.node.local_device() {
            let local_ref = local_dev.device_ref();
            let dom_opt = self.node.domain_state(domain)?;
            for (phase_cid, hpke_box) in envelopes {
                if dom_opt
                    .as_ref()
                    .is_some_and(|dom| dom.is_phase_preempted(phase_cid))
                {
                    continue;
                }
                if self.node.domain_phase_secret(domain, phase_cid)?.is_some() {
                    continue;
                }
                let aad = sync_phase_secret_aad(domain, phase_cid, local_ref);
                if let Ok(plain) =
                    local_dev
                        .hpke_key()
                        .open(&hpke_box, PURPOSE_SYNC_PHASE_SECRET_INFO, &aad)
                    && let Ok(raw) = <[u8; 32]>::try_from(plain.as_slice())
                    && self
                        .register_phase_secret_with_commit_propagation(
                            domain,
                            phase_cid,
                            PhaseSecret::from_bytes(raw),
                        )
                        .await?
                {
                    updated = true;
                }
            }
        }
        Ok(updated)
    }

    /// Non-blocking O(1) incremental device admission: seals `target_phase`'s `PhaseSecret`
    /// directly to a newly added active device of an existing member via `GrantPhaseAccess`.
    pub async fn grant_phase_access_to_device(
        &self,
        domain: AccessDomainId,
        target_phase: DomainControlId,
        recipient: DeviceRef,
    ) -> Result<DomainControlId, FabricError> {
        let Some(recipient_hpke) = self.node.active_device_hpke_key(recipient)? else {
            return Err(FabricError::Node(NodeError::Kernel(
                KernelError::DeviceRetired,
            )));
        };
        let Some(secret) = self.node.domain_phase_secret(domain, target_phase)? else {
            return Err(FabricError::Node(NodeError::Kernel(
                KernelError::MissingPhaseSecret,
            )));
        };
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *eph_seed);
        let envelope = seal_grant_phase_access_envelope(
            domain,
            target_phase,
            recipient,
            &recipient_hpke,
            &secret,
            *eph_seed,
        )?;
        self.apply_domain_control(
            domain,
            DomainControlOp::GrantPhaseAccess {
                target_phase,
                recipient,
                envelope,
            },
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "control key extraction binds exact DAG parents_digest, owner_epoch, and optional external fetch queue"
    )]
    async fn extract_secrets_from_control(
        &self,
        local_dev: &DeviceIdentity,
        domain: AccessDomainId,
        phase_id: DomainControlId,
        parents_digest: ContentHash,
        owner_epoch: u64,
        commit_opt: Option<ContentHash>,
        key_dist_opt: Option<&KeyDistributionPayloadV1>,
        grant_op: Option<(DomainControlId, DeviceRef, &HpkeBox)>,
        external_fetches: Option<&mut Vec<ExternalKeyFetchTask>>,
    ) -> Result<bool, FabricError> {
        let mut updated = false;
        if let Some((target_phase, recipient, envelope)) = grant_op
            && recipient == local_dev.device_ref()
            && self
                .node
                .domain_phase_secret(domain, target_phase)?
                .is_none()
        {
            let expected_commit = self
                .node
                .domain_control_records(domain)?
                .into_iter()
                .find(|r| r.control_id() == target_phase)
                .and_then(|r| r.phase_secret_commit);
            if let Ok(sec) = open_grant_phase_access_envelope(
                local_dev,
                domain,
                target_phase,
                envelope,
                expected_commit,
            ) && self
                .register_phase_secret_with_commit_propagation(domain, target_phase, sec)
                .await?
            {
                updated = true;
            }
        }
        if let (Some(commit), Some(kdist)) = (commit_opt, key_dist_opt)
            && self.node.domain_phase_secret(domain, phase_id)?.is_none()
        {
            match kdist {
                KeyDistributionPayloadV1::Inline { plan_root, shard } => {
                    if let Ok(empty_proof) = KeyShardInclusionProofV1::new(Vec::new()) {
                        let expected_root = shard.merkle_leaf_digest().hash;
                        if let Ok(sec) = open_key_distribution_shard(
                            local_dev,
                            domain,
                            parents_digest,
                            owner_epoch,
                            commit,
                            *plan_root,
                            expected_root,
                            shard,
                            &empty_proof,
                        ) && self
                            .register_phase_secret_with_commit_propagation(domain, phase_id, sec)
                            .await?
                        {
                            updated = true;
                        }
                    }
                }
                KeyDistributionPayloadV1::External {
                    plan_root,
                    shards_root,
                    ..
                } => {
                    if let Some(queue) = external_fetches {
                        queue.push(ExternalKeyFetchTask {
                            phase_id,
                            parents_digest,
                            owner_epoch,
                            commit,
                            plan_root: *plan_root,
                            shards_root: *shards_root,
                        });
                    }
                }
            }
        }
        Ok(updated)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors PeerLinkReq::SyncControls fields cleanly across module boundary"
    )]
    pub(crate) async fn handle_sync_controls_request(
        &self,
        peer: DeviceRef,
        domain: AccessDomainId,
        remote_aoi: ObjectScope,
        known_domain_head: Option<DomainControlId>,
        known_parent_head: Option<DomainControlId>,
        domain_control_offset: u64,
        user_control_offset: u64,
        push_only: bool,
        offered_domain_controls: Vec<DomainControlRecordV1>,
        offered_user_controls: Vec<UserControlRecordV1>,
    ) -> Result<PeerLinkResp, FabricError> {
        let existing_summary = self.node.domain_sync_summary(domain)?;
        let is_same_user_device = self.node.local_user_opt() == Some(peer.user);
        if existing_summary.is_none() && !is_same_user_device {
            return Ok(PeerLinkResp::Unauthorized);
        }
        let peer_is_member_before = self.node.effective_role(domain, peer.user)?.is_some();
        let parent_domain = existing_summary.as_ref().and_then(|s| s.parent_domain);

        let local_dev_opt = self.node.local_device().ok();
        let mut controls_applied = false;
        let mut secrets_updated = false;
        let mut offered_scoped_dcs = 0usize;
        let mut all_scoped_dcs_valid = true;

        let mut applied_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut revoked_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let all_offered_ucs_known = offered_user_controls.is_empty()
            || self.node.has_all_user_controls(&offered_user_controls)?;
        let all_offered_dcs_known = offered_domain_controls.is_empty()
            || self.node.has_all_domain_controls(
                domain,
                parent_domain,
                &offered_domain_controls,
            )?;

        if all_offered_ucs_known && all_offered_dcs_known {
            offered_scoped_dcs = offered_domain_controls
                .iter()
                .filter(|dc| {
                    (dc.domain == domain || Some(dc.domain) == parent_domain)
                        && !(existing_summary.is_none()
                            && !is_same_user_device
                            && matches!(dc.op, DomainControlOp::Genesis { .. }))
                })
                .count();
        } else {
            let mut allowed_uc_users = self.node.domain_allowed_uc_users(
                domain,
                peer.user,
                peer_is_member_before || is_same_user_device,
            )?;
            let (accepted_dc_users, certified_prefix_ids) =
                if !all_offered_dcs_known && !offered_domain_controls.is_empty() {
                    self.node.preview_accepted_control_sync_users(
                        domain,
                        parent_domain,
                        &offered_user_controls,
                        &offered_domain_controls,
                    )?
                } else {
                    (BTreeSet::new(), BTreeSet::new())
                };
            allowed_uc_users.extend(accepted_dc_users);

            if !all_offered_ucs_known {
                let filtered_ucs: Vec<_> = offered_user_controls
                    .into_iter()
                    .filter(|uc| allowed_uc_users.contains(&uc.user))
                    .collect();
                let retired_candidates: Vec<DeviceRef> = filtered_ucs
                    .iter()
                    .filter_map(|uc| match uc.op {
                        node_substrate::UserControlOp::RetireDevice { device } => Some(DeviceRef {
                            user: uc.user,
                            device,
                        }),
                        _ => None,
                    })
                    .collect();
                if !filtered_ucs.is_empty() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort sync intake of scoped peer user controls"
                    )]
                    let _ = self.node.apply_user_controls_batch(filtered_ucs).await;
                    for dev in retired_candidates {
                        if !self.node.is_device_active(dev).unwrap_or(true) {
                            self.enforce_retired_device_teardown(dev).await;
                        }
                    }
                }
            }

            if !offered_domain_controls.is_empty() {
                let mut grouped_runs: Vec<(AccessDomainId, Vec<(DomainControlRecordV1, bool)>)> =
                    Vec::new();
                for dc in offered_domain_controls {
                    let dc_domain = dc.domain;
                    if dc_domain != domain && Some(dc_domain) != parent_domain {
                        continue;
                    }
                    if existing_summary.is_none()
                        && !is_same_user_device
                        && matches!(dc.op, DomainControlOp::Genesis { .. })
                    {
                        continue;
                    }
                    offered_scoped_dcs = offered_scoped_dcs.saturating_add(1);
                    let replay_prefix = certified_prefix_ids.contains(&dc.control_id());
                    if let Some((last_dom, run)) = grouped_runs.last_mut()
                        && *last_dom == dc_domain
                    {
                        run.push((dc, replay_prefix));
                    } else {
                        grouped_runs.push((dc_domain, vec![(dc, replay_prefix)]));
                    }
                }
                for (run_domain, run_records) in grouped_runs {
                    let expected_len = run_records.len();
                    let run_has_revocation = run_records.iter().any(|(dc, _)| {
                        matches!(
                            dc.op,
                            DomainControlOp::RemoveMember { .. }
                                | DomainControlOp::TransferOwnership { .. }
                                | DomainControlOp::SetMemberRole { .. }
                                | DomainControlOp::SetGroupMember { present: false, .. }
                                | DomainControlOp::AdvanceParentAnchor
                        )
                    });
                    let secret_candidates: Vec<_> =
                        if run_domain == domain && local_dev_opt.is_some() {
                            run_records
                                .iter()
                                .filter(|(dc, _)| {
                                    dc.key_distribution.is_some()
                                        || matches!(dc.op, DomainControlOp::GrantPhaseAccess { .. })
                                })
                                .map(|(dc, _)| {
                                    let grant_op = match &dc.op {
                                        DomainControlOp::GrantPhaseAccess {
                                            target_phase,
                                            recipient,
                                            envelope,
                                        } => Some((*target_phase, *recipient, envelope.clone())),
                                        _ => None,
                                    };
                                    (
                                        dc.control_id(),
                                        dc.parents_digest(),
                                        dc.owner_epoch,
                                        dc.phase_secret_commit,
                                        dc.key_distribution.clone(),
                                        grant_op,
                                    )
                                })
                                .collect()
                        } else {
                            Vec::new()
                        };
                    if let Ok(applied_ids) = self
                        .node
                        .apply_domain_controls_best_effort_batch(run_domain, run_records)
                        .await
                    {
                        if applied_ids.len() < expected_len {
                            all_scoped_dcs_valid = false;
                        }
                        if !applied_ids.is_empty() {
                            controls_applied = true;
                            applied_domains.insert(run_domain);
                            if run_has_revocation {
                                revoked_domains.insert(run_domain);
                            }
                            if run_domain == domain
                                && let Some(ref local_dev) = local_dev_opt
                            {
                                let applied_set: BTreeSet<DomainControlId> =
                                    applied_ids.iter().copied().collect();
                                for (cid, parents_digest, epoch, commit, key_dist, grant_op) in
                                    secret_candidates
                                {
                                    if !applied_set.contains(&cid) {
                                        continue;
                                    }
                                    let grant_ref =
                                        grant_op.as_ref().map(|(tp, rec, env)| (*tp, *rec, env));
                                    if self
                                        .extract_secrets_from_control(
                                            local_dev,
                                            domain,
                                            cid,
                                            parents_digest,
                                            epoch,
                                            commit,
                                            key_dist.as_deref(),
                                            grant_ref,
                                            None,
                                        )
                                        .await?
                                    {
                                        secrets_updated = true;
                                    }
                                }
                            }
                            if let Some(&last_head) = applied_ids.last() {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                                    domain: run_domain,
                                    head: last_head,
                                });
                            }
                        }
                    } else {
                        all_scoped_dcs_valid = false;
                    }
                }
            }
        }
        if controls_applied || secrets_updated {
            if secrets_updated {
                applied_domains.insert(domain);
            }
            for touched in applied_domains {
                let benign_drain = !revoked_domains.contains(&touched);
                self.post_domain_control_refresh(touched, benign_drain)
                    .await;
            }
        }

        let valid_control_chain_push = push_only && offered_scoped_dcs > 0 && all_scoped_dcs_valid;
        if self.node.effective_role(domain, peer.user)?.is_none() && !valid_control_chain_push {
            return Ok(PeerLinkResp::Unauthorized);
        }

        if push_only {
            return Ok(PeerLinkResp::SyncControls(Box::new(
                SyncControlsResponsePayload {
                    user_controls: Vec::new(),
                    has_more_user_controls: false,
                    domain_controls: Vec::new(),
                    has_more_domain_controls: false,
                    remote_control_head: None,
                    shared_objects: ObjectScope::All,
                    remote_aoi_version: 0,
                    phase_secret_envelopes: Vec::new(),
                },
            )));
        }

        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));
        let shared_s = local_aoi.intersect(&remote_aoi);

        let summary_opt = self.node.domain_sync_summary(domain)?;
        let remote_control_head = summary_opt
            .as_ref()
            .and_then(|s| frontier_id_from_tips(&s.tips));
        let parent_head_opt = summary_opt
            .as_ref()
            .and_then(|s| s.parent_tips.as_deref())
            .and_then(frontier_id_from_tips);
        let include_parent = summary_opt
            .as_ref()
            .is_some_and(|s| s.parent_domain.is_some() && known_parent_head != parent_head_opt);
        let include_domain =
            known_domain_head != remote_control_head || known_parent_head != parent_head_opt;
        let d_off = usize::try_from(domain_control_offset).unwrap_or(usize::MAX);
        let (domain_controls, has_more_domain_controls) = self.node.domain_sync_controls_page(
            domain,
            include_parent,
            include_domain,
            d_off,
            MAX_SYNC_CONTROL_PAGE_ITEMS,
        )?;

        let u_off = usize::try_from(user_control_offset).unwrap_or(usize::MAX);
        let (user_controls, has_more_user_controls) = self.node.domain_sync_user_controls_page(
            domain,
            &[peer.user],
            u_off,
            MAX_SYNC_CONTROL_PAGE_ITEMS,
        )?;

        let can_serve_key_dist = match summary_opt.as_ref().and_then(|s| s.head_key_dist) {
            Some(node_substrate::HeadKeyDistKind::Inline) => true,
            Some(node_substrate::HeadKeyDistKind::External) => {
                if let Some(ref s) = summary_opt {
                    self.node.has_key_shards_for_phase(domain, s.head).await?
                } else {
                    false
                }
            }
            None => false,
        };
        let phase_secret_envelopes = if is_same_user_device && !domain_controls.is_empty() {
            // Sibling device of the same user pulling historical control pages (e.g. after slim
            // pairing/recovery bootstrap): seal authorized phase secrets for phases on this page.
            let mut page_phases: Vec<DomainControlId> = domain_controls
                .iter()
                .filter(|dc| dc.domain == domain && dc.phase_secret_commit.is_some())
                .map(DomainControlRecordV1::control_id)
                .collect();
            if domain_control_offset == 0
                && !can_serve_key_dist
                && let Some(ref s) = summary_opt
            {
                page_phases.extend(s.tips.iter().copied());
            }
            self.seal_authorized_phase_secrets(domain, peer, page_phases)?
        } else if domain_control_offset == 0 && !can_serve_key_dist {
            if let Some(ref s) = summary_opt {
                self.seal_authorized_phase_secrets(domain, peer, s.tips.iter().copied())?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        Ok(PeerLinkResp::SyncControls(Box::new(
            SyncControlsResponsePayload {
                user_controls,
                has_more_user_controls,
                domain_controls,
                has_more_domain_controls,
                remote_control_head,
                shared_objects: shared_s,
                remote_aoi_version: local_aoi_version,
                phase_secret_envelopes,
            },
        )))
    }

    pub(crate) async fn sync_controls_with_peer(
        &self,
        stream: &dyn node_substrate::ByteStream,
        verified: VerifiedFabricPeerLink,
        domain: AccessDomainId,
        local_aoi: &ObjectScope,
    ) -> Result<ObjectScope, FabricError> {
        let local_summary = self.node.domain_sync_summary(domain)?;
        let mut expected_parent_domain = local_summary.as_ref().and_then(|s| s.parent_domain);
        let known_domain_head = local_summary
            .as_ref()
            .and_then(|s| frontier_id_from_tips(&s.tips));
        let known_parent_head = local_summary
            .as_ref()
            .and_then(|s| s.parent_tips.as_deref())
            .and_then(frontier_id_from_tips);

        // Pull first with lightweight self UCRs so steady-state & pull-only syncs across
        // 10,000-member Spaces never blindly push 10,000 already-known controls! If responder
        // replies `Unauthorized` (newly admitted peer unknown to responder), fall back cleanly
        // to full bootstrap push pages and retry the pull.
        let self_ucs = self
            .node
            .local_user_opt()
            .and_then(|u| self.node.user_control_records(u).ok())
            .unwrap_or_default();

        let mut d_pull_off = 0u64;
        let mut u_pull_off = 0u64;
        let mut first_pull = true;
        let mut pushed_bootstrap = false;
        let mut remote_head_observed: Option<DomainControlId> = None;
        let mut controls_applied = false;
        let mut secrets_updated = false;
        let mut negotiated_shared_objects = local_aoi.clone();
        let mut staged_user_controls: Vec<UserControlRecordV1> = Vec::new();
        let mut staged_domain_controls: Vec<DomainControlRecordV1> = Vec::new();
        let mut staged_phase_envelopes: Vec<(DomainControlId, HpkeBox)> = Vec::new();

        for page_idx in 0..MAX_CONTROL_SYNC_PAGES {
            let offered_uc = if first_pull && !pushed_bootstrap {
                let take = self_ucs.len().min(MAX_SYNC_CONTROL_PAGE_ITEMS);
                self_ucs[..take].to_vec()
            } else {
                Vec::new()
            };
            let req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: d_pull_off,
                user_control_offset: u_pull_off,
                push_only: false,
                offered_domain_controls: Vec::new(),
                offered_user_controls: offered_uc,
            };
            let resp = self.stream_rpc(stream, &req).await?;
            if matches!(resp, PeerLinkResp::Unauthorized)
                && first_pull
                && !pushed_bootstrap
                && local_summary.is_some()
            {
                // Newly admitted peer pushing full membership proof to a peer that hasn't yet
                // observed its admission control chain.
                pushed_bootstrap = true;
                let mut all_local_dcs = Vec::new();
                if let Some(pid) = expected_parent_domain {
                    all_local_dcs.extend(self.node.domain_control_records(pid)?);
                }
                all_local_dcs.extend(self.node.domain_control_records(domain)?);
                let essential_uc = self
                    .node
                    .domain_essential_bootstrap_user_controls(domain, &[])?;
                let all_member_uc = self.node.domain_member_user_controls(domain)?;
                let mut seen_uc_keys: BTreeSet<(UserId, u64)> = BTreeSet::new();
                let mut all_local_ucs = Vec::with_capacity(all_member_uc.len());
                for uc in essential_uc.into_iter().chain(all_member_uc) {
                    if seen_uc_keys.insert((uc.user, uc.seq)) {
                        all_local_ucs.push(uc);
                    }
                }
                let mut u_off = 0usize;
                let mut d_off = 0usize;
                while u_off < all_local_ucs.len() || d_off < all_local_dcs.len() {
                    let u_end = u_off
                        .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                        .min(all_local_ucs.len());
                    let d_end = d_off
                        .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                        .min(all_local_dcs.len());
                    let push_req = PeerLinkReq::SyncControls {
                        domain,
                        aoi: local_aoi.clone(),
                        known_domain_head,
                        known_parent_head,
                        domain_control_offset: 0,
                        user_control_offset: 0,
                        push_only: true,
                        offered_domain_controls: all_local_dcs[d_off..d_end].to_vec(),
                        offered_user_controls: all_local_ucs[u_off..u_end].to_vec(),
                    };
                    let push_resp = self.stream_rpc(stream, &push_req).await?;
                    if !matches!(push_resp, PeerLinkResp::SyncControls(_)) {
                        return Err(FabricError::Unauthorized);
                    }
                    u_off = u_end;
                    d_off = d_end;
                }
                continue;
            }
            first_pull = false;
            let PeerLinkResp::SyncControls(ctrl_payload) = resp else {
                return Err(FabricError::Unauthorized);
            };
            let SyncControlsResponsePayload {
                user_controls,
                has_more_user_controls,
                domain_controls,
                has_more_domain_controls,
                remote_control_head,
                shared_objects,
                remote_aoi_version: _,
                phase_secret_envelopes,
            } = *ctrl_payload;

            if remote_head_observed.is_none() {
                remote_head_observed = remote_control_head;
            }
            negotiated_shared_objects = shared_objects;
            let pulled_u = user_controls.len() as u64;
            let pulled_d = domain_controls.len() as u64;

            staged_user_controls.extend(user_controls);
            staged_domain_controls.extend(domain_controls);
            staged_phase_envelopes.extend(phase_secret_envelopes);

            d_pull_off = d_pull_off.saturating_add(pulled_d);
            u_pull_off = u_pull_off.saturating_add(pulled_u);
            if !has_more_domain_controls && !has_more_user_controls {
                break;
            }
            if pulled_d == 0 && pulled_u == 0 {
                return Err(FabricError::Transport(
                    "control sync stalled with has_more=true and empty page".into(),
                ));
            }
            if page_idx + 1 >= MAX_CONTROL_SYNC_PAGES {
                return Err(FabricError::Transport(
                    "control sync exceeded maximum page budget".into(),
                ));
            }
        }

        // Push ONLY the exact delta controls & UCRs that responder didn't already report!
        if !pushed_bootstrap && local_summary.is_some() {
            let remote_dcs: BTreeSet<DomainControlId> = staged_domain_controls
                .iter()
                .map(DomainControlRecordV1::control_id)
                .collect();
            let remote_ucs: BTreeSet<(UserId, u64)> = staged_user_controls
                .iter()
                .map(|uc| (uc.user, uc.seq))
                .collect();

            let mut delta_dcs = Vec::new();
            if known_domain_head != remote_head_observed {
                if let Some(pid) = expected_parent_domain {
                    for dc in self.node.domain_control_records(pid)? {
                        if !remote_dcs.contains(&dc.control_id()) {
                            delta_dcs.push(dc);
                        }
                    }
                }
                for dc in self.node.domain_control_records(domain)? {
                    if !remote_dcs.contains(&dc.control_id()) {
                        delta_dcs.push(dc);
                    }
                }
            }
            let mut delta_ucs = Vec::new();
            let mut seen_delta_uc = BTreeSet::new();
            for uc in self
                .node
                .domain_essential_bootstrap_user_controls(domain, &[])?
                .into_iter()
                .chain(self.node.domain_member_user_controls(domain)?)
            {
                let key = (uc.user, uc.seq);
                if !remote_ucs.contains(&key) && seen_delta_uc.insert(key) {
                    delta_ucs.push(uc);
                }
            }
            let mut u_off = 0usize;
            let mut d_off = 0usize;
            while u_off < delta_ucs.len() || d_off < delta_dcs.len() {
                let u_end = u_off
                    .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .min(delta_ucs.len());
                let d_end = d_off
                    .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .min(delta_dcs.len());
                let push_req = PeerLinkReq::SyncControls {
                    domain,
                    aoi: local_aoi.clone(),
                    known_domain_head,
                    known_parent_head,
                    domain_control_offset: 0,
                    user_control_offset: 0,
                    push_only: true,
                    offered_domain_controls: delta_dcs[d_off..d_end].to_vec(),
                    offered_user_controls: delta_ucs[u_off..u_end].to_vec(),
                };
                let push_resp = self.stream_rpc(stream, &push_req).await?;
                if !matches!(push_resp, PeerLinkResp::SyncControls(_)) {
                    return Err(FabricError::Unauthorized);
                }
                u_off = u_end;
                d_off = d_end;
            }
        }

        let all_pulled_ucs_known = staged_user_controls.is_empty()
            || self.node.has_all_user_controls(&staged_user_controls)?;
        let all_pulled_dcs_known = staged_domain_controls.is_empty()
            || self.node.has_all_domain_controls(
                domain,
                expected_parent_domain,
                &staged_domain_controls,
            )?;

        let mut applied_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut revoked_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut external_key_fetches: Vec<ExternalKeyFetchTask> = Vec::new();
        let local_dev_opt = self.node.local_device().ok();

        if !all_pulled_ucs_known || !all_pulled_dcs_known {
            let mut allowed_pull_users =
                self.node
                    .domain_allowed_uc_users(domain, verified.peer().user, true)?;
            let (accepted_dc_users, certified_prefix_ids) =
                if !all_pulled_dcs_known && !staged_domain_controls.is_empty() {
                    self.node.preview_accepted_control_sync_users(
                        domain,
                        expected_parent_domain,
                        &staged_user_controls,
                        &staged_domain_controls,
                    )?
                } else {
                    (BTreeSet::new(), BTreeSet::new())
                };
            allowed_pull_users.extend(accepted_dc_users);
            if !all_pulled_ucs_known {
                let filtered_user_controls: Vec<_> = staged_user_controls
                    .into_iter()
                    .filter(|uc| allowed_pull_users.contains(&uc.user))
                    .collect();
                let retired_candidates: Vec<DeviceRef> = filtered_user_controls
                    .iter()
                    .filter_map(|uc| match uc.op {
                        node_substrate::UserControlOp::RetireDevice { device } => Some(DeviceRef {
                            user: uc.user,
                            device,
                        }),
                        _ => None,
                    })
                    .collect();
                if !filtered_user_controls.is_empty() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort batched intake of verified domain-relevant user controls"
                    )]
                    let _ = self
                        .node
                        .apply_user_controls_batch(filtered_user_controls)
                        .await;
                    for dev in retired_candidates {
                        if !self.node.is_device_active(dev).unwrap_or(true) {
                            self.enforce_retired_device_teardown(dev).await;
                        }
                    }
                }
            }

            if !all_pulled_dcs_known {
                // Group staged domain controls into contiguous same-domain runs so large control-chain
                // syncs commit in $O(1)$ durable ACID batches instead of $O(N)$ per-record fsyncs.
                let mut grouped_runs: Vec<(AccessDomainId, Vec<(DomainControlRecordV1, bool)>)> =
                    Vec::new();
                for dc in staged_domain_controls {
                    let dc_domain = dc.domain;
                    if dc_domain != domain && Some(dc_domain) != expected_parent_domain {
                        continue;
                    }
                    let replay_prefix = certified_prefix_ids.contains(&dc.control_id());
                    if let Some((last_dom, run)) = grouped_runs.last_mut()
                        && *last_dom == dc_domain
                    {
                        run.push((dc, replay_prefix));
                    } else {
                        grouped_runs.push((dc_domain, vec![(dc, replay_prefix)]));
                    }
                }

                for (run_domain, run_records) in grouped_runs {
                    let run_has_revocation = run_records.iter().any(|(dc, _)| {
                        matches!(
                            dc.op,
                            DomainControlOp::RemoveMember { .. }
                                | DomainControlOp::TransferOwnership { .. }
                                | DomainControlOp::SetMemberRole { .. }
                                | DomainControlOp::SetGroupMember { present: false, .. }
                                | DomainControlOp::AdvanceParentAnchor
                        )
                    });
                    let secret_candidates: Vec<_> =
                        if run_domain == domain && local_dev_opt.is_some() {
                            run_records
                                .iter()
                                .filter(|(dc, _)| {
                                    dc.key_distribution.is_some()
                                        || matches!(dc.op, DomainControlOp::GrantPhaseAccess { .. })
                                })
                                .map(|(dc, _)| {
                                    let grant_op = match &dc.op {
                                        DomainControlOp::GrantPhaseAccess {
                                            target_phase,
                                            recipient,
                                            envelope,
                                        } => Some((*target_phase, *recipient, envelope.clone())),
                                        _ => None,
                                    };
                                    (
                                        dc.control_id(),
                                        dc.parents_digest(),
                                        dc.owner_epoch,
                                        dc.phase_secret_commit,
                                        dc.key_distribution.clone(),
                                        grant_op,
                                    )
                                })
                                .collect()
                        } else {
                            Vec::new()
                        };

                    if let Ok(applied_ids) = self
                        .node
                        .apply_domain_controls_best_effort_batch(run_domain, run_records)
                        .await
                        && !applied_ids.is_empty()
                    {
                        controls_applied = true;
                        applied_domains.insert(run_domain);
                        if run_has_revocation {
                            revoked_domains.insert(run_domain);
                        }
                        if expected_parent_domain.is_none() && run_domain == domain {
                            expected_parent_domain = self
                                .node
                                .domain_sync_summary(domain)?
                                .and_then(|s| s.parent_domain);
                        }
                        if run_domain == domain
                            && let Some(ref local_dev) = local_dev_opt
                        {
                            let applied_set: BTreeSet<DomainControlId> =
                                applied_ids.iter().copied().collect();
                            for (cid, parents_digest, epoch, commit, key_dist, grant_op) in
                                secret_candidates
                            {
                                if !applied_set.contains(&cid) {
                                    continue;
                                }
                                let grant_ref =
                                    grant_op.as_ref().map(|(tp, rec, env)| (*tp, *rec, env));
                                if self
                                    .extract_secrets_from_control(
                                        local_dev,
                                        domain,
                                        cid,
                                        parents_digest,
                                        epoch,
                                        commit,
                                        key_dist.as_deref(),
                                        grant_ref,
                                        Some(&mut external_key_fetches),
                                    )
                                    .await?
                                {
                                    secrets_updated = true;
                                }
                            }
                        }
                        if let Some(&last_head) = applied_ids.last() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "watch channel may have no subscribers"
                            )]
                            let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                                domain: run_domain,
                                head: last_head,
                            });
                        }
                    }
                }
            }
        }

        if let Some(ref local_dev) = local_dev_opt {
            for task in external_key_fetches {
                if self
                    .node
                    .domain_phase_secret(domain, task.phase_id)?
                    .is_some()
                {
                    continue;
                }
                let shard_req = PeerLinkReq::FetchKeyShard {
                    domain,
                    phase: task.phase_id,
                    user: local_dev.user_id(),
                };
                if let Ok(PeerLinkResp::KeyShard { shard, proof }) =
                    self.stream_rpc(stream, &shard_req).await
                    && let Ok(sec) = open_key_distribution_shard(
                        local_dev,
                        domain,
                        task.parents_digest,
                        task.owner_epoch,
                        task.commit,
                        task.plan_root,
                        task.shards_root,
                        &shard,
                        &proof,
                    )
                    && self
                        .register_phase_secret_with_commit_propagation(domain, task.phase_id, sec)
                        .await?
                {
                    secrets_updated = true;
                }
            }
        }
        if self
            .open_and_register_phase_secrets(domain, staged_phase_envelopes)
            .await?
        {
            secrets_updated = true;
        }

        // Catch-up scan over ALL local domain control records whose phase secret is still missing.
        if let Ok(local_dev) = self.node.local_device() {
            let local_dcs = self.node.domain_control_records(domain)?;
            let mut catchup_external = Vec::new();
            for dc in &local_dcs {
                if dc.key_distribution.is_none()
                    && !matches!(dc.op, DomainControlOp::GrantPhaseAccess { .. })
                {
                    continue;
                }
                let phase_id = dc.control_id();
                let grant_ref = match &dc.op {
                    DomainControlOp::GrantPhaseAccess {
                        target_phase,
                        recipient,
                        envelope,
                    } => Some((*target_phase, *recipient, envelope)),
                    _ => None,
                };
                if self
                    .extract_secrets_from_control(
                        &local_dev,
                        domain,
                        phase_id,
                        dc.parents_digest(),
                        dc.owner_epoch,
                        dc.phase_secret_commit,
                        dc.key_distribution.as_deref(),
                        grant_ref,
                        Some(&mut catchup_external),
                    )
                    .await?
                {
                    secrets_updated = true;
                }
            }
            for task in catchup_external {
                if self
                    .node
                    .domain_phase_secret(domain, task.phase_id)?
                    .is_some()
                {
                    continue;
                }
                let shard_req = PeerLinkReq::FetchKeyShard {
                    domain,
                    phase: task.phase_id,
                    user: local_dev.user_id(),
                };
                if let Ok(PeerLinkResp::KeyShard { shard, proof }) =
                    self.stream_rpc(stream, &shard_req).await
                    && let Ok(sec) = open_key_distribution_shard(
                        &local_dev,
                        domain,
                        task.parents_digest,
                        task.owner_epoch,
                        task.commit,
                        task.plan_root,
                        task.shards_root,
                        &shard,
                        &proof,
                    )
                    && self
                        .register_phase_secret_with_commit_propagation(domain, task.phase_id, sec)
                        .await?
                {
                    secrets_updated = true;
                }
            }

            // Pull-driven catch-up for any remaining non-preempted historical phase secrets not
            // covered by inline/sharded key distribution (e.g. late join, re-admission, child
            // domain join, or post-directional-push recovery). Zero RPCs when all secrets exist.
            if self
                .node
                .effective_role(domain, local_dev.user_id())?
                .is_some()
                && let Some(dom) = self.node.domain_state(domain)?
            {
                let mut missing_phases: Vec<DomainControlId> = Vec::new();
                let mut seen_commits = BTreeSet::new();
                for dc in dom.control_records_topo() {
                    let phase_id = dc.control_id();
                    if dom.is_phase_preempted(phase_id) {
                        continue;
                    }
                    if self.node.domain_phase_secret(domain, phase_id)?.is_some() {
                        continue;
                    }
                    if let Some(commit) = dc.phase_secret_commit
                        && !seen_commits.insert(commit)
                    {
                        continue;
                    }
                    missing_phases.push(phase_id);
                }
                for chunk in missing_phases
                    .chunks(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .take(MAX_CONTROL_SYNC_PAGES)
                {
                    let req = PeerLinkReq::FetchPhaseSecrets {
                        domain,
                        phases: chunk.to_vec(),
                    };
                    if let Ok(PeerLinkResp::PhaseSecrets {
                        phase_secret_envelopes,
                    }) = self.stream_rpc(stream, &req).await
                        && self
                            .open_and_register_phase_secrets(domain, phase_secret_envelopes)
                            .await?
                    {
                        secrets_updated = true;
                    }
                }
            }
        }

        if controls_applied || secrets_updated {
            if secrets_updated {
                applied_domains.insert(domain);
            }
            for touched in applied_domains {
                let benign_drain = !revoked_domains.contains(&touched);
                self.post_domain_control_refresh(touched, benign_drain)
                    .await;
            }
        }
        if controls_applied {
            self.prune_evicted_obligations(domain).await?;
            self.auto_merge_concurrent_tips_if_owner(domain).await;
        }

        Ok(negotiated_shared_objects)
    }

    /// When multiple concurrent Managers created forked DAG tips (`tips().len() > 1`), the unique
    /// sovereign `Owner` automatically merges all tips into one canonical `RotatePhase` frontier
    /// (zero Manager-to-Manager merge ping-pong).
    async fn auto_merge_concurrent_tips_if_owner(&self, domain: AccessDomainId) {
        let should_merge = self
            .node
            .local_user_opt()
            .zip(self.node.domain_state(domain).ok().flatten())
            .is_some_and(|(local_user, dom)| {
                dom.tips().len() > 1 && dom.current_owner() == local_user
            });
        if !should_merge {
            return;
        }
        if self.is_domain_barrier_active(domain).unwrap_or(true) {
            return;
        }
        if self
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .is_ok()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort digest announcement after owner auto-merge rotation"
            )]
            let _ = self.emit_state_digest(domain).await;
        }
    }
}
