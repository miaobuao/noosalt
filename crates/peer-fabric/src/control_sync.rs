//! Causal control DAG synchronization, sharded HPKE phase-secret exchange anchored to
//! `(parents_digest, owner_epoch)`, incremental `GrantPhaseAccess`, and Owner concurrent-tip
//! auto-merge rotation.

use std::collections::BTreeSet;

use node_substrate::{
    AccessDomainId, ContentHash, DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainState, HpkeBox, KernelError, KeyDistributionPayloadV1,
    KeyShardInclusionProofV1, NodeError, PhaseSecret, UserControlRecordV1, UserId,
    derive_parents_digest, derive_phase_secret_commit, domain_separated_hash, hpke_seal,
    open_grant_phase_access_envelope, open_key_distribution_shard,
    seal_grant_phase_access_envelope,
};
use zeroize::Zeroizing;

use crate::engine::{
    FabricError, FabricNode, MAX_CONTROL_SYNC_PAGES, PURPOSE_SYNC_PHASE_SECRET_AAD,
    PURPOSE_SYNC_PHASE_SECRET_INFO,
};
use crate::facade::{FabricDataPlane, FabricEvent};
use crate::wire::{
    MAX_SYNC_CONTROL_PAGE_ITEMS, ObjectScope, PeerLinkReq, PeerLinkResp,
    SyncControlsResponsePayload, VerifiedFabricPeerLink,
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
        let Some(peer_hpke) = self.node.active_device_hpke_key(peer)? else {
            return Ok(out);
        };
        let unique: BTreeSet<DomainControlId> = phases.into_iter().collect();
        for phase_cid in unique.into_iter().take(64) {
            let authorized_at_phase = dom
                .effective_role_at_phase(peer.user, phase_cid, parent_state.as_ref())
                .is_some();
            if !authorized_at_phase {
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
        let mut updated = false;
        if self
            .node
            .register_phase_secret(domain, phase, secret.clone())
            .await
            .is_ok()
        {
            updated = true;
        }
        let commit = derive_phase_secret_commit(domain, &secret);
        for dc in self.node.domain_control_records(domain)? {
            let cid = dc.control_id();
            if cid == phase || dc.phase_secret_commit != Some(commit) {
                continue;
            }
            if self.node.domain_phase_secret(domain, cid)?.is_none()
                && self
                    .node
                    .register_phase_secret(domain, cid, secret.clone())
                    .await
                    .is_ok()
            {
                updated = true;
            }
        }
        Ok(updated)
    }

    pub(crate) async fn propagate_known_phase_secret_for_commit(
        &self,
        domain: AccessDomainId,
        control_id: DomainControlId,
        expected_commit: ContentHash,
    ) -> Result<bool, FabricError> {
        if self.node.domain_phase_secret(domain, control_id)?.is_some() {
            return Ok(false);
        }
        for sec in self.node.domain_all_phase_secrets(domain)?.into_values() {
            if derive_phase_secret_commit(domain, &sec) == expected_commit
                && self
                    .node
                    .register_phase_secret(domain, control_id, sec)
                    .await
                    .is_ok()
            {
                return Ok(true);
            }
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
            for (phase_cid, hpke_box) in envelopes {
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
        if let Some(commit) = commit_opt
            && self
                .propagate_known_phase_secret_for_commit(domain, phase_id, commit)
                .await?
        {
            updated = true;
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
        let existing_dom = self.node.domain_state(domain)?;
        let is_same_user_device = self.node.local_user_opt() == Some(peer.user);
        if existing_dom.is_none() && !is_same_user_device {
            return Ok(PeerLinkResp::Unauthorized);
        }
        let peer_is_member_before = self.node.effective_role(domain, peer.user)?.is_some();
        let parent_domain = existing_dom
            .as_ref()
            .and_then(|d| d.genesis().parent_domain());

        let mut allowed_uc_users: BTreeSet<UserId> = BTreeSet::new();
        allowed_uc_users.insert(peer.user);
        if let Some(ref dom) = existing_dom
            && (peer_is_member_before || is_same_user_device)
        {
            allowed_uc_users.insert(dom.genesis().founder);
            allowed_uc_users.insert(dom.current_owner());
            for &u in dom.members().keys() {
                allowed_uc_users.insert(u);
            }
        }
        if let Some(pid) = parent_domain
            && (peer_is_member_before || is_same_user_device)
            && let Some(pdom) = self.node.domain_state(pid)?
        {
            allowed_uc_users.insert(pdom.genesis().founder);
            allowed_uc_users.insert(pdom.current_owner());
        }

        // Dry-run offered domain controls even when `!peer_is_member_before`: this read-only
        // preview admits ONLY users referenced by cryptographically verified Owner/Manager-signed
        // domain controls, enabling >256-member/control onboarding without allowing foreign UCR injection.
        let (accepted_dc_users, certified_prefix_ids) = if !offered_domain_controls.is_empty() {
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

        for uc in offered_user_controls {
            if !allowed_uc_users.contains(&uc.user) {
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort sync intake of scoped peer user controls"
            )]
            let _ = self.node.apply_user_control(uc).await;
        }

        let local_dev_opt = self.node.local_device().ok();
        let mut controls_applied = false;
        let mut secrets_updated = false;
        let mut offered_scoped_dcs = 0usize;
        let mut all_scoped_dcs_valid = true;
        for dc in offered_domain_controls {
            let dc_domain = dc.domain;
            if dc_domain != domain && Some(dc_domain) != parent_domain {
                continue;
            }
            if existing_dom.is_none()
                && !is_same_user_device
                && matches!(dc.op, DomainControlOp::Genesis { .. })
            {
                continue;
            }
            offered_scoped_dcs = offered_scoped_dcs.saturating_add(1);
            let dc_cid = dc.control_id();
            let dc_parents_digest = dc.parents_digest();
            let dc_epoch = dc.owner_epoch;
            let dc_commit = dc.phase_secret_commit;
            let dc_key_dist = dc.key_distribution.clone();
            let dc_grant_op = match &dc.op {
                DomainControlOp::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                } => Some((*target_phase, *recipient, envelope.clone())),
                _ => None,
            };
            let replay_prefix = certified_prefix_ids.contains(&dc_cid);
            if let Ok(head) = self
                .node
                .apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay_prefix)
                .await
            {
                controls_applied = true;
                if dc_domain == domain
                    && let Some(ref local_dev) = local_dev_opt
                {
                    let grant_ref = dc_grant_op.as_ref().map(|(tp, rec, env)| (*tp, *rec, env));
                    if self
                        .extract_secrets_from_control(
                            local_dev,
                            domain,
                            head,
                            dc_parents_digest,
                            dc_epoch,
                            dc_commit,
                            dc_key_dist.as_deref(),
                            grant_ref,
                            None,
                        )
                        .await?
                    {
                        secrets_updated = true;
                    }
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                    domain: dc_domain,
                    head,
                });
            } else {
                all_scoped_dcs_valid = false;
            }
        }
        if controls_applied || secrets_updated {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort topic refresh/leave after peer sync control intake"
            )]
            let _ = self.refresh_or_leave_domain_topic(domain).await;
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

        let dom_opt = self.node.domain_state(domain)?;
        let remote_control_head = dom_opt.as_ref().map(domain_frontier_id);
        let mut all_domain_controls = Vec::new();
        let mut parent_head_opt = None;
        if let Some(ref dom) = dom_opt {
            if let Some(pid) = dom.genesis().parent_domain() {
                parent_head_opt = self
                    .node
                    .domain_state(pid)?
                    .as_ref()
                    .map(domain_frontier_id);
                if known_parent_head != parent_head_opt {
                    all_domain_controls.extend(self.node.domain_control_records(pid)?);
                }
            }
            if known_domain_head != remote_control_head || known_parent_head != parent_head_opt {
                all_domain_controls.extend(dom.control_records_topo().into_iter().cloned());
            }
        }
        let d_off = usize::try_from(domain_control_offset)
            .unwrap_or(all_domain_controls.len())
            .min(all_domain_controls.len());
        let d_end = d_off
            .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
            .min(all_domain_controls.len());
        let has_more_domain_controls = d_end < all_domain_controls.len();
        let domain_controls = all_domain_controls[d_off..d_end].to_vec();

        let essential_uc = self
            .node
            .domain_essential_bootstrap_user_controls(domain, &[peer.user])?;
        let member_uc = self.node.domain_member_user_controls(domain)?;
        let mut seen_uc: BTreeSet<(UserId, u64)> = BTreeSet::new();
        let mut all_user_controls = Vec::new();
        for uc in essential_uc.into_iter().chain(member_uc) {
            if seen_uc.insert((uc.user, uc.seq)) {
                all_user_controls.push(uc);
            }
        }
        let u_off = usize::try_from(user_control_offset)
            .unwrap_or(all_user_controls.len())
            .min(all_user_controls.len());
        let u_end = u_off
            .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
            .min(all_user_controls.len());
        let has_more_user_controls = u_end < all_user_controls.len();
        let user_controls = all_user_controls[u_off..u_end].to_vec();

        let can_serve_key_dist = self
            .responder_can_serve_head_key_dist(domain, dom_opt.as_ref())
            .await?;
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
                && let Some(ref dom) = dom_opt
            {
                page_phases.extend(dom.tips().iter().copied());
            }
            self.seal_authorized_phase_secrets(domain, peer, page_phases)?
        } else if domain_control_offset == 0 && !can_serve_key_dist {
            if let Some(ref dom) = dom_opt {
                let tip_phases: Vec<DomainControlId> = dom.tips().iter().copied().collect();
                self.seal_authorized_phase_secrets(domain, peer, tip_phases)?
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
        let mut all_local_domain_controls = Vec::new();
        let mut expected_parent_domain = None;
        let mut known_domain_head = None;
        let mut known_parent_head = None;
        if let Some(dom) = self.node.domain_state(domain)? {
            known_domain_head = Some(domain_frontier_id(&dom));
            expected_parent_domain = dom.genesis().parent_domain();
            if let Some(pid) = expected_parent_domain {
                known_parent_head = self
                    .node
                    .domain_state(pid)?
                    .as_ref()
                    .map(domain_frontier_id);
                all_local_domain_controls.extend(self.node.domain_control_records(pid)?);
            }
            all_local_domain_controls.extend(dom.control_records_topo().into_iter().cloned());
        }
        // Order essential control-chain UCRs (signers, owners, self) ahead of passive member UCRs
        // and pair domain controls with user controls on every push_only page so newly onboarded
        // peers deliver membership proof on the earliest possible round-trips.
        let essential_uc = self
            .node
            .domain_essential_bootstrap_user_controls(domain, &[])?;
        let all_member_uc = self.node.domain_member_user_controls(domain)?;
        let mut seen_uc_keys: BTreeSet<(UserId, u64)> = BTreeSet::new();
        let mut all_local_user_controls = Vec::with_capacity(all_member_uc.len());
        for uc in essential_uc.into_iter().chain(all_member_uc) {
            if seen_uc_keys.insert((uc.user, uc.seq)) {
                all_local_user_controls.push(uc);
            }
        }

        let mut u_push_off = 0usize;
        let mut d_push_off = 0usize;
        while all_local_user_controls.len().saturating_sub(u_push_off) > MAX_SYNC_CONTROL_PAGE_ITEMS
            || all_local_domain_controls.len().saturating_sub(d_push_off)
                > MAX_SYNC_CONTROL_PAGE_ITEMS
        {
            let u_end = u_push_off
                .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                .min(all_local_user_controls.len());
            let d_end = d_push_off
                .saturating_add(MAX_SYNC_CONTROL_PAGE_ITEMS)
                .min(all_local_domain_controls.len());
            let push_req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: 0,
                user_control_offset: 0,
                push_only: true,
                offered_domain_controls: all_local_domain_controls[d_push_off..d_end].to_vec(),
                offered_user_controls: all_local_user_controls[u_push_off..u_end].to_vec(),
            };
            let push_resp = self.stream_rpc(stream, &push_req).await?;
            if !matches!(push_resp, PeerLinkResp::SyncControls(_)) {
                return Err(FabricError::Unauthorized);
            }
            u_push_off = u_end;
            d_push_off = d_end;
        }

        let mut d_pull_off = 0u64;
        let mut u_pull_off = 0u64;
        let mut first_pull = true;
        let mut controls_applied = false;
        let mut secrets_updated = false;
        let mut negotiated_shared_objects = local_aoi.clone();
        let mut staged_user_controls: Vec<UserControlRecordV1> = Vec::new();
        let mut staged_domain_controls: Vec<DomainControlRecordV1> = Vec::new();
        let mut staged_phase_envelopes: Vec<(DomainControlId, HpkeBox)> = Vec::new();

        for page_idx in 0..MAX_CONTROL_SYNC_PAGES {
            let (offered_dc, offered_uc) = if first_pull {
                first_pull = false;
                (
                    all_local_domain_controls[d_push_off..].to_vec(),
                    all_local_user_controls[u_push_off..].to_vec(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            let req = PeerLinkReq::SyncControls {
                domain,
                aoi: local_aoi.clone(),
                known_domain_head,
                known_parent_head,
                domain_control_offset: d_pull_off,
                user_control_offset: u_pull_off,
                push_only: false,
                offered_domain_controls: offered_dc,
                offered_user_controls: offered_uc,
            };
            let resp = self.stream_rpc(stream, &req).await?;
            let PeerLinkResp::SyncControls(ctrl_payload) = resp else {
                return Err(FabricError::Unauthorized);
            };
            let SyncControlsResponsePayload {
                user_controls,
                has_more_user_controls,
                domain_controls,
                has_more_domain_controls,
                remote_control_head: _,
                shared_objects,
                remote_aoi_version: _,
                phase_secret_envelopes,
            } = *ctrl_payload;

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

        let mut allowed_pull_users: BTreeSet<UserId> = BTreeSet::new();
        allowed_pull_users.insert(verified.peer().user);
        if let Some(dom) = self.node.domain_state(domain)? {
            allowed_pull_users.insert(dom.genesis().founder);
            allowed_pull_users.insert(dom.current_owner());
            for &u in dom.members().keys() {
                allowed_pull_users.insert(u);
            }
        }
        if let Some(pid) = expected_parent_domain
            && let Some(pdom) = self.node.domain_state(pid)?
        {
            allowed_pull_users.insert(pdom.genesis().founder);
            allowed_pull_users.insert(pdom.current_owner());
        }
        let (accepted_dc_users, certified_prefix_ids) =
            self.node.preview_accepted_control_sync_users(
                domain,
                expected_parent_domain,
                &staged_user_controls,
                &staged_domain_controls,
            )?;
        allowed_pull_users.extend(accepted_dc_users);
        for uc in staged_user_controls {
            if !allowed_pull_users.contains(&uc.user) {
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort intake of verified domain-relevant user controls"
            )]
            let _ = self.node.apply_user_control(uc).await;
        }

        let mut external_key_fetches: Vec<ExternalKeyFetchTask> = Vec::new();
        let local_dev_opt = self.node.local_device().ok();
        for dc in staged_domain_controls {
            let dc_domain = dc.domain;
            if dc_domain != domain && Some(dc_domain) != expected_parent_domain {
                continue;
            }
            let dc_cid = dc.control_id();
            let dc_parents_digest = dc.parents_digest();
            let dc_epoch = dc.owner_epoch;
            let dc_commit = dc.phase_secret_commit;
            let dc_key_dist = dc.key_distribution.clone();
            let dc_grant_op = match &dc.op {
                DomainControlOp::GrantPhaseAccess {
                    target_phase,
                    recipient,
                    envelope,
                } => Some((*target_phase, *recipient, envelope.clone())),
                _ => None,
            };
            let replay_prefix = certified_prefix_ids.contains(&dc_cid);
            if let Ok(head) = self
                .node
                .apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay_prefix)
                .await
            {
                controls_applied = true;
                if expected_parent_domain.is_none() && dc_domain == domain {
                    expected_parent_domain = self
                        .node
                        .domain_state(domain)?
                        .and_then(|d| d.genesis().parent_domain());
                }
                if dc_domain == domain
                    && let Some(ref local_dev) = local_dev_opt
                {
                    let grant_ref = dc_grant_op.as_ref().map(|(tp, rec, env)| (*tp, *rec, env));
                    if self
                        .extract_secrets_from_control(
                            local_dev,
                            domain,
                            head,
                            dc_parents_digest,
                            dc_epoch,
                            dc_commit,
                            dc_key_dist.as_deref(),
                            grant_ref,
                            Some(&mut external_key_fetches),
                        )
                        .await?
                    {
                        secrets_updated = true;
                    }
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                    domain: dc_domain,
                    head,
                });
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
        }

        if controls_applied || secrets_updated {
            self.refresh_or_leave_domain_topic(domain).await?;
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
