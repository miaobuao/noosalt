//! Implementation of [`FabricDataPlane`], [`FabricCeremonies`], and [`FabricStorageAdmin`] for
//! [`FabricNode`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobCompressionPolicy, BlobRef, BlobWriteSessionId, BoundedCanonicalSet,
    DeviceId, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1, DomainGenesisV1,
    DomainRosterPage, DomainTopology, EndpointId, FabricKvOp, GrantAudience, GrantableRole,
    HistorySealV1, InvitationBundleV1, InvitationId, JoinGrantState,
    KEY_DIST_INLINE_MAX_RECIPIENTS, KernelError, LeaseId, MAX_INLINE_SEAL_RECORDS,
    MAX_RETAINED_REFS_PER_RECORD, NodeLifecycleStatus, NodeStorageAccounting, ObjectGenesisV1,
    ObjectHeadSummary, ObjectId, ObjectLease, ObjectRecordQuery, PairingBundleV1,
    PairingCeremonyId, PhaseSecret, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RecordSummaryPage, RecoveryAssistBundleV1, RetentionRef, Role, RosterPageQuery, SealChunkCoord,
    SealChunkCount, SpaceId, StorageReclaimReport, SubkeyOriginPage, SubkeyOriginQuery, TipsQuery,
    TopicScope, UserControlOp, UserControlRecordV1, UserDeviceSummary, UserId, UserIdentity,
    derive_history_seal_root, derive_parents_digest, derive_phase_secret_commit,
    seal_sharded_key_distribution,
};
use tokio::sync::{Semaphore, broadcast};
use zeroize::Zeroizing;

use crate::ceremonies::{
    ApproverPairingEntry, ApproverPairingState, EnrolleePairingEntry, PendingInvitationEntry,
};
use crate::direct::{
    DirectStreamFilter, DirectStreamHandle, DirectStreamListener, DirectStreamSpec,
};
use crate::drop::{
    BlindAccessTokenInfo, BlindAccessTokenScope, BlindClientRoutingPolicy, BlindCustodianPolicy,
    BlindCustodianStats, DomainNotifyWatchEntry, IssuedBlindAccessToken, UserDropPayloadV1,
};
use crate::engine::{FabricBucket, FabricError, FabricNode};
use crate::facade::{
    AppendRecordRequest, ApproverPairingSnapshot, AreaOfInterest, DomainGenesisSpec,
    DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot, EnrolleePairingSnapshot,
    EphemeralPublishRequest, FabricCeremonies, FabricDataPlane, FabricEvent, FabricFuture,
    FabricNodeStatus, FabricStorageAdmin, NodeIdentityStatus, ObjectRecordPage, OpenedRecord,
    PendingInvitationSnapshot, ProgressCounter,
};
use crate::wire::{
    DropTtlMs, EphemeralTarget, GossipFrameV1, MAX_SYNC_CONTROL_PAGE_ITEMS, PeerLinkReq,
    PeerLinkResp,
};

impl FabricCeremonies for FabricNode {
    fn status(&self) -> FabricFuture<'_, Result<FabricNodeStatus, FabricError>> {
        Box::pin(async move {
            let net = self.node.raw_net();
            let identity = match self.node.lifecycle_status() {
                NodeLifecycleStatus::Uninitialized => NodeIdentityStatus::Uninitialized,
                NodeLifecycleStatus::Locked => NodeIdentityStatus::Locked,
                NodeLifecycleStatus::Unlocked { user, device } => {
                    NodeIdentityStatus::Unlocked { user, device }
                }
            };
            let (connected_peers, known_peers) = self
                .state
                .lock()
                .map(|st| (st.preferred_sessions.len(), st.known_peers.len()))
                .unwrap_or((0, 0));
            let relay_urls = net.local_relay_urls();
            let relay_connected = !relay_urls.is_empty();
            Ok(FabricNodeStatus {
                identity,
                endpoint: net.local_endpoint_id(),
                addrs: net.local_addrs(),
                relay_urls,
                relay_connected,
                connected_peers,
                known_peers,
                key_security_tier: self.node.key_security_tier(),
                has_sealed_root: self.node.has_sealed_root(),
                recovery_backup_exported_at_ms: self.node.recovery_backup_exported_at_ms(),
            })
        })
    }

    fn lock(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            // Lock LocalNode FIRST so no concurrent inbound/outbound handshake can race past teardown.
            self.node.lock().await?;
            self.session_shutdown_tx
                .send_modify(|gen_id| *gen_id = gen_id.wrapping_add(1));
            if let Ok(mut drop_st) = self.drop.lock() {
                drop_st.dht.local_seed = Zeroizing::new([0u8; 32]);
                drop_st.dht.local_seed_initialized = false;
                drop_st.access_tokens.clear();
                drop_st.access_tokens_hydrated = false;
                drop_st.client_routing.dedicated_nodes.clear();
                drop_st.blind_pushed_chunks.clear();
            }
            self.abort_service_stream_tasks();
            self.notify_service_handlers_lock();
            let (stale_leases, stale_topics) = if let Ok(mut st) = self.state.lock() {
                let mut leases: Vec<LeaseId> = st
                    .pending_blob_leases
                    .values()
                    .flat_map(|v| v.iter().copied())
                    .collect();
                leases.extend(st.pending_object_leases.values().copied());
                st.pending_blob_leases.clear();
                st.pending_object_leases.clear();
                st.topic_bootstrapped_peers.clear();
                st.full_uc_synced_head.clear();
                st.last_emitted_digest.clear();
                st.hot_cold.clear_runtime_patrols();
                let topics = st.topics.clear_returning_topics();
                (leases, topics)
            } else {
                (Vec::new(), Vec::new())
            };
            for lid in stale_leases {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of pending leases during node lock"
                )]
                let _ = self.node.release_object_lease(lid);
            }
            if let Ok(mut guard) = self.ceremonies.lock() {
                guard.issued_invitation_secrets.clear();
                guard.pending_invitations.clear();
                guard.recovery_assist_secrets.clear();
                guard.approver_pairings.clear();
                guard.enrollee_pairing = None;
            }
            self.notify_blind_access_policy_changed();
            for topic in stale_topics {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort leave of active gossip topics during node lock"
                )]
                let _ = self.node.raw_net().leave_topic(topic).await;
            }
            self.teardown_all_sessions().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn unlock(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.node.unlock().await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hydration of persisted invitation secrets on unlock"
            )]
            let _ = self.hydrate_issued_invitation_secrets().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hydration of persisted pending invitations on unlock"
            )]
            let _ = self.hydrate_pending_invitations().await;
            self.ensure_dht_signer_hydrated().await?;
            self.hydrate_blind_access_tokens().await?;
            self.notify_service_handlers_unlock();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hot-domain gossip reconciliation on unlock"
            )]
            let _ = self.reconcile_hot_domains().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn initialize_identity(
        &self,
        user: UserIdentity,
        device_seed: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(async move {
            let dev = self.node.initialize_identity(&user, device_seed).await?;
            self.ensure_dht_signer_hydrated().await?;
            self.hydrate_blind_access_tokens().await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(dev.device_ref())
        })
    }

    fn initialize_identity_with_root_entropy(
        &self,
        root_entropy: [u8; 32],
        device_seed: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(async move {
            let dev = self
                .node
                .initialize_identity_with_root_entropy(root_entropy, device_seed)
                .await?;
            self.ensure_dht_signer_hydrated().await?;
            self.hydrate_blind_access_tokens().await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(dev.device_ref())
        })
    }

    fn unseal_root_entropy(
        &self,
    ) -> FabricFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, FabricError>> {
        Box::pin(async move { Ok(self.node.unseal_root_entropy().await?) })
    }

    fn mark_recovery_backup_exported(
        &self,
        timestamp_ms: u64,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.node
                .mark_recovery_backup_exported(timestamp_ms)
                .await?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn list_devices(&self) -> FabricFuture<'_, Result<Vec<UserDeviceSummary>, FabricError>> {
        Box::pin(async move {
            let user = self.node.local_device()?.user_id();
            Ok(self.node.user_devices(user)?)
        })
    }

    fn request_management_handover(
        &self,
    ) -> FabricFuture<'_, Result<UserControlRecordV1, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let devices = self.node.user_devices(dev.user_id())?;
            let Some(mgmt) = devices
                .iter()
                .find(|d| d.status.is_management_host())
                .copied()
            else {
                return Err(FabricError::Unauthorized);
            };
            if mgmt.device == dev.device_id() {
                let rec = self
                    .node
                    .apply_local_user_control(UserControlOp::SetManagementHost {
                        device: dev.device_id(),
                    })
                    .await?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::HostChanged);
                return Ok(rec);
            }
            let mgmt_endpoint = mgmt.endpoint.ok_or_else(|| {
                FabricError::Transport("management host endpoint is unavailable".into())
            })?;
            let (verified, stream) = self.open_authenticated_peer_stream(mgmt_endpoint).await?;
            if verified.peer().user != dev.user_id() || verified.peer().device != mgmt.device {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            }
            let local_ucs = self.node.user_control_records(dev.user_id())?;
            let known_seq = if local_ucs.len() < MAX_SYNC_CONTROL_PAGE_ITEMS {
                0
            } else {
                local_ucs.len() as u64
            };

            // Phase 1: Request sovereign root entropy and missing user-control tail from host.
            let payload_resp = match self
                .stream_rpc(
                    stream.as_ref(),
                    &PeerLinkReq::RequestManagementHandover {
                        known_user_control_seq: known_seq,
                    },
                )
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    stream.close().await;
                    return Err(err);
                }
            };
            let PeerLinkResp::ManagementHandoverPayload {
                root_entropy,
                user_controls_tail,
            } = payload_resp
            else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            if !user_controls_tail.is_empty()
                && let Err(err) = self
                    .node
                    .apply_user_controls_batch(user_controls_tail)
                    .await
            {
                stream.close().await;
                return Err(err.into());
            }

            // Phase 2: Durably seal root entropy locally with pending_seq guard BEFORE host commits.
            let mut staged_root = false;
            if let Some(secret) = root_entropy {
                if let Err(err) = self
                    .node
                    .stage_handover_sealed_root(*secret.expose_bytes())
                    .await
                {
                    stream.close().await;
                    return Err(err.into());
                }
                staged_root = true;
            }

            // Phase 3: Commit SetManagementHost on old host (atomically scrubbing its sealed root).
            let commit_resp = self
                .stream_rpc(stream.as_ref(), &PeerLinkReq::CommitManagementHandover)
                .await;
            stream.close().await;

            match commit_resp {
                Ok(PeerLinkResp::ManagementHandoverCommitted { control }) => {
                    self.node.apply_user_control(*control.clone()).await?;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "watch channel may have no subscribers"
                    )]
                    let _ = self.events_tx.send(FabricEvent::HostChanged);
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort sync propagation after management handover"
                    )]
                    let _ = self.trigger_sync().await;
                    Ok(*control)
                }
                Ok(PeerLinkResp::Unauthorized) => {
                    if staged_root {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort cleanup of staged handover root on pre-commit rejection"
                        )]
                        let _ = self.node.abort_handover_sealed_root().await;
                    }
                    Err(FabricError::Unauthorized)
                }
                Ok(_) => Err(FabricError::Transport(
                    "unexpected response during management handover commit".into(),
                )),
                Err(err) => Err(err),
            }
        })
    }

    fn retire_device(
        &self,
        device: DeviceId,
    ) -> FabricFuture<'_, Result<UserControlRecordV1, FabricError>> {
        Box::pin(async move {
            let local_dev = self.node.local_device()?;
            let retired_ep = self
                .node
                .user_devices(local_dev.user_id())?
                .into_iter()
                .find(|d| d.device == device)
                .and_then(|d| d.endpoint);
            let rec = self
                .node
                .apply_local_user_control(UserControlOp::RetireDevice { device })
                .await?;
            if let Some(ep) = retired_ep
                && device != local_dev.device_id()
            {
                self.node.raw_net().disconnect_endpoint(ep).await;
            }
            if device == local_dev.device_id() {
                self.teardown_local_device_retirement().await;
            } else {
                self.enforce_retired_device_teardown(DeviceRef {
                    user: local_dev.user_id(),
                    device,
                })
                .await;
                let owned_domains = self.node.list_domains()?;
                for domain in owned_domains {
                    if self.node.effective_role(domain, local_dev.user_id())? == Some(Role::Owner) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort rotation across owned domains; parent-blocked domains stay untouched"
                        )]
                        let _ = self
                            .apply_domain_control(domain, DomainControlOp::RotatePhase)
                            .await;
                    }
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::HostChanged);
            }
            Ok(rec)
        })
    }

    fn create_pairing_offer(&self) -> FabricFuture<'_, Result<PairingBundleV1, FabricError>> {
        Box::pin(async move { self.create_pairing_offer_impl().await })
    }

    fn join_pairing(
        &self,
        bundle: PairingBundleV1,
    ) -> FabricFuture<'_, Result<EnrolleePairingSnapshot, FabricError>> {
        Box::pin(async move { self.join_pairing_impl(bundle).await })
    }

    fn enrollee_pairing_status(
        &self,
    ) -> FabricFuture<'_, Result<Option<EnrolleePairingSnapshot>, FabricError>> {
        Box::pin(async move { self.poll_enrollee_pairing_impl().await })
    }

    fn enrollee_pairing_snapshot(
        &self,
    ) -> FabricFuture<'_, Result<Option<EnrolleePairingSnapshot>, FabricError>> {
        Box::pin(async move {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            Ok(guard
                .enrollee_pairing
                .as_ref()
                .map(EnrolleePairingEntry::snapshot))
        })
    }

    fn reset_enrollee_pairing(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.enrollee_pairing = None;
            drop(guard);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::PairingUpdated);
            Ok(())
        })
    }

    fn list_pairings(&self) -> FabricFuture<'_, Result<Vec<ApproverPairingSnapshot>, FabricError>> {
        Box::pin(async move {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            Ok(guard
                .approver_pairings
                .values()
                .map(ApproverPairingEntry::snapshot)
                .collect())
        })
    }

    fn approve_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>> {
        Box::pin(async move { self.approve_pairing_impl(ceremony).await })
    }

    fn reject_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>> {
        Box::pin(async move {
            let snap = {
                let mut guard = self
                    .ceremonies
                    .lock()
                    .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                let entry = guard
                    .approver_pairings
                    .get_mut(&ceremony)
                    .ok_or(FabricError::Unauthorized)?;
                let candidate = match &entry.state {
                    ApproverPairingState::Offered => None,
                    ApproverPairingState::Verified { candidate } => Some(candidate.clone()),
                    ApproverPairingState::Rejected { candidate } => candidate.clone(),
                    ApproverPairingState::Approving { .. }
                    | ApproverPairingState::Approved { .. } => {
                        return Err(FabricError::Unauthorized);
                    }
                };
                entry.state = ApproverPairingState::Rejected { candidate };
                entry.snapshot()
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::PairingUpdated);
            Ok(snap)
        })
    }

    fn dismiss_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.approver_pairings.remove(&ceremony);
            drop(guard);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::PairingUpdated);
            Ok(())
        })
    }

    fn create_recovery_assist_bundle(
        &self,
    ) -> FabricFuture<'_, Result<RecoveryAssistBundleV1, FabricError>> {
        Box::pin(async move {
            let _ = self.node.local_device()?;
            let assist_secret = self.arm_recovery_assist_secret()?;
            let net = self.node.raw_net();
            net.wait_local_addrs_ready(std::time::Duration::from_secs(5))
                .await;
            Ok(RecoveryAssistBundleV1 {
                endpoint: net.local_endpoint_id(),
                addrs: crate::ceremonies::sanitize_ceremony_addrs(net.local_addrs()),
                assist_secret,
            })
        })
    }

    fn recover_identity_from_peer(
        &self,
        user: UserIdentity,
        assist: RecoveryAssistBundleV1,
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(async move { self.recover_identity_from_peer_impl(&user, assist).await })
    }

    fn recover_identity_from_peer_with_root(
        &self,
        root_entropy: [u8; 32],
        assist: RecoveryAssistBundleV1,
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(self.recover_identity_from_peer_with_root_impl(root_entropy, assist))
    }

    fn recover_identity_standalone(
        &self,
        root_entropy: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(async move { self.recover_identity_standalone_impl(root_entropy).await })
    }

    fn create_invitation(
        &self,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        role: GrantableRole,
        audience: GrantAudience,
        expires_at_unix_secs: Option<NonZeroU64>,
        hint_space_name: Option<String>,
    ) -> FabricFuture<'_, Result<(InvitationId, InvitationBundleV1), FabricError>> {
        Box::pin(async move {
            self.create_invitation_impl(
                domain,
                space,
                role,
                audience,
                expires_at_unix_secs,
                hint_space_name,
            )
            .await
        })
    }

    fn claim_invitation(
        &self,
        bundle: InvitationBundleV1,
    ) -> FabricFuture<'_, Result<PendingInvitationSnapshot, FabricError>> {
        Box::pin(self.claim_invitation_impl(bundle))
    }

    fn list_pending_invitations(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PendingInvitationSnapshot>, FabricError>> {
        Box::pin(async move {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            Ok(guard
                .pending_invitations
                .values()
                .map(PendingInvitationEntry::snapshot)
                .collect())
        })
    }

    fn cancel_pending_invitation(
        &self,
        invitation_id: InvitationId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            {
                let mut guard = self
                    .ceremonies
                    .lock()
                    .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                guard.pending_invitations.remove(&invitation_id);
            }
            self.persist_pending_invitations().await?;
            Ok(())
        })
    }

    fn list_domain_grants(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<JoinGrantState>, FabricError>> {
        Box::pin(async move {
            let dom = self
                .node
                .domain_state(domain)?
                .ok_or(KernelError::UnknownDomain)?;
            Ok(dom.join_grants().values().cloned().collect())
        })
    }

    fn revoke_domain_grant(
        &self,
        domain: AccessDomainId,
        grant_id: InvitationId,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>> {
        Box::pin(async move {
            if let Ok(mut guard) = self.ceremonies.lock() {
                guard.issued_invitation_secrets.remove(&grant_id);
            }
            self.persist_issued_invitation_secrets().await?;
            self.apply_domain_control(domain, DomainControlOp::RevokeJoinGrant { grant_id })
                .await
        })
    }
}

impl FabricDataPlane for FabricNode {
    fn local_user(&self) -> FabricFuture<'_, Result<UserId, FabricError>> {
        Box::pin(async move { Ok(self.node.local_device()?.user_id()) })
    }

    fn local_device_ref(&self) -> FabricFuture<'_, Result<DeviceRef, FabricError>> {
        Box::pin(async move { Ok(self.node.local_device()?.device_ref()) })
    }

    fn wall_clock_ms(&self) -> u64 {
        self.node.env().wall_clock_ms()
    }

    fn fill_random(&self, dst: &mut [u8]) {
        self.node.env().fill_random(dst);
    }

    fn store_id(&self) -> [u8; 32] {
        self.node.store_id_bytes()
    }

    fn create_domain(
        &self,
        spec: DomainGenesisSpec,
    ) -> FabricFuture<'_, Result<AccessDomainId, FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let (topology, parent_anchor) = match spec.parent_domain {
                None => (DomainTopology::Root, None),
                Some(pid) => {
                    let anchor = self
                        .node
                        .domain_state(pid)?
                        .ok_or(KernelError::MissingParentControlAnchor)?
                        .head();
                    (
                        DomainTopology::ManagedChild {
                            parent_domain: pid,
                            parent_control_anchor: anchor,
                        },
                        Some(anchor),
                    )
                }
            };
            let genesis = DomainGenesisV1 {
                domain: spec.domain,
                topology,
                founder: dev.user_id(),
            };
            let _ = parent_anchor;
            let mut secret_bytes = Zeroizing::new([0u8; 32]);
            self.node.env().fill_random(&mut *secret_bytes);
            let phase_secret = PhaseSecret::from_bytes(*secret_bytes);
            let commit = derive_phase_secret_commit(spec.domain, &phase_secret);
            let record = DomainControlRecordV1::sign_genesis(
                genesis,
                spec.initial_members,
                commit,
                None,
                &dev,
            );
            let _head = self
                .node
                .apply_domain_controls_atomic_with_crypto(
                    vec![record],
                    Some(phase_secret),
                    &[],
                    Vec::new(),
                    false,
                )
                .await?;
            let drop_mode = if self.has_blind_drop_targets() {
                crate::hot_cold::DropReconcileMode::AwaitOnChange
            } else {
                crate::hot_cold::DropReconcileMode::None
            };
            let _ = self
                .record_domain_activity_and_reconcile(spec.domain, drop_mode)
                .await?;
            Ok(spec.domain)
        })
    }

    fn list_domains(&self) -> FabricFuture<'_, Result<Vec<AccessDomainId>, FabricError>> {
        Box::pin(async move { Ok(self.node.list_domains()?) })
    }

    fn forget_domain_tree(
        &self,
        root_domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let parent_map = self.node.domain_parent_map()?;
            let mut targets = Vec::new();
            for &dom in parent_map.keys() {
                let mut cur = Some(dom);
                let mut depth = 0usize;
                let mut belongs = false;
                while let Some(d) = cur {
                    if d == root_domain {
                        belongs = true;
                        break;
                    }
                    depth += 1;
                    if depth > 64 {
                        break;
                    }
                    cur = parent_map.get(&d).copied().flatten();
                }
                if belongs {
                    targets.push((depth, dom));
                }
            }
            if targets.is_empty() {
                targets.push((0, root_domain));
            }
            targets.sort_by_key(|a| std::cmp::Reverse(a.0));

            let target_set: BTreeSet<AccessDomainId> = targets.iter().map(|(_, d)| *d).collect();
            let mut obl_keys_to_delete: Vec<Vec<u8>> = Vec::new();
            let mut drop_obl_keys_to_delete: Vec<Vec<u8>> = Vec::new();

            // 1. Collect mailbox buckets belonging to forgotten domains while secrets still exist.
            let mut forgotten_buckets: BTreeSet<crate::drop::DropBucketId> = self
                .drop
                .lock()
                .map(|st| {
                    st.bucket_domain_map
                        .iter()
                        .filter(|(_, d)| target_set.contains(*d))
                        .map(|(&b, _)| b)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(local_user) = self.node.local_user_opt() {
                for &dom in &target_set {
                    if let Ok(Some(dom_state)) = self.node.domain_state(dom)
                        && let Ok(Some(sec)) = self.node.domain_phase_secret(dom, dom_state.head())
                    {
                        forgotten_buckets
                            .insert(crate::drop::derive_domain_blind_mailbox(dom, &sec).mailbox_id);
                        forgotten_buckets.insert(
                            crate::drop::derive_user_blind_mailbox(dom, &sec, local_user)
                                .mailbox_id,
                        );
                    }
                }
            }

            // 2. Serialize domain forget, Gossip leave, DomainActivity purge, and hot-slot refill
            //    under `hot_reconcile_gate` so concurrent activity writes cannot resurrect rows.
            {
                let _hot_gate = self.hot_reconcile_gate.lock().await;
                self.cancel_streams_for_domains(&target_set);
                for &(_, dom) in &targets {
                    self.node.forget_domain(dom).await?;
                }
                for &(_, dom) in &targets {
                    self.leave_domain_topic(dom).await;
                }

                if let Ok(mut gates) = self.domain_control_gates.lock() {
                    for &dom in &target_set {
                        gates.remove(&dom);
                    }
                }

                if let Ok(mut st) = self.state.lock() {
                    for &dom in &target_set {
                        st.aoi.remove(&dom);
                        st.last_emitted_digest.remove(&dom);
                        st.completed_obligations.remove(&dom);
                        st.sparse_peers.remove_domain(dom);
                    }
                    st.hot_cold.remove_domains(&target_set);
                    st.recent_peer_offers
                        .retain(|(d, _), _| !target_set.contains(d));
                    st.recent_peer_queries
                        .retain(|(d, _), _| !target_set.contains(d));
                    st.converged_shared
                        .retain(|(_, d), _| !target_set.contains(d));
                    st.full_uc_synced_head
                        .retain(|(_, d), _| !target_set.contains(d));
                    st.pending_object_leases
                        .retain(|(d, _), _| !target_set.contains(d));
                    st.obligations.retain(|rid, entry| {
                        if target_set.contains(&entry.domain) {
                            obl_keys_to_delete.push(rid.as_bytes().to_vec());
                            false
                        } else {
                            true
                        }
                    });
                    #[cfg(not(target_arch = "wasm32"))]
                    st.in_flight_syncs.retain(|(_, d)| !target_set.contains(d));
                }

                if let Ok(mut drop_st) = self.drop.lock() {
                    drop_st
                        .bucket_domain_map
                        .retain(|_, d| !target_set.contains(d));
                    drop_st
                        .pending_gap_sync_domains
                        .retain(|d| !target_set.contains(d));
                    drop_st.offline_obligations.retain(|rid, obl| {
                        if target_set.contains(&obl.domain)
                            || target_set.contains(&obl.parent_domain)
                        {
                            drop_obl_keys_to_delete.push(rid.as_bytes().to_vec());
                            false
                        } else {
                            true
                        }
                    });
                    drop_st.prune_delivered_offline_for_domains(&target_set);
                }

                if let Ok(mut cer) = self.ceremonies.lock() {
                    cer.pending_invitations
                        .retain(|_, entry| !target_set.contains(&entry.domain));
                }

                let mut kv_ops = Vec::with_capacity(
                    obl_keys_to_delete.len() + drop_obl_keys_to_delete.len() + target_set.len() * 2,
                );
                for key in obl_keys_to_delete {
                    kv_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::Obligations as u8,
                        key,
                    });
                }
                for key in drop_obl_keys_to_delete {
                    kv_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::OfflineObl as u8,
                        key,
                    });
                }
                for &dom in &target_set {
                    kv_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::DropGapSync as u8,
                        key: dom.as_bytes().to_vec(),
                    });
                    kv_ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::DomainActivity as u8,
                        key: dom.as_bytes().to_vec(),
                    });
                }
                if !kv_ops.is_empty() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort fabric KV purge during domain removal"
                    )]
                    let _ = self.node.fabric_kv().commit(kv_ops).await;
                }

                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort refill of freed hot-set slot after forgetting domains"
                )]
                let _ = self.reconcile_hot_domains_locked(true).await;
            }

            // 3. After releasing `hot_reconcile_gate`, reconcile live BlindDrop subscriptions
            //    atomically under `drop_reconcile_gate` (incrementally removing forgotten buckets
            //    and adding any cold domain promoted into the freed hot slot, with zero reconnect).
            if (!forgotten_buckets.is_empty() || self.has_blind_drop_targets())
                && let Some(fabric) = self.weak_self().upgrade()
            {
                fabric.reconcile_drop_subscriptions().await;
            }

            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::HostChanged);
            Ok(())
        })
    }

    fn domain_info(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Option<DomainInfoSnapshot>, FabricError>> {
        Box::pin(async move {
            let Some(dom) = self.node.domain_state(domain)? else {
                return Ok(None);
            };
            let parent_domain = dom.genesis().parent_domain();
            let parent_state = match parent_domain {
                Some(pid) => self.node.domain_state(pid)?,
                None => None,
            };
            let local_user = self.node.local_user_opt();
            let local_role = local_user.and_then(|u| dom.effective_role(u, parent_state.as_ref()));
            let mut members = Vec::with_capacity(dom.members().len());
            let mut removed_members = Vec::new();
            for &u in dom.members().keys() {
                match dom.effective_role(u, parent_state.as_ref()) {
                    Some(eff) => members.push((u, eff)),
                    None => removed_members.push(u),
                }
            }
            let parent_access_blocked = local_user.is_some_and(|u| {
                parent_domain.is_some()
                    && (dom.has_unrotated_parent_revocation(parent_state.as_ref())
                        || parent_state
                            .as_ref()
                            .is_some_and(|p| !p.members().contains_key(&u)))
            });
            let crypto_ready = self.node.domain_phase_secret(domain, dom.head())?.is_some();
            Ok(Some(DomainInfoSnapshot {
                domain,
                parent_domain,
                owner: dom.current_owner(),
                local_role,
                members,
                parent_access_blocked,
                removed_members,
                domain_roots: dom.domain_roots().iter().copied().collect(),
                label: dom.label().map(str::to_owned),
                app_tag: dom.app_tag().map(str::to_owned),
                crypto_ready,
            }))
        })
    }

    fn list_children(
        &self,
        parent: AccessDomainId,
        app_tag: Option<String>,
    ) -> FabricFuture<'_, Result<Vec<DomainInfoSnapshot>, FabricError>> {
        Box::pin(async move {
            let parent_state = self.node.domain_state(parent)?;
            let local_user = self.node.local_user_opt();
            let mut out = Vec::new();
            for d in self.node.list_domains()? {
                let Some(dom) = self.node.domain_state(d)? else {
                    continue;
                };
                if dom.genesis().parent_domain() != Some(parent) {
                    continue;
                }
                if let Some(ref wanted_tag) = app_tag
                    && dom.app_tag() != Some(wanted_tag.as_str())
                {
                    continue;
                }
                let local_role =
                    local_user.and_then(|u| dom.effective_role(u, parent_state.as_ref()));
                let mut members = Vec::with_capacity(dom.members().len());
                let mut removed_members = Vec::new();
                for &u in dom.members().keys() {
                    match dom.effective_role(u, parent_state.as_ref()) {
                        Some(eff) => members.push((u, eff)),
                        None => removed_members.push(u),
                    }
                }
                let parent_access_blocked = local_user.is_some_and(|u| {
                    dom.has_unrotated_parent_revocation(parent_state.as_ref())
                        || parent_state
                            .as_ref()
                            .is_some_and(|p| !p.members().contains_key(&u))
                });
                let crypto_ready = self.node.domain_phase_secret(d, dom.head())?.is_some();
                out.push(DomainInfoSnapshot {
                    domain: d,
                    parent_domain: Some(parent),
                    owner: dom.current_owner(),
                    local_role,
                    members,
                    parent_access_blocked,
                    removed_members,
                    domain_roots: dom.domain_roots().iter().copied().collect(),
                    label: dom.label().map(str::to_owned),
                    app_tag: dom.app_tag().map(str::to_owned),
                    crypto_ready,
                });
            }
            Ok(out)
        })
    }

    fn effective_role_at_phase(
        &self,
        domain: AccessDomainId,
        user: UserId,
        phase: DomainControlId,
    ) -> FabricFuture<'_, Result<Option<Role>, FabricError>> {
        Box::pin(async move { Ok(self.node.effective_role_at_phase(domain, user, phase)?) })
    }

    fn query_domain_members(
        &self,
        query: RosterPageQuery,
    ) -> FabricFuture<'_, Result<DomainRosterPage, FabricError>> {
        Box::pin(async move { Ok(self.node.query_domain_members(query)?) })
    }

    fn apply_domain_control(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>> {
        Box::pin(async move {
            let gate = self.domain_control_gate(domain)?;
            let guard = gate.write().await;
            let (new_head, post_drop_fanout) =
                self.apply_domain_control_locked_core(domain, op).await?;
            // Release `domain_control_gate` immediately after durable local commit + local
            // refresh so outbound BlindDrop network I/O never stalls subsequent control commits.
            drop(guard);
            if let Some(fanout) = post_drop_fanout {
                self.spawn_post_control_drop_fanout(fanout);
            }
            Ok(new_head)
        })
    }

    fn invite_child_members(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        members: Vec<UserId>,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let dom = self
                .node
                .domain_state(child_domain)?
                .ok_or(KernelError::UnknownDomain)?;
            let parent_state = self.node.domain_state(parent_domain)?;
            if dom.has_unrotated_parent_revocation(parent_state.as_ref()) {
                return Err(KernelError::Unauthorized.into());
            }
            let all_phase_secrets = self.node.domain_all_phase_secrets(child_domain)?;
            if all_phase_secrets.is_empty() {
                return Err(KernelError::MissingPhaseSecret.into());
            }
            let controls = self.node.domain_control_records(child_domain)?;
            let root_object = dom.domain_roots().iter().next().copied();
            let parent_secret = parent_state.as_ref().and_then(|ps| {
                self.node
                    .domain_phase_secret(parent_domain, ps.head())
                    .ok()
                    .flatten()
            });
            let known_peers = self.known_peers_snapshot();
            let self_ep = self.endpoint_id();
            let dedicated_only = self.is_dedicated_only();
            for member in members {
                if dom.effective_role(member, parent_state.as_ref()).is_none() {
                    continue;
                }
                let custodians = if dedicated_only {
                    self.dedicated_blind_endpoints_snapshot()
                } else {
                    let mut list = match parent_secret.as_ref() {
                        Some(secret) => {
                            let bucket =
                                crate::drop::derive_user_drop_bucket(parent_domain, secret, member);
                            self.discover_blind_drop_custodians_async(
                                bucket,
                                crate::drop::DHT_DEFAULT_REPLICATION_K,
                            )
                            .await
                        }
                        None => self.blind_anchors_snapshot(),
                    };
                    if list.is_empty() {
                        for &ep in &known_peers {
                            if ep != self_ep && !list.contains(&ep) {
                                list.push(ep);
                            }
                        }
                    }
                    list
                };
                let payload = UserDropPayloadV1::ChildDomainInvite {
                    child_domain,
                    parent_domain,
                    domain_controls: controls.clone(),
                    phase_secrets: all_phase_secrets.clone(),
                    root_object,
                };
                for custodian in custodians {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort drop replication across discovered custodians"
                    )]
                    let _ = self
                        .send_user_drop_hpke(
                            custodian,
                            parent_domain,
                            member,
                            &payload,
                            DropTtlMs::default_ttl(),
                        )
                        .await;
                }
            }
            Ok(())
        })
    }

    fn create_object(
        &self,
        domain: AccessDomainId,
        spec: ObjectGenesisV1,
        initial: Option<RecordPayloadV1>,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> FabricFuture<'_, Result<(ObjectId, RecordId), FabricError>> {
        Box::pin(async move {
            let object_id = spec.derive_object_id(domain);
            let plaintext = RecordPlaintextV1::genesis(spec, initial, retained_refs)?;
            let obj_lease_id = self.node.acquire_object_lease(ObjectLease {
                objects: [(domain, object_id)].into_iter().collect(),
                chunks: BTreeSet::new(),
            })?;
            let res = self
                .commit_local_record(domain, object_id, BoundedCanonicalSet::default(), plaintext)
                .await;
            match res {
                Ok(record_id) => {
                    let prev_lease = self.state.lock().ok().and_then(|mut st| {
                        st.pending_object_leases
                            .insert((domain, object_id), obj_lease_id)
                    });
                    if let Some(old_lid) = prev_lease {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort release of superseded temporary object lease"
                        )]
                        let _ = self.node.release_object_lease(old_lid);
                    }
                    Ok((object_id, record_id))
                }
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "cleanup temporary lease on failed create_object"
                    )]
                    let _ = self.node.release_object_lease(obj_lease_id);
                    Err(err)
                }
            }
        })
    }

    fn append_record(
        &self,
        req: AppendRecordRequest,
    ) -> FabricFuture<'_, Result<RecordId, FabricError>> {
        Box::pin(async move {
            let plaintext = RecordPlaintextV1::append(req.subkey, req.payload, req.retained_refs)?;
            self.commit_local_record(req.domain, req.object, req.parents, plaintext)
                .await
        })
    }

    fn get_object_head(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Option<ObjectHeadSummary>, FabricError>> {
        Box::pin(async move { Ok(self.node.object_head_async(domain, object).await?) })
    }

    fn read_tips(
        &self,
        query: TipsQuery,
    ) -> FabricFuture<'_, Result<RecordSummaryPage, FabricError>> {
        Box::pin(async move { Ok(self.node.read_tips(query).await?) })
    }

    fn get_record(
        &self,
        domain: AccessDomainId,
        record: RecordId,
    ) -> FabricFuture<'_, Result<Option<OpenedRecord>, FabricError>> {
        Box::pin(async move {
            Ok(self.node.get_record_async(domain, record).await?.map(
                |(signed, plaintext, scope, causal_height)| OpenedRecord {
                    record_id: record,
                    signed,
                    plaintext,
                    scope,
                    causal_height,
                },
            ))
        })
    }

    fn query_object_records(
        &self,
        query: ObjectRecordQuery,
    ) -> FabricFuture<'_, Result<ObjectRecordPage, FabricError>> {
        Box::pin(async move {
            let page = self.node.query_object_records_async(query).await?;
            let (items, next_cursor, snapshot_rev) = page.into_parts();
            let opened = items
                .into_iter()
                .map(|r| OpenedRecord {
                    record_id: r.record_id,
                    signed: r.signed,
                    plaintext: r.plaintext,
                    scope: r.scope,
                    causal_height: r.causal_height,
                })
                .collect();
            Ok(ObjectRecordPage::new(opened, next_cursor, snapshot_rev))
        })
    }

    fn query_subkey_origins(
        &self,
        query: SubkeyOriginQuery,
    ) -> FabricFuture<'_, Result<SubkeyOriginPage, FabricError>> {
        Box::pin(async move { Ok(self.node.query_subkey_origins_async(query).await?) })
    }

    fn list_object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Vec<OpenedRecord>, FabricError>> {
        Box::pin(async move {
            let items = self.node.object_records_async(domain, object).await?;
            Ok(items
                .into_iter()
                .map(|r| OpenedRecord {
                    record_id: r.record_id,
                    signed: r.signed,
                    plaintext: r.plaintext,
                    scope: r.scope,
                    causal_height: r.causal_height,
                })
                .collect())
        })
    }

    fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> FabricFuture<'_, Result<BlobWriteSessionId, FabricError>> {
        Box::pin(async move { Ok(self.node.begin_blob_write(domain, policy)?) })
    }

    fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        chunk: Bytes,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.write_blob_chunk(session, &chunk).await?) })
    }

    fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<BlobRef, FabricError>> {
        Box::pin(async move {
            let (blob, lease_id) = self.node.commit_blob_write(session).await?;
            let chunk_ids = blob.chunk_ids();
            if chunk_ids.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of empty blob temporary lease"
                )]
                let _ = self.node.release_object_lease(lease_id);
            } else if let Ok(mut st) = self.state.lock() {
                st.pending_blob_leases
                    .entry(chunk_ids)
                    .or_default()
                    .push(lease_id);
            }
            Ok(blob)
        })
    }

    fn abort_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.abort_blob_write(session)?) })
    }

    fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> FabricFuture<'_, Result<Vec<u8>, FabricError>> {
        let blob = blob.clone();
        Box::pin(async move { self.read_blob_range_on_demand(&blob, offset, len).await })
    }

    fn push_blob_to_blind_custodians(
        &self,
        domain: AccessDomainId,
        blob: &BlobRef,
    ) -> FabricFuture<'_, Result<usize, FabricError>> {
        let blob = blob.clone();
        Box::pin(
            async move { FabricNode::push_blob_to_blind_custodians(self, domain, &blob).await },
        )
    }

    fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> FabricFuture<'_, Result<bool, FabricError>> {
        Box::pin(async move { Ok(self.node.can_user_edit_object(domain, object, user).await?) })
    }

    fn watch(&self) -> broadcast::Receiver<FabricEvent> {
        self.events_tx.subscribe()
    }

    fn publish_ephemeral(
        &self,
        req: EphemeralPublishRequest,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            let dev = self.node.local_device()?;
            let role = self
                .node
                .effective_role(req.domain, dev.user_id())?
                .ok_or(FabricError::Unauthorized)?;
            if let EphemeralTarget::EditDelta { object: obj_id } = req.target {
                if !role.can_edit() {
                    return Err(FabricError::Unauthorized);
                }
                if !self
                    .node
                    .can_user_edit_object(req.domain, obj_id, dev.user_id())
                    .await?
                {
                    return Err(FabricError::Unauthorized);
                }
            }
            if self.is_domain_barrier_active(req.domain)? {
                return Err(FabricError::Unauthorized);
            }
            let scope = match req.target.object() {
                Some(oid) => TopicScope::Object(oid),
                None => TopicScope::DomainRoot,
            };
            let frame = GossipFrameV1::sign_ephemeral(
                req.domain,
                req.target,
                req.channel,
                req.payload,
                &dev,
            );
            self.broadcast_scoped_gossip_frame(req.domain, scope, &frame)
                .await
        })
    }

    fn subscribe_ephemeral(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { self.subscribe_ephemeral_scope(domain, scope).await })
    }

    fn unsubscribe_ephemeral(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { self.unsubscribe_ephemeral_scope(domain, scope).await })
    }

    fn open_direct_stream(
        &self,
        spec: DirectStreamSpec,
    ) -> FabricFuture<'_, Result<DirectStreamHandle, FabricError>> {
        Box::pin(async move { self.open_direct_stream_impl(spec).await })
    }

    fn listen_direct_streams(
        &self,
        filter: DirectStreamFilter,
    ) -> Result<DirectStreamListener, FabricError> {
        self.listen_direct_streams_impl(filter)
    }

    fn local_kv_get<'a>(
        &'a self,
        key: &'a [u8],
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, FabricError>> {
        Box::pin(async move { Ok(self.node.get_sealed_local_kv(key).await?) })
    }

    fn local_kv_put<'a>(
        &'a self,
        key: &'a [u8],
        value: &'a [u8],
    ) -> FabricFuture<'a, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.put_sealed_local_kv(key, value).await?) })
    }

    fn local_kv_delete<'a>(&'a self, key: &'a [u8]) -> FabricFuture<'a, Result<(), FabricError>> {
        Box::pin(async move { Ok(self.node.delete_sealed_local_kv(key).await?) })
    }

    fn set_area_of_interest(
        &self,
        aoi: AreaOfInterest,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            if let Ok(mut st) = self.state.lock() {
                let next_ver = st
                    .aoi
                    .get(&aoi.domain)
                    .map_or(1, |(v, _)| v.saturating_add(1));
                st.aoi.insert(aoi.domain, (next_ver, aoi.scope));
                st.converged_shared.retain(|(_, d), _| *d != aoi.domain);
            }
            Ok(())
        })
    }

    fn sync_progress(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<DomainSyncProgressSnapshot, FabricError>> {
        Box::pin(async move {
            let (
                meta_done,
                meta_pending,
                files_done,
                files_pending,
                bytes_done,
                bytes_pending,
                has_connected_peers,
                in_flight_sync,
                in_flight_blobs,
            ) = self
                .state
                .lock()
                .map(|st| {
                    let completed = st
                        .completed_obligations
                        .get(&domain)
                        .copied()
                        .unwrap_or_default();
                    let mut m_done = completed.meta_done;
                    let mut m_pending = 0u64;
                    let mut f_done = completed.files_done;
                    let mut f_pending = 0u64;
                    let mut b_done = completed.bytes_done;
                    let mut b_pending = 0u64;
                    for o in st.obligations.values().filter(|o| o.domain == domain) {
                        let satisfied = o.is_satisfied();
                        if satisfied {
                            m_done = m_done.saturating_add(1);
                        } else {
                            m_pending = m_pending.saturating_add(1);
                        }
                        if o.requires_blobs() {
                            if satisfied {
                                f_done = f_done.saturating_add(1);
                                b_done = b_done.saturating_add(o.logical_blob_bytes);
                            } else {
                                f_pending = f_pending.saturating_add(1);
                                b_pending = b_pending.saturating_add(o.logical_blob_bytes);
                            }
                        }
                    }
                    let connected = !st.preferred_sessions.is_empty();
                    #[cfg(not(target_arch = "wasm32"))]
                    let sync_active = st
                        .in_flight_syncs_per_domain
                        .get(&domain)
                        .copied()
                        .unwrap_or(0)
                        > 0;
                    #[cfg(target_arch = "wasm32")]
                    let sync_active = false;
                    #[cfg(not(target_arch = "wasm32"))]
                    let blob_active = st
                        .in_flight_blob_fetches_per_domain
                        .get(&domain)
                        .copied()
                        .unwrap_or(0)
                        > 0;
                    #[cfg(target_arch = "wasm32")]
                    let blob_active = false;
                    (
                        m_done,
                        m_pending,
                        f_done,
                        f_pending,
                        b_done,
                        b_pending,
                        connected,
                        sync_active,
                        blob_active,
                    )
                })
                .unwrap_or((0, 0, 0, 0, 0, 0, false, false, false));

            let phase = if in_flight_blobs || (files_pending > 0 && has_connected_peers) {
                DomainSyncPhase::SyncingBodies
            } else if in_flight_sync || (meta_pending > 0 && has_connected_peers) {
                DomainSyncPhase::SyncingMetadata
            } else if meta_pending > 0 || files_pending > 0 {
                DomainSyncPhase::WaitingPeer
            } else {
                DomainSyncPhase::Idle
            };

            Ok(DomainSyncProgressSnapshot {
                domain,
                phase,
                meta: ProgressCounter::new(meta_done, meta_pending),
                files: ProgressCounter::new(files_done, files_pending),
                bytes: ProgressCounter::new(bytes_done, bytes_pending),
            })
        })
    }

    fn trigger_sync(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.reconcile_obligations().await?;
            let domains = self.node.list_domains()?;
            let peers: Vec<EndpointId> = self
                .state
                .lock()
                .map(|st| st.known_peers.iter().copied().collect())
                .unwrap_or_default();
            for domain in domains {
                for &peer in &peers {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort explicit sync trigger across known peers"
                    )]
                    let _ = self.sync_with_peer(peer, domain).await;
                }
            }
            Ok(())
        })
    }

    fn touch_domain_hot(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { FabricNode::touch_domain_hot(self, domain).await })
    }

    fn deposit_notify_hint_blind(
        &self,
        domain: AccessDomainId,
        recipient: UserId,
        sealed_hint_bytes: Vec<u8>,
        ttl_ms: DropTtlMs,
    ) -> FabricFuture<'_, Result<usize, FabricError>> {
        Box::pin(async move {
            FabricNode::deposit_notify_hint_blind(
                self,
                domain,
                recipient,
                sealed_hint_bytes,
                ttl_ms,
            )
            .await
        })
    }

    fn list_active_domain_notify_watches(
        &self,
    ) -> FabricFuture<'_, Result<Vec<DomainNotifyWatchEntry>, FabricError>> {
        Box::pin(async move { FabricNode::list_active_domain_notify_watches(self) })
    }
}

impl FabricStorageAdmin for FabricNode {
    fn storage_accounting(&self) -> FabricFuture<'_, Result<NodeStorageAccounting, FabricError>> {
        Box::pin(async move { Ok(self.node.inspect_storage_accounting(32_768).await?) })
    }

    fn set_physical_quota_bytes(
        &self,
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            self.node
                .set_persisted_physical_quota_bytes(quota_bytes)
                .await?;
            Ok(())
        })
    }

    fn reclaim_storage(&self) -> FabricFuture<'_, Result<StorageReclaimReport, FabricError>> {
        Box::pin(async move { Ok(self.node.reclaim_storage(256, 512).await?) })
    }

    fn recover_from_store(&self) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move { FabricNode::recover_from_store(self).await })
    }

    fn apply_blind_custodian_policy(
        &self,
        policy: BlindCustodianPolicy,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            FabricNode::apply_blind_custodian_policy(self, policy);
            Ok(())
        })
    }

    fn blind_custodian_policy(
        &self,
    ) -> FabricFuture<'_, Result<BlindCustodianPolicy, FabricError>> {
        Box::pin(async move { Ok(FabricNode::blind_custodian_policy(self)) })
    }

    fn apply_blind_client_routing_policy(
        &self,
        policy: BlindClientRoutingPolicy,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async move {
            FabricNode::apply_blind_client_routing_policy(self, policy);
            Ok(())
        })
    }

    fn blind_client_routing_policy(
        &self,
    ) -> FabricFuture<'_, Result<BlindClientRoutingPolicy, FabricError>> {
        Box::pin(async move { Ok(FabricNode::blind_client_routing_policy(self)) })
    }

    fn blind_custodian_stats(&self) -> FabricFuture<'_, Result<BlindCustodianStats, FabricError>> {
        Box::pin(async move { Ok(FabricNode::blind_custodian_stats(self)) })
    }

    fn create_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<IssuedBlindAccessToken, FabricError>> {
        Box::pin(
            async move { FabricNode::create_blind_access_token(self, label, quota_bytes).await },
        )
    }

    fn create_scoped_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
        scope: BlindAccessTokenScope,
    ) -> FabricFuture<'_, Result<IssuedBlindAccessToken, FabricError>> {
        Box::pin(async move {
            FabricNode::create_scoped_blind_access_token(self, label, quota_bytes, scope).await
        })
    }

    fn list_blind_access_tokens(
        &self,
    ) -> FabricFuture<'_, Result<Vec<BlindAccessTokenInfo>, FabricError>> {
        Box::pin(async move { FabricNode::list_blind_access_tokens(self).await })
    }

    fn revoke_blind_access_token(
        &self,
        token_id: [u8; 16],
    ) -> FabricFuture<'_, Result<bool, FabricError>> {
        Box::pin(async move { FabricNode::revoke_blind_access_token(self, token_id).await })
    }

    fn update_blind_access_token_quota(
        &self,
        token_id: [u8; 16],
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<bool, FabricError>> {
        Box::pin(async move {
            FabricNode::update_blind_access_token_quota(self, token_id, quota_bytes).await
        })
    }
}

struct PostControlPhaseSecretFanout {
    drop_parent: AccessDomainId,
    inbox_phase_secret: PhaseSecret,
    payload: Arc<UserDropPayloadV1>,
    members: Vec<UserId>,
    fallback_peers: Vec<EndpointId>,
}

struct PostControlDropFanout {
    domain: AccessDomainId,
    rotated_secret: PhaseSecret,
    new_control_for_drop: Option<DomainControlRecordV1>,
    phase_secret_fanout: Option<PostControlPhaseSecretFanout>,
}

impl FabricNode {
    /// Applies a single domain control transition while the caller already holds
    /// `self.domain_control_gate`. Serializing local control writes prevents concurrent tasks
    /// (such as simultaneous inbound invitation claims) from creating self-inflicted control forks
    /// or TOCTOU double-admission races on bounded-use join grants.
    pub(crate) async fn apply_domain_control_unlocked(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> Result<DomainControlId, FabricError> {
        let (new_head, post_drop_fanout) =
            self.apply_domain_control_locked_core(domain, op).await?;
        if let Some(fanout) = post_drop_fanout {
            self.spawn_post_control_drop_fanout(fanout);
        }
        Ok(new_head)
    }

    fn spawn_post_control_drop_fanout(&self, fanout: PostControlDropFanout) {
        const PHASE_SECRET_FANOUT_CONCURRENCY: usize = 8;
        let Some(fabric) = self.weak_self().upgrade() else {
            return;
        };
        drop(n0_future::task::spawn(async move {
            if let Some(ps) = fanout.phase_secret_fanout {
                let sem = Arc::new(Semaphore::new(PHASE_SECRET_FANOUT_CONCURRENCY));
                let mut tasks = Vec::new();
                for member in ps.members {
                    let bucket = crate::drop::derive_user_drop_bucket(
                        ps.drop_parent,
                        &ps.inbox_phase_secret,
                        member,
                    );
                    let mut target_custodians = fabric
                        .discover_blind_drop_custodians_async(
                            bucket,
                            crate::drop::DHT_DEFAULT_REPLICATION_K,
                        )
                        .await;
                    if target_custodians.is_empty() && !fabric.is_dedicated_only() {
                        target_custodians.extend(
                            ps.fallback_peers
                                .iter()
                                .copied()
                                .take(crate::drop::DHT_DEFAULT_REPLICATION_K),
                        );
                    }
                    for custodian in target_custodians {
                        let fab = Arc::clone(&fabric);
                        let sem_c = Arc::clone(&sem);
                        let inbox_sec = ps.inbox_phase_secret.clone();
                        let payload = Arc::clone(&ps.payload);
                        let drop_parent = ps.drop_parent;
                        tasks.push(n0_future::task::spawn(async move {
                            let Ok(_permit) = sem_c.acquire_owned().await else {
                                return;
                            };
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort async HPKE phase secret drop fan-out; online Sync also distributes rotated secrets"
                            )]
                            let _ = fab
                                .send_user_drop_hpke_with_secret(
                                    custodian,
                                    drop_parent,
                                    &inbox_sec,
                                    member,
                                    &payload,
                                    DropTtlMs::default_ttl(),
                                )
                                .await;
                        }));
                    }
                }
                for task in tasks {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort await of bounded phase-secret fan-out task"
                    )]
                    let _ = task.await;
                }
            }
            if let Some(new_control) = fanout.new_control_for_drop {
                fabric
                    .replicate_domain_control_to_blind_drop(
                        fanout.domain,
                        &fanout.rotated_secret,
                        new_control,
                    )
                    .await;
                fabric.reconcile_drop_subscriptions().await;
            }
        }));
    }

    async fn apply_domain_control_locked_core(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> Result<(DomainControlId, Option<PostControlDropFanout>), FabricError> {
        let dev = self.node.local_device()?;
        let dom = self
            .node
            .domain_state(domain)?
            .ok_or(KernelError::UnknownDomain)?;
        let parent_domain = dom.genesis().parent_domain();
        let parent_state = match parent_domain {
            None => None,
            Some(pid) => Some(
                self.node
                    .domain_state(pid)?
                    .ok_or(KernelError::MissingParentControlAnchor)?,
            ),
        };
        let parent_anchor = parent_state.as_ref().map(node_substrate::DomainState::head);
        let existing_prev_secret = self.node.domain_phase_secret(domain, dom.head())?;

        let parent_strips_member = parent_domain.is_some()
            && (dom.has_unrotated_parent_revocation(parent_state.as_ref())
                || parent_state
                    .as_ref()
                    .is_some_and(|p| dom.members().keys().any(|u| !p.members().contains_key(u))));
        let parent_demotes_manager = match (parent_state.as_ref(), parent_anchor) {
            (Some(p), Some(anchor)) => dom.has_parent_manager_demotion_at(p, anchor),
            _ => false,
        };

        let (mut parents, mut depth) = dom.next_parents_and_depth();
        let merging_multiple_tips = parents.len() > 1;
        let divergent_unsealed_epochs =
            dom.has_divergent_unsealed_epochs(parents.as_slice(), parent_state.as_ref());
        let base_owner_epoch = match (parent_state.as_ref(), parent_anchor) {
            (Some(p), Some(anchor)) => p.owner_epoch_at(anchor, None).unwrap_or(dom.owner_epoch()),
            _ => dom.owner_epoch(),
        };
        let (owner_epoch, must_rotate_secret, needs_seal) = match &op {
            DomainControlOp::TransferOwnership { .. } => {
                (base_owner_epoch.saturating_add(1), true, true)
            }
            DomainControlOp::RemoveMember { .. } | DomainControlOp::RotatePhase => {
                (base_owner_epoch, true, true)
            }
            DomainControlOp::AdvanceParentAnchor => (
                base_owner_epoch,
                true,
                parent_strips_member || parent_demotes_manager || merging_multiple_tips,
            ),
            DomainControlOp::SetMemberRole { user, role } => {
                let is_downgrade = dom
                    .members()
                    .get(user)
                    .is_some_and(|old| *old > role.as_role());
                (
                    base_owner_epoch,
                    parent_strips_member || merging_multiple_tips || divergent_unsealed_epochs,
                    is_downgrade
                        || parent_strips_member
                        || parent_demotes_manager
                        || merging_multiple_tips
                        || divergent_unsealed_epochs,
                )
            }
            DomainControlOp::SetGroupMember { present: false, .. } => (
                base_owner_epoch,
                parent_strips_member || merging_multiple_tips || divergent_unsealed_epochs,
                true,
            ),
            _ => (
                base_owner_epoch,
                parent_strips_member || merging_multiple_tips || divergent_unsealed_epochs,
                parent_strips_member
                    || parent_demotes_manager
                    || merging_multiple_tips
                    || divergent_unsealed_epochs,
            ),
        };

        let mut staged_seal_chunks: Vec<DomainControlRecordV1> = Vec::new();
        let history_seal = if needs_seal {
            let unsealed = self
                .node
                .admitted_frontier_tips_in_unsealed_phases_async(domain, Some(parents.as_slice()))
                .await?;
            if unsealed.len() <= MAX_INLINE_SEAL_RECORDS {
                let set = BoundedCanonicalSet::<
                    node_substrate::ObjectFrontierTipV1,
                    MAX_INLINE_SEAL_RECORDS,
                >::try_new(unsealed)
                .map_err(|_| KernelError::InvalidControlChain)?;
                Some(HistorySealV1::Inline(set))
            } else {
                let chunk_sets: Vec<
                    BoundedCanonicalSet<
                        node_substrate::ObjectFrontierTipV1,
                        MAX_INLINE_SEAL_RECORDS,
                    >,
                > = unsealed
                    .chunks(MAX_INLINE_SEAL_RECORDS)
                    .map(|slice| {
                        BoundedCanonicalSet::<
                            node_substrate::ObjectFrontierTipV1,
                            MAX_INLINE_SEAL_RECORDS,
                        >::try_new(slice.to_vec())
                        .map_err(|_| KernelError::InvalidControlChain)
                    })
                    .collect::<Result<_, _>>()?;
                let chunk_vecs: Vec<Vec<node_substrate::ObjectFrontierTipV1>> = chunk_sets
                    .iter()
                    .map(|set| set.as_slice().to_vec())
                    .collect();
                let seal_root = derive_history_seal_root(&chunk_vecs);
                let total_chunks_raw = u32::try_from(chunk_sets.len())
                    .map_err(|_| KernelError::InvalidControlChain)?;
                let total_chunks = SealChunkCount::new(total_chunks_raw)
                    .map_err(|_| KernelError::InvalidControlChain)?;
                let chunk_epoch = base_owner_epoch;
                for (idx, frontiers) in chunk_sets.into_iter().enumerate() {
                    let chunk_index =
                        u32::try_from(idx).map_err(|_| KernelError::InvalidControlChain)?;
                    let coord = SealChunkCoord::new(chunk_index, total_chunks)
                        .map_err(|_| KernelError::InvalidControlChain)?;
                    let chunk_rec = DomainControlRecordV1::sign(
                        domain,
                        parents.clone(),
                        depth,
                        chunk_epoch,
                        parent_anchor,
                        DomainControlOp::SealHistoryChunk {
                            seal_root,
                            coord,
                            frontiers,
                        },
                        &dev,
                    );
                    let chunk_head = chunk_rec.control_id();
                    staged_seal_chunks.push(chunk_rec);
                    parents = BoundedCanonicalSet::singleton(chunk_head)
                        .map_err(|_| KernelError::InvalidControlChain)?;
                    depth = depth.saturating_add(1);
                }
                Some(HistorySealV1::Chunked {
                    seal_root,
                    total_chunks,
                })
            }
        } else {
            None
        };

        let anchored_root_obj = match &op {
            DomainControlOp::SetDomainRoot { root_object } => Some(*root_object),
            _ => None,
        };

        let (next_secret, rotated) = if must_rotate_secret {
            let mut secret_bytes = Zeroizing::new([0u8; 32]);
            self.node.env().fill_random(&mut *secret_bytes);
            (PhaseSecret::from_bytes(*secret_bytes), true)
        } else if let Some(ref existing) = existing_prev_secret {
            (existing.clone(), false)
        } else {
            let mut secret_bytes = Zeroizing::new([0u8; 32]);
            self.node.env().fill_random(&mut *secret_bytes);
            (PhaseSecret::from_bytes(*secret_bytes), true)
        };
        let phase_commit = derive_phase_secret_commit(domain, &next_secret);
        let parents_digest = derive_parents_digest(parents.as_slice());

        let post_owner = match (&op, parent_state.as_ref(), parent_anchor) {
            (DomainControlOp::TransferOwnership { new_owner }, _, _) => *new_owner,
            (_, Some(p), Some(anchor)) => p.owner_at(anchor, None).unwrap_or(dom.current_owner()),
            _ => dom.current_owner(),
        };

        let mut sealed_key_dist = None;
        if rotated {
            let mut recipients = self.node.active_domain_recipient_devices(domain)?;
            if let Some(p_state) = parent_state.as_ref() {
                let interval_stripped = dom
                    .users_stripped_by_parent_anchor(p_state, p_state.head())
                    .unwrap_or_default();
                recipients.retain(|(d, _)| {
                    p_state.members().contains_key(&d.user) && !interval_stripped.contains(&d.user)
                });
            }
            match &op {
                DomainControlOp::RemoveMember { user } => {
                    recipients.retain(|(d, _)| d.user != *user);
                }
                DomainControlOp::SetMemberRole { user, .. }
                | DomainControlOp::AdmitByGrant { user, .. }
                | DomainControlOp::TransferOwnership { new_owner: user } => {
                    let already_present = recipients.iter().any(|(d, _)| d.user == *user);
                    if !already_present {
                        for uc_rec in self.node.user_control_records(*user)? {
                            if let UserControlOp::AuthorizeDevice {
                                device,
                                hpke_pubkey,
                            } = uc_rec.op
                            {
                                let dref = DeviceRef {
                                    user: *user,
                                    device,
                                };
                                if self.node.is_device_active(dref)?
                                    && !recipients.iter().any(|(d, _)| *d == dref)
                                {
                                    recipients.push((dref, hpke_pubkey));
                                }
                            }
                        }
                        recipients.sort_by_key(|(d, _)| *d);
                    }
                }
                _ => {}
            }
            if !recipients.is_empty() {
                let sealed = seal_sharded_key_distribution(
                    domain,
                    post_owner,
                    parents_digest,
                    owner_epoch,
                    &next_secret,
                    phase_commit,
                    &recipients,
                    || {
                        let mut seed = [0u8; 32];
                        self.node.env().fill_random(&mut seed);
                        seed
                    },
                )?;
                sealed_key_dist = Some((sealed, recipients.len()));
            }
        }
        let is_revocation_or_demotion = matches!(
            &op,
            DomainControlOp::RemoveMember { .. }
                | DomainControlOp::TransferOwnership { .. }
                | DomainControlOp::SetMemberRole { .. }
                | DomainControlOp::SetGroupMember { present: false, .. }
        ) || parent_strips_member
            || parent_demotes_manager;
        let record = if let Some((ref sealed, _)) = sealed_key_dist {
            DomainControlRecordV1::sign_rotation(
                domain,
                parents,
                depth,
                owner_epoch,
                parent_anchor,
                op,
                history_seal,
                phase_commit,
                sealed.payload.clone(),
                &dev,
            )
        } else {
            DomainControlRecordV1::sign_with_seal(
                domain,
                parents,
                depth,
                owner_epoch,
                parent_anchor,
                op,
                history_seal,
                &dev,
            )
        };
        let new_control_for_drop = record.clone();
        staged_seal_chunks.push(record);
        let rotated_secret = next_secret.clone();
        let shards_slice: &[_] = sealed_key_dist
            .as_ref()
            .map_or(&[], |(sealed, _)| sealed.shards.as_slice());
        let new_head = self
            .node
            .apply_domain_controls_atomic_with_crypto(
                staged_seal_chunks,
                Some(next_secret),
                shards_slice,
                Vec::new(),
                false,
            )
            .await?;
        self.prune_evicted_obligations(domain).await?;

        if let Some(root_obj) = anchored_root_obj {
            let lid = self
                .state
                .lock()
                .ok()
                .and_then(|mut st| st.pending_object_leases.remove(&(domain, root_obj)));
            if let Some(lid) = lid {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of temporary root object lease after SetDomainRoot"
                )]
                let _ = self.node.release_object_lease(lid);
            }
        }

        let mut after_members = BTreeSet::new();
        if let Some(after_dom) = self.node.domain_state(domain)? {
            for &u in after_dom.members().keys() {
                if self.node.effective_role(domain, u)?.is_some() {
                    after_members.insert(u);
                }
            }
        }
        self.post_domain_control_refresh(domain, !is_revocation_or_demotion)
            .await;

        let total_recipients = sealed_key_dist
            .as_ref()
            .map_or(after_members.len(), |(_, count)| *count);
        let has_blind_targets = self.has_blind_drop_targets();
        let mut phase_secret_fanout: Option<PostControlPhaseSecretFanout> = None;
        if rotated
            && !after_members.is_empty()
            && total_recipients <= KEY_DIST_INLINE_MAX_RECIPIENTS
        {
            let drop_parent = parent_domain.unwrap_or(domain);
            let known_peers = if self.is_dedicated_only() {
                Vec::new()
            } else {
                self.known_peers_snapshot()
            };
            if has_blind_targets || !known_peers.is_empty() {
                // For root-Space phase rotation, deliver to the PREVIOUS phase's user inbox so
                // offline members (still subscribed to the previous phase) receive the new secret
                // and seamlessly migrate! For managed child rotation, use parent's current secret.
                let inbox_phase_secret = if parent_domain.is_none() {
                    existing_prev_secret
                        .clone()
                        .unwrap_or_else(|| rotated_secret.clone())
                } else {
                    parent_state
                        .as_ref()
                        .and_then(|ps| {
                            self.node
                                .domain_phase_secret(drop_parent, ps.head())
                                .ok()
                                .flatten()
                        })
                        .unwrap_or_else(|| rotated_secret.clone())
                };
                let controls = self.node.domain_control_records(domain)?;
                let payload = Arc::new(UserDropPayloadV1::PhaseSecretUpdate {
                    domain,
                    domain_controls: controls,
                    phase_secrets: BTreeMap::from([(new_head, rotated_secret.clone())]),
                });
                let mut members = Vec::new();
                for &member in &after_members {
                    if member == dev.user_id() {
                        let own_devices = self
                            .node
                            .user_active_device_hpke_keys(member)
                            .unwrap_or_default();
                        if own_devices.len() <= 1 {
                            continue;
                        }
                    }
                    members.push(member);
                }
                if !members.is_empty() {
                    phase_secret_fanout = Some(PostControlPhaseSecretFanout {
                        drop_parent,
                        inbox_phase_secret,
                        payload,
                        members,
                        fallback_peers: known_peers,
                    });
                }
            }
        }
        let post_drop_fanout = if phase_secret_fanout.is_some() || has_blind_targets {
            Some(PostControlDropFanout {
                domain,
                rotated_secret,
                new_control_for_drop: has_blind_targets.then_some(new_control_for_drop),
                phase_secret_fanout,
            })
        } else {
            None
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort drain of staged Drop pending dependencies after domain control update"
        )]
        let _ = self.drain_pending_dependencies().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
            domain,
            head: new_head,
        });
        Ok((new_head, post_drop_fanout))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod network_status_tests {
    use std::num::NonZeroU32;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use node_substrate::hal::{
        AlpnId, EnvPort, HalError, HalFuture, KeyPort, MeshEvent, RawConnection, RawNetPort,
        RawStorePort, TopicId,
    };
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{EndpointId, LocalNode, UserIdentity};

    use crate::engine::FabricNode;
    use crate::facade::{FabricCeremonies, FabricDataPlane, FabricEvent};
    use crate::{PeerCaps, ProtocolFlags, StorageClass};

    struct RelayAwareNet {
        inner: Arc<dyn RawNetPort>,
        addrs: Mutex<Vec<String>>,
        relays: Mutex<Vec<String>>,
    }

    impl RawNetPort for RelayAwareNet {
        fn local_endpoint_id(&self) -> EndpointId {
            self.inner.local_endpoint_id()
        }

        fn max_mesh_frame_bytes(&self) -> usize {
            self.inner.max_mesh_frame_bytes()
        }

        fn local_addrs(&self) -> Vec<String> {
            self.addrs.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn local_relay_urls(&self) -> Vec<String> {
            self.relays.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn join_topic(
            &self,
            topic: TopicId,
            bootstrap_peers: Vec<EndpointId>,
        ) -> HalFuture<'_, Result<(), HalError>> {
            self.inner.join_topic(topic, bootstrap_peers)
        }

        fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
            self.inner.leave_topic(topic)
        }

        fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
            self.inner.broadcast(topic, frame)
        }

        fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>> {
            self.inner.next_mesh_event()
        }

        fn connect(
            &self,
            peer: EndpointId,
            alpn: AlpnId,
        ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>> {
            self.inner.connect(peer, alpn)
        }

        fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
            self.inner.accept_connection()
        }

        fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
            self.inner.disconnect_endpoint(peer)
        }
    }

    #[tokio::test]
    async fn status_distinguishes_local_bind_addrs_from_live_relay_and_emits_network_event() {
        let hub = InMemoryNetHub::new();
        let inner = hub.register_endpoint(EndpointId::from_bytes([0x41; 32]));
        let net = Arc::new(RelayAwareNet {
            inner,
            addrs: Mutex::new(vec!["127.0.0.1:41234".to_owned()]),
            relays: Mutex::new(Vec::new()),
        });
        let local = LocalNode::open_store(
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::new(InMemoryRawStore::new()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed([0x42; 32])) as Arc<dyn KeyPort>,
            Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000)) as Arc<dyn EnvPort>,
        )
        .await
        .expect("open store");
        let user = UserIdentity::from_seed([0x43; 32]);
        let _ = local
            .initialize_identity(&user, [0x44; 32])
            .await
            .expect("init identity");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");

        // Local bind address alone does NOT mark relay_connected = true.
        let initial = fabric.status().await.expect("initial status");
        assert_eq!(initial.addrs, vec!["127.0.0.1:41234".to_owned()]);
        assert!(!initial.relay_connected);
        assert!(initial.relay_urls.is_empty());

        let mut rx = fabric.watch();
        {
            let mut relays = net.relays.lock().expect("lock relays");
            relays.push("https://relay.example.invalid/".to_owned());
        }
        fabric
            .process_mesh_event(MeshEvent::NetworkChanged)
            .await
            .expect("process network change");
        let ev = rx.try_recv().expect("network change event emitted");
        assert!(matches!(ev, FabricEvent::NetworkStateChanged));

        let updated = fabric.status().await.expect("updated status");
        assert!(updated.relay_connected);
        assert_eq!(
            updated.relay_urls,
            vec!["https://relay.example.invalid/".to_owned()]
        );
    }
}
