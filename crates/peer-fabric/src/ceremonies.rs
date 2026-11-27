//! L3 Ceremony protocols (`PAIRING_ALPN`, `INVITATION_ALPN`, `RECOVERY_ALPN`)
//! implemented purely over `node_substrate::hal::RawNetPort` (zero vendor imports).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, AlpnId, CeremonySecret, DeviceId, DeviceIdentity, DeviceRef,
    DomainBootstrapBundle, DomainControlOp, DomainInvitationV1, DomainTopology, EndpointId,
    GrantAudience, GrantableRole, HpkePublicKey, INVITATION_ALPN, InvitationBundleV1,
    InvitationEntrypoint, InvitationId, InvitationWireReq, InvitationWireResp, JoinGrantSpec,
    KernelError, PAIRING_ALPN, PairingBundleV1, PairingCeremonyId, PairingOfferV1, PairingWireReq,
    PairingWireResp, RECOVERY_ALPN, RecoveryAssistBundleV1, RecoveryWireReq, RecoveryWireResp,
    SpaceId, UserControlOp, UserControlRecordV1, UserControlState, UserId, UserIdentity, WireValue,
    open_pairing_bootstrap, seal_pairing_bootstrap,
};
use zeroize::Zeroizing;

use crate::engine::{FabricError, FabricNode};
use crate::facade::{
    ApproverPairingSnapshot, ApproverPairingStateSnapshot, EnrolleePairingPhase,
    EnrolleePairingSnapshot, FabricEvent, InvitationClaimPhase, PendingInvitationSnapshot,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PairingCandidate {
    pub user: UserId,
    pub device: DeviceId,
    pub hpke: HpkePublicKey,
    pub endpoint: EndpointId,
}

impl PairingCandidate {
    pub const fn device_ref(self) -> DeviceRef {
        DeviceRef {
            user: self.user,
            device: self.device,
        }
    }
}

/// Exclusive delivery lifecycle for an approved pairing bootstrap payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PairingDeliveryState {
    Ready,
    Delivering,
    Consumed,
}

/// Phase-carrying approver pairing state: makes missing candidate metadata on
/// `Verified`/`Approving`/`Approved` or conflicting `(consumed, delivering)` booleans unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApproverPairingState {
    Offered,
    Verified {
        candidate: PairingCandidate,
    },
    Approving {
        candidate: PairingCandidate,
    },
    Approved {
        candidate: PairingCandidate,
        delivery: PairingDeliveryState,
    },
    Rejected {
        candidate: Option<PairingCandidate>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct ApproverPairingEntry {
    pub ceremony: PairingCeremonyId,
    pub secret: CeremonySecret,
    pub state: ApproverPairingState,
    pub created_mono_ms: u64,
    pub seen_poll_nonces: BTreeSet<[u8; 32]>,
}

impl ApproverPairingEntry {
    pub fn snapshot(&self) -> ApproverPairingSnapshot {
        let state = match self.state {
            ApproverPairingState::Offered => ApproverPairingStateSnapshot::Offered,
            ApproverPairingState::Verified { candidate }
            | ApproverPairingState::Approving { candidate } => {
                ApproverPairingStateSnapshot::Verified {
                    candidate: candidate.device_ref(),
                }
            }
            ApproverPairingState::Approved { candidate, .. } => {
                ApproverPairingStateSnapshot::Approved {
                    candidate: candidate.device_ref(),
                }
            }
            ApproverPairingState::Rejected { candidate } => {
                ApproverPairingStateSnapshot::Rejected {
                    candidate: candidate.map(PairingCandidate::device_ref),
                }
            }
        };
        ApproverPairingSnapshot {
            ceremony: self.ceremony,
            state,
        }
    }
}

/// RAII guard resetting `PairingDeliveryState::Delivering -> Ready` if sealing or sending fails
/// or is cancelled mid-flight, preventing permanently stuck pairing deliveries.
struct PairingDeliveryGuard<'a> {
    fabric: &'a FabricNode,
    ceremony: PairingCeremonyId,
    consumed: bool,
}

impl<'a> PairingDeliveryGuard<'a> {
    fn new(fabric: &'a FabricNode, ceremony: PairingCeremonyId) -> Self {
        Self {
            fabric,
            ceremony,
            consumed: false,
        }
    }

    fn mark_consumed(&mut self) {
        self.consumed = true;
    }
}

impl Drop for PairingDeliveryGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.fabric.ceremonies.lock()
            && let Some(entry) = guard.approver_pairings.get_mut(&self.ceremony)
            && let ApproverPairingState::Approved { delivery, .. } = &mut entry.state
            && *delivery == PairingDeliveryState::Delivering
        {
            *delivery = if self.consumed {
                PairingDeliveryState::Consumed
            } else {
                PairingDeliveryState::Ready
            };
        }
    }
}

/// Phase-carrying enrollee pairing state: automatically drops & zeroizes `device_seed` and
/// `secret` as soon as pairing transitions to `Enrolled` or `Rejected`.
#[derive(Clone)]
pub(crate) enum EnrolleePairingState {
    PendingApproval {
        device_seed: Zeroizing<[u8; 32]>,
        approver_endpoint: EndpointId,
        secret: CeremonySecret,
    },
    Enrolled,
    Rejected,
}

#[derive(Clone)]
pub(crate) struct EnrolleePairingEntry {
    pub ceremony: PairingCeremonyId,
    pub user: UserId,
    pub device: DeviceId,
    pub state: EnrolleePairingState,
}

impl EnrolleePairingEntry {
    pub fn snapshot(&self) -> EnrolleePairingSnapshot {
        let phase = match self.state {
            EnrolleePairingState::PendingApproval { .. } => EnrolleePairingPhase::ApproverVerified,
            EnrolleePairingState::Enrolled => EnrolleePairingPhase::Enrolled,
            EnrolleePairingState::Rejected => EnrolleePairingPhase::Rejected,
        };
        EnrolleePairingSnapshot {
            ceremony: self.ceremony,
            phase,
            user: self.user,
            device: self.device,
        }
    }
}

/// Only non-admitted claims reside in `CeremonyRuntimeState::pending_invitations`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingInvitationStatus {
    PendingHost,
    Rejected,
}

impl PendingInvitationStatus {
    pub const fn to_claim_phase(self) -> InvitationClaimPhase {
        match self {
            Self::PendingHost => InvitationClaimPhase::PendingHost,
            Self::Rejected => InvitationClaimPhase::Rejected,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PendingInvitationEntry {
    pub invitation_id: InvitationId,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub hint_space_name: Option<String>,
    pub role: GrantableRole,
    pub include_history: bool,
    pub status: PendingInvitationStatus,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub inviter: UserId,
}

impl PendingInvitationEntry {
    pub fn snapshot(&self) -> PendingInvitationSnapshot {
        PendingInvitationSnapshot {
            invitation_id: self.invitation_id,
            domain: self.domain,
            space: self.space,
            hint_space_name: self.hint_space_name.clone(),
            role: self.role,
            include_history: self.include_history,
            phase: self.status.to_claim_phase(),
            expires_at_unix_secs: self.expires_at_unix_secs,
            inviter: self.inviter,
        }
    }
}

const MAX_ACTIVE_RECOVERY_ASSISTS: usize = 16;
const RECOVERY_ASSIST_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_ACTIVE_PAIRINGS: usize = 32;
const PAIRING_OFFER_TTL_MS: u64 = 10 * 60 * 1000;
const MAX_SEEN_POLL_NONCES: usize = 256;
const MAX_PERSISTED_INVITATION_SECRETS: usize = 512;
const SEALED_INVITATION_SECRETS_KV_KEY: &[u8] = b"fabric/ceremonies/issued_invitation_secrets/v1";

/// Constant-time 32-byte secret equality (avoids short-circuit timing leaks on ceremony secrets).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

#[derive(Clone, Debug)]
pub(crate) struct IssuedInvitationSecretEntry {
    pub secret: CeremonySecret,
    pub expires_at_unix_secs: Option<NonZeroU64>,
}

#[derive(Clone, Debug)]
pub(crate) struct ArmedRecoveryAssist {
    pub secret: CeremonySecret,
    pub expires_at_mono_ms: u64,
}

#[derive(Default)]
pub(crate) struct CeremonyRuntimeState {
    pub approver_pairings: BTreeMap<PairingCeremonyId, ApproverPairingEntry>,
    pub enrollee_pairing: Option<EnrolleePairingEntry>,
    pub pending_invitations: BTreeMap<InvitationId, PendingInvitationEntry>,
    pub issued_invitation_secrets: BTreeMap<InvitationId, IssuedInvitationSecretEntry>,
    /// Explicitly armed recovery-assist secrets scanned in constant time.
    /// Inbound `RECOVERY_ALPN` streams are rejected fail-closed unless a matching secret is active
    /// AND the caller recovers `local_user`.
    pub recovery_assist_secrets: Vec<ArmedRecoveryAssist>,
}

fn alpn(bytes: &[u8]) -> Result<AlpnId, FabricError> {
    AlpnId::try_from_bytes(bytes).map_err(|e| FabricError::Transport(e.to_string()))
}

impl FabricNode {
    pub(crate) async fn hydrate_issued_invitation_secrets(&self) -> Result<(), FabricError> {
        let Some(raw) = self
            .node
            .get_sealed_local_kv(SEALED_INVITATION_SECRETS_KV_KEY)
            .await?
        else {
            return Ok(());
        };
        let mut decoder = node_substrate::Decoder::new(&raw);
        let len = decoder
            .bounded_array_len_max(2)
            .map_err(KernelError::from)?;
        if len != 2 {
            return Err(KernelError::Decode(node_substrate::DecodeError::InvalidValue).into());
        }
        node_substrate::SchemaVersion::decode(&mut decoder).map_err(KernelError::from)?;
        let count = decoder
            .bounded_array_len_max(MAX_PERSISTED_INVITATION_SECRETS)
            .map_err(KernelError::from)?;
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let mut restored = BTreeMap::new();
        for _ in 0..count {
            decoder.array(3).map_err(KernelError::from)?;
            let grant_id = InvitationId::decode(&mut decoder).map_err(KernelError::from)?;
            let secret = CeremonySecret::decode(&mut decoder).map_err(KernelError::from)?;
            let expires_at_unix_secs: Option<NonZeroU64> =
                if decoder.boolean().map_err(KernelError::from)? {
                    let raw_exp = decoder.unsigned().map_err(KernelError::from)?;
                    Some(NonZeroU64::new(raw_exp).ok_or(KernelError::Decode(
                        node_substrate::DecodeError::InvalidValue,
                    ))?)
                } else {
                    None
                };
            if expires_at_unix_secs.is_some_and(|exp| exp.get() <= now_secs) {
                continue;
            }
            restored.insert(
                grant_id,
                IssuedInvitationSecretEntry {
                    secret,
                    expires_at_unix_secs,
                },
            );
        }
        decoder.finish().map_err(KernelError::from)?;
        let mut guard = self
            .ceremonies
            .lock()
            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
        for (k, v) in restored {
            guard.issued_invitation_secrets.entry(k).or_insert(v);
        }
        Ok(())
    }

    pub(crate) async fn persist_issued_invitation_secrets(&self) -> Result<(), FabricError> {
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let entries: Vec<(InvitationId, IssuedInvitationSecretEntry)> = {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.issued_invitation_secrets.retain(|_, v| {
                v.expires_at_unix_secs
                    .is_none_or(|exp| exp.get() > now_secs)
            });
            while guard.issued_invitation_secrets.len() > MAX_PERSISTED_INVITATION_SECRETS {
                if let Some(first) = guard.issued_invitation_secrets.keys().next().copied() {
                    guard.issued_invitation_secrets.remove(&first);
                } else {
                    break;
                }
            }
            guard
                .issued_invitation_secrets
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect()
        };
        let mut enc = node_substrate::Encoder::default();
        enc.array(2);
        node_substrate::SchemaVersion.encode(&mut enc);
        enc.array(entries.len() as u64);
        for (grant_id, entry) in entries {
            enc.array(3);
            grant_id.encode(&mut enc);
            entry.secret.encode(&mut enc);
            if let Some(exp) = entry.expires_at_unix_secs {
                enc.boolean(true);
                enc.unsigned(exp.get());
            } else {
                enc.boolean(false);
            }
        }
        self.node
            .put_sealed_local_kv(SEALED_INVITATION_SECRETS_KV_KEY, &enc.into_bytes())
            .await?;
        Ok(())
    }

    /// Collects all domain bootstrap bundles for `for_user` in topological order (root domains
    /// before managed child domains) AND all co-member `UserControlRecordV1` chains needed to
    /// replay those domains cleanly without `UnknownUser` or `MissingParentControlAnchor`.
    fn collect_bootstrap_state(
        &self,
        for_user: UserId,
    ) -> Result<(Vec<UserControlRecordV1>, Vec<DomainBootstrapBundle>), FabricError> {
        let mut root_domains = Vec::new();
        let mut child_domains = Vec::new();
        let mut included_domains = Vec::new();
        for domain in self.node.list_domains()? {
            if self.node.effective_role(domain, for_user)?.is_none() {
                continue;
            }
            let ctrls = self.node.domain_control_records(domain)?;
            let secrets = self.node.domain_all_phase_secrets(domain)?;
            let Ok(bundle) = DomainBootstrapBundle::new(ctrls, secrets) else {
                continue;
            };
            included_domains.push(domain);
            let is_child = bundle.controls().first().is_some_and(|dc| {
                matches!(
                    &dc.op,
                    DomainControlOp::Genesis { spec, .. }
                        if matches!(spec.topology, DomainTopology::ManagedChild { .. })
                )
            });
            if is_child {
                child_domains.push(bundle);
            } else {
                root_domains.push(bundle);
            }
        }
        let mut user_controls = Vec::new();
        let mut seen_users = BTreeSet::new();
        if seen_users.insert(for_user) {
            user_controls.extend(self.node.user_control_records(for_user)?);
        }
        for domain in included_domains {
            for uc in self.node.domain_member_user_controls(domain)? {
                if seen_users.contains(&uc.user) {
                    continue;
                }
                user_controls.push(uc);
            }
            // Mark users added from this domain as seen so multi-domain co-members aren't duplicated.
            if let Some(dom) = self.node.domain_state(domain)? {
                for u in dom.all_historical_members() {
                    seen_users.insert(u);
                }
            }
        }
        let domains = root_domains.into_iter().chain(child_domains).collect();
        Ok((user_controls, domains))
    }

    pub(crate) fn arm_recovery_assist_secret(&self) -> Result<CeremonySecret, FabricError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *raw);
        let secret = CeremonySecret::from_bytes(*raw);
        let now = self.node.env().monotonic_ms();
        let expires_at_mono_ms = now.saturating_add(RECOVERY_ASSIST_TTL_MS);
        let mut guard = self
            .ceremonies
            .lock()
            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
        guard
            .recovery_assist_secrets
            .retain(|entry| entry.expires_at_mono_ms > now);
        while guard.recovery_assist_secrets.len() >= MAX_ACTIVE_RECOVERY_ASSISTS {
            if let Some((oldest_idx, _)) = guard
                .recovery_assist_secrets
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.expires_at_mono_ms)
            {
                let _ = guard.recovery_assist_secrets.remove(oldest_idx);
            } else {
                break;
            }
        }
        guard.recovery_assist_secrets.push(ArmedRecoveryAssist {
            secret: secret.clone(),
            expires_at_mono_ms,
        });
        Ok(secret)
    }

    pub(crate) async fn handle_inbound_pairing_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        if self.node.local_user_opt().is_none() {
            inbound.stream.close().await;
            return Ok(());
        }
        let Some(frame) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let req = PairingWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        let now_mono = self.node.env().monotonic_ms();
        let mut delivery_guard: Option<PairingDeliveryGuard<'_>> = None;
        let resp = match req {
            PairingWireReq::Join {
                ceremony,
                secret,
                candidate_device,
                candidate_hpke,
                candidate_endpoint,
                candidate_sig,
            } => {
                if candidate_endpoint != inbound.peer {
                    PairingWireResp::Rejected {
                        reason: "candidate endpoint does not match transport peer".into(),
                    }
                } else if PairingWireReq::verify_join(
                    ceremony,
                    &secret,
                    candidate_device,
                    candidate_hpke,
                    candidate_endpoint,
                    &candidate_sig,
                )
                .is_err()
                {
                    PairingWireResp::Rejected {
                        reason: "invalid candidate pairing join signature".into(),
                    }
                } else {
                    let Some(local_user) = self.node.local_user_opt() else {
                        return Err(FabricError::Unauthorized);
                    };
                    let mut guard = self
                        .ceremonies
                        .lock()
                        .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                    guard.approver_pairings.retain(|_, e| {
                        now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS
                    });
                    match guard.approver_pairings.get_mut(&ceremony) {
                        Some(entry)
                            if ct_eq_32(entry.secret.expose_secret(), secret.expose_secret()) =>
                        {
                            match entry.state {
                                ApproverPairingState::Offered => {
                                    entry.state = ApproverPairingState::Verified {
                                        candidate: PairingCandidate {
                                            user: local_user,
                                            device: candidate_device,
                                            hpke: candidate_hpke,
                                            endpoint: candidate_endpoint,
                                        },
                                    };
                                    drop(guard);
                                    self.add_peer(candidate_endpoint);
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "watch channel may have no subscribers"
                                    )]
                                    let _ = self.events_tx.send(FabricEvent::PairingUpdated);
                                    PairingWireResp::Pending
                                }
                                ApproverPairingState::Verified { candidate }
                                    if candidate.device == candidate_device
                                        && candidate.hpke == candidate_hpke
                                        && candidate.endpoint == candidate_endpoint =>
                                {
                                    PairingWireResp::Pending
                                }
                                ApproverPairingState::Verified { .. }
                                | ApproverPairingState::Approving { .. }
                                | ApproverPairingState::Approved { .. }
                                | ApproverPairingState::Rejected { .. } => {
                                    PairingWireResp::Rejected {
                                        reason: "pairing ceremony already bound or finalized"
                                            .into(),
                                    }
                                }
                            }
                        }
                        _ => PairingWireResp::Rejected {
                            reason: "unknown or mismatched pairing ceremony".into(),
                        },
                    }
                }
            }
            PairingWireReq::Poll {
                ceremony,
                secret,
                candidate_device,
                poll_nonce,
                candidate_sig,
            } => {
                if PairingWireReq::verify_poll(
                    ceremony,
                    &secret,
                    candidate_device,
                    &poll_nonce,
                    &candidate_sig,
                )
                .is_err()
                {
                    PairingWireResp::Rejected {
                        reason: "invalid candidate pairing poll signature".into(),
                    }
                } else {
                    enum PollAction {
                        Deliver(HpkePublicKey),
                        Pending,
                        RejectedByApprover,
                        Unauthorized,
                    }
                    let poll_action = {
                        let mut guard = self
                            .ceremonies
                            .lock()
                            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                        guard.approver_pairings.retain(|_, e| {
                            now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS
                        });
                        match guard.approver_pairings.get_mut(&ceremony) {
                            Some(e)
                                if ct_eq_32(e.secret.expose_secret(), secret.expose_secret()) =>
                            {
                                if e.seen_poll_nonces.contains(&poll_nonce)
                                    || e.seen_poll_nonces.len() >= MAX_SEEN_POLL_NONCES
                                {
                                    PollAction::Unauthorized
                                } else {
                                    match &mut e.state {
                                        ApproverPairingState::Approved {
                                            candidate,
                                            delivery,
                                        } if candidate.device == candidate_device
                                            && *delivery == PairingDeliveryState::Ready =>
                                        {
                                            e.seen_poll_nonces.insert(poll_nonce);
                                            *delivery = PairingDeliveryState::Delivering;
                                            PollAction::Deliver(candidate.hpke)
                                        }
                                        ApproverPairingState::Verified { candidate }
                                        | ApproverPairingState::Approving { candidate }
                                            if candidate.device == candidate_device =>
                                        {
                                            e.seen_poll_nonces.insert(poll_nonce);
                                            PollAction::Pending
                                        }
                                        ApproverPairingState::Rejected {
                                            candidate: Some(candidate),
                                        } if candidate.device == candidate_device => {
                                            e.seen_poll_nonces.insert(poll_nonce);
                                            PollAction::RejectedByApprover
                                        }
                                        ApproverPairingState::Offered
                                        | ApproverPairingState::Verified { .. }
                                        | ApproverPairingState::Approving { .. }
                                        | ApproverPairingState::Approved { .. }
                                        | ApproverPairingState::Rejected { .. } => {
                                            PollAction::Unauthorized
                                        }
                                    }
                                }
                            }
                            _ => PollAction::Unauthorized,
                        }
                    };
                    match poll_action {
                        PollAction::Deliver(cand_hpke) => {
                            // RAII guard ensures `Delivering` resets to `Ready` on any early `?` error or cancel!
                            let guard = PairingDeliveryGuard::new(self, ceremony);
                            let user = self.node.local_device()?.user_id();
                            let (user_controls, domains) = self.collect_bootstrap_state(user)?;
                            let mut eph_seed = Zeroizing::new([0u8; 32]);
                            self.node.env().fill_random(&mut *eph_seed);
                            let sealed_bootstrap = seal_pairing_bootstrap(
                                ceremony,
                                candidate_device,
                                &cand_hpke,
                                &user_controls,
                                &domains,
                                *eph_seed,
                            )?;
                            delivery_guard = Some(guard);
                            PairingWireResp::Approved { sealed_bootstrap }
                        }
                        PollAction::RejectedByApprover => PairingWireResp::Rejected {
                            reason: "pairing rejected by approver".into(),
                        },
                        PollAction::Pending => PairingWireResp::Pending,
                        PollAction::Unauthorized => PairingWireResp::Rejected {
                            reason: "unknown, consumed, or unauthorized pairing ceremony".into(),
                        },
                    }
                }
            }
        };
        let send_res = inbound
            .stream
            .send_frame(Bytes::from(resp.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()));
        if send_res.is_ok()
            && let Some(guard) = delivery_guard.as_mut()
        {
            guard.mark_consumed();
        }
        drop(delivery_guard);
        send_res?;
        inbound.stream.close().await;
        Ok(())
    }

    pub(crate) async fn handle_inbound_invitation_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        let Some(frame) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let req = InvitationWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        let resp = match self
            .process_inbound_invitation_claim(inbound.peer, req)
            .await
        {
            Ok(admitted) => admitted,
            Err(err) => InvitationWireResp::Rejected {
                reason: err.to_string(),
            },
        };
        inbound
            .stream
            .send_frame(Bytes::from(resp.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        inbound.stream.close().await;
        Ok(())
    }

    async fn process_inbound_invitation_claim(
        &self,
        transport_peer: EndpointId,
        req: InvitationWireReq,
    ) -> Result<InvitationWireResp, FabricError> {
        if req.claimer_endpoint != transport_peer {
            return Err(FabricError::Unauthorized);
        }
        req.invitation.verify()?;
        // Cryptographically authenticate the claimer device over the invitation & endpoint
        // BEFORE accepting any user controls or admitting the claimer.
        req.verify_claim()?;
        let grant_id = req.invitation.grant.grant_id;
        let domain = req.invitation.domain;
        let secret_ok = self
            .ceremonies
            .lock()
            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?
            .issued_invitation_secrets
            .get(&grant_id)
            .is_some_and(|s| {
                ct_eq_32(
                    s.secret.expose_secret(),
                    req.invitation.secret.expose_secret(),
                )
            });
        if !secret_ok {
            return Err(FabricError::Unauthorized);
        }
        let on_chain_grant = self
            .node
            .domain_state(domain)?
            .and_then(|d| d.join_grants().get(&grant_id).cloned())
            .ok_or(FabricError::Unauthorized)?;
        if on_chain_grant.is_revoked() || *on_chain_grant.spec() != req.invitation.grant {
            return Err(FabricError::Unauthorized);
        }
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        if on_chain_grant
            .spec()
            .expires_at_unix_secs
            .is_some_and(|exp| now_secs >= exp)
        {
            return Err(FabricError::Unauthorized);
        }
        // Validate grant audience & remaining use quota BEFORE persisting any claimer UserControls!
        on_chain_grant
            .check_can_admit(req.claimer_device.user)
            .map_err(|_| FabricError::Unauthorized)?;
        if let Some(parent_dom) = self
            .node
            .domain_state(domain)?
            .and_then(|d| d.genesis().parent_domain())
            && self
                .node
                .effective_role(parent_dom, req.claimer_device.user)?
                .is_none()
        {
            return Err(FabricError::Unauthorized);
        }
        // Apply claimer's own UserControl chain ONLY (reject foreign-user control smuggling).
        for uc in req.claimer_user_controls {
            if uc.user != req.claimer_device.user {
                return Err(FabricError::Unauthorized);
            }
            self.node.apply_user_control(uc).await?;
        }
        if !self.node.is_device_active(req.claimer_device)? {
            return Err(FabricError::Unauthorized);
        }
        let grant_include_history =
            on_chain_grant.spec().include_history && req.invitation.grant.include_history;
        // Admit member via DomainControlOp::AdmitByGrant!
        use crate::facade::FabricFacade;
        let admitted_head = self
            .apply_domain_control(
                domain,
                DomainControlOp::AdmitByGrant {
                    grant_id,
                    user: req.claimer_device.user,
                },
            )
            .await?;
        // Evict single-use / exhausted grant secret from RAM once depleted.
        if self
            .node
            .domain_state(domain)?
            .and_then(|d| d.join_grants().get(&grant_id).cloned())
            .is_some_and(|g| g.is_exhausted())
            && let Ok(mut guard) = self.ceremonies.lock()
        {
            guard.issued_invitation_secrets.remove(&grant_id);
        }
        self.add_peer(req.claimer_endpoint);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::InvitationUpdated);

        let domain_controls = self.node.domain_control_records(domain)?;
        let phase_secrets = if grant_include_history {
            self.node.domain_all_phase_secrets(domain)?
        } else {
            let mut single = BTreeMap::new();
            if let Some(sec) = self.node.domain_phase_secret(domain, admitted_head)? {
                single.insert(admitted_head, sec);
            }
            single
        };
        // Send ONLY essential bootstrap UserControl chains required to cryptographically verify
        // `domain_controls` (founder + owner + control authors + claimer), avoiding 10k-member
        // invitation frame blowup; passive co-members load lazily via paginated SyncControls.
        let member_user_controls = self
            .node
            .domain_essential_bootstrap_user_controls(domain, &[req.claimer_device.user])?;
        Ok(InvitationWireResp::Admitted {
            member_user_controls,
            domain_controls,
            phase_secrets,
        })
    }

    pub(crate) async fn handle_inbound_recovery_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        let Some(frame) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let req = RecoveryWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        let RecoveryWireReq::Start {
            user,
            assist_secret,
        } = req
        else {
            let rej = RecoveryWireResp::Rejected {
                reason: "expected RecoveryWireReq::Start".into(),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort rejection reply before closing stream"
            )]
            let _ = inbound
                .stream
                .send_frame(Bytes::from(rej.to_canonical_bytes()))
                .await;
            inbound.stream.close().await;
            return Ok(());
        };

        // Fail-closed: a node may ONLY assist recovery of its OWN local user AND ONLY when
        // the user explicitly armed a recovery-assist bundle whose secret matches.
        let local_user = self.node.local_user_opt();
        let now = self.node.env().monotonic_ms();
        let assist_authorized = local_user == Some(user)
            && self.ceremonies.lock().ok().is_some_and(|mut g| {
                g.recovery_assist_secrets
                    .retain(|entry| entry.expires_at_mono_ms > now);
                let mut matched = false;
                for stored in &g.recovery_assist_secrets {
                    matched |=
                        ct_eq_32(stored.secret.expose_secret(), assist_secret.expose_secret());
                }
                matched
            });
        if !assist_authorized {
            let rej = RecoveryWireResp::Rejected {
                reason: "unauthorized recovery assist request".into(),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort rejection reply before closing stream"
            )]
            let _ = inbound
                .stream
                .send_frame(Bytes::from(rej.to_canonical_bytes()))
                .await;
            inbound.stream.close().await;
            return Ok(());
        }

        let existing = self.node.user_control_records(user)?;
        if existing.is_empty() {
            let rej = RecoveryWireResp::Rejected {
                reason: "unknown user on recovery assist peer".into(),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort rejection reply before closing stream"
            )]
            let _ = inbound
                .stream
                .send_frame(Bytes::from(rej.to_canonical_bytes()))
                .await;
            inbound.stream.close().await;
            return Ok(());
        }
        let mut nonce = [0u8; 32];
        self.node.env().fill_random(&mut nonce);
        let ch = RecoveryWireResp::Challenge {
            nonce,
            existing_user_controls: existing,
        };
        inbound
            .stream
            .send_frame(Bytes::from(ch.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let Some(prove_bytes) = self.recv_frame_timed(inbound.stream.as_ref()).await? else {
            return Ok(());
        };
        let prove_req =
            RecoveryWireReq::from_canonical_bytes(&prove_bytes).map_err(KernelError::from)?;
        let resp = match prove_req {
            RecoveryWireReq::Prove {
                user: prove_user,
                nonce: echoed,
                root_signature,
                new_controls,
            } if prove_user == user && echoed == nonce => {
                match RecoveryWireReq::verify_challenge(user, &nonce, &root_signature) {
                    Ok(()) => {
                        if new_controls.iter().any(|uc| uc.user != user) {
                            RecoveryWireResp::Rejected {
                                reason: "recovery controls must belong strictly to target user"
                                    .into(),
                            }
                        } else {
                            // Consume single-use assist secret atomically (constant-time match + expiry check) before disclosing bundles.
                            let now_prove = self.node.env().monotonic_ms();
                            let consumed = self.ceremonies.lock().ok().is_some_and(|mut g| {
                                let mut matched_idx: Option<usize> = None;
                                for (idx, entry) in g.recovery_assist_secrets.iter().enumerate() {
                                    if ct_eq_32(
                                        entry.secret.expose_secret(),
                                        assist_secret.expose_secret(),
                                    ) && entry.expires_at_mono_ms > now_prove
                                    {
                                        matched_idx = Some(idx);
                                    }
                                }
                                if let Some(idx) = matched_idx {
                                    let _ = g.recovery_assist_secrets.remove(idx);
                                    true
                                } else {
                                    false
                                }
                            });
                            if !consumed {
                                RecoveryWireResp::Rejected {
                                    reason: "recovery assist secret already used or expired".into(),
                                }
                            } else {
                                let mut apply_err = None;
                                for uc in new_controls {
                                    if let Err(e) = self.node.apply_user_control(uc).await {
                                        apply_err = Some(e);
                                        break;
                                    }
                                }
                                if let Some(err) = apply_err {
                                    RecoveryWireResp::Rejected {
                                        reason: err.to_string(),
                                    }
                                } else {
                                    let (user_controls, domains) =
                                        self.collect_bootstrap_state(user)?;
                                    RecoveryWireResp::Recovered {
                                        user_controls,
                                        domains,
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => RecoveryWireResp::Rejected {
                        reason: "invalid root recovery signature".into(),
                    },
                }
            }
            _ => RecoveryWireResp::Rejected {
                reason: "invalid recovery proof".into(),
            },
        };
        inbound
            .stream
            .send_frame(Bytes::from(resp.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        inbound.stream.close().await;
        Ok(())
    }

    // ==================== Client-Side Ceremony Initiators ====================

    pub(crate) async fn create_pairing_offer_impl(&self) -> Result<PairingBundleV1, FabricError> {
        let dev = self.node.local_device()?;
        let mut ceremony_bytes = [0u8; 32];
        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut ceremony_bytes);
        self.node.env().fill_random(&mut *secret_bytes);
        let ceremony = PairingCeremonyId::from_bytes(ceremony_bytes);
        let secret = CeremonySecret::from_bytes(*secret_bytes);
        let ep = self.node.raw_net().local_endpoint_id();
        let offer = PairingOfferV1::sign(ceremony, secret.clone(), &dev, ep);
        let addrs = self.node.raw_net().local_addrs();
        let now_mono = self.node.env().monotonic_ms();
        {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard
                .approver_pairings
                .retain(|_, e| now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS);
            while guard.approver_pairings.len() >= MAX_ACTIVE_PAIRINGS {
                if let Some(oldest) = guard
                    .approver_pairings
                    .iter()
                    .min_by_key(|(_, e)| e.created_mono_ms)
                    .map(|(k, _)| *k)
                {
                    guard.approver_pairings.remove(&oldest);
                } else {
                    break;
                }
            }
            guard.approver_pairings.insert(
                ceremony,
                ApproverPairingEntry {
                    ceremony,
                    secret,
                    state: ApproverPairingState::Offered,
                    created_mono_ms: now_mono,
                    seen_poll_nonces: BTreeSet::new(),
                },
            );
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::PairingUpdated);
        Ok(PairingBundleV1 { offer, addrs })
    }

    pub(crate) async fn join_pairing_impl(
        &self,
        bundle: PairingBundleV1,
    ) -> Result<EnrolleePairingSnapshot, FabricError> {
        bundle.offer.verify()?;
        if self.node.has_persisted_identity().await? {
            return Err(FabricError::Unauthorized);
        }
        let target_user = bundle.offer.user();
        let net = self.node.raw_net();
        net.add_peer_addrs(bundle.offer.approver_endpoint, bundle.addrs.clone());
        let mut dev_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *dev_seed);
        let candidate = DeviceIdentity::from_seed(target_user, *dev_seed);
        let local_ep = net.local_endpoint_id();

        let stream = net
            .open_raw_stream(bundle.offer.approver_endpoint, alpn(PAIRING_ALPN)?)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let candidate_sig = PairingWireReq::sign_join(
            &candidate,
            bundle.offer.ceremony,
            &bundle.offer.secret,
            local_ep,
        );
        let req = PairingWireReq::Join {
            ceremony: bundle.offer.ceremony,
            secret: bundle.offer.secret.clone(),
            candidate_device: candidate.device_id(),
            candidate_hpke: candidate.hpke_public_key(),
            candidate_endpoint: local_ep,
            candidate_sig,
        };
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let Some(resp_bytes) = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Err(FabricError::Transport("pairing stream closed early".into()));
        };
        stream.close().await;
        let resp = PairingWireResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        let state = match resp {
            PairingWireResp::Pending => EnrolleePairingState::PendingApproval {
                device_seed: dev_seed,
                approver_endpoint: bundle.offer.approver_endpoint,
                secret: bundle.offer.secret,
            },
            PairingWireResp::Rejected { .. } => EnrolleePairingState::Rejected,
            PairingWireResp::Approved { sealed_bootstrap } => {
                let (user_controls, domains) =
                    open_pairing_bootstrap(bundle.offer.ceremony, &candidate, &sealed_bootstrap)?;
                self.node
                    .adopt_device_identity(target_user, *dev_seed, user_controls, domains)
                    .await?;
                self.add_peer(bundle.offer.approver_endpoint);
                self.sync_all_domains_with_peer(bundle.offer.approver_endpoint)
                    .await;
                EnrolleePairingState::Enrolled
            }
        };
        let entry = EnrolleePairingEntry {
            ceremony: bundle.offer.ceremony,
            user: target_user,
            device: candidate.device_id(),
            state,
        };
        let snapshot = entry.snapshot();
        {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.enrollee_pairing = Some(entry);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::PairingUpdated);
        Ok(snapshot)
    }

    pub(crate) async fn poll_enrollee_pairing_impl(
        &self,
    ) -> Result<Option<EnrolleePairingSnapshot>, FabricError> {
        let current = {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.enrollee_pairing.clone()
        };
        let Some(mut entry) = current else {
            return Ok(None);
        };
        if let EnrolleePairingState::PendingApproval {
            device_seed,
            approver_endpoint,
            secret,
        } = &entry.state
            && let Ok(stream) = self
                .node
                .raw_net()
                .open_raw_stream(*approver_endpoint, alpn(PAIRING_ALPN)?)
                .await
        {
            let candidate = DeviceIdentity::from_seed(entry.user, **device_seed);
            let mut poll_nonce = [0u8; 32];
            self.node.env().fill_random(&mut poll_nonce);
            let candidate_sig =
                PairingWireReq::sign_poll(&candidate, entry.ceremony, secret, &poll_nonce);
            let req = PairingWireReq::Poll {
                ceremony: entry.ceremony,
                secret: secret.clone(),
                candidate_device: entry.device,
                poll_nonce,
                candidate_sig,
            };
            let approver_ep = *approver_endpoint;
            let seed_copy = device_seed.clone();
            if stream
                .send_frame(Bytes::from(req.to_canonical_bytes()))
                .await
                .is_ok()
                && let Ok(Some(resp_bytes)) = stream.recv_frame().await
                && let Ok(resp) = PairingWireResp::from_canonical_bytes(&resp_bytes)
            {
                let mut changed = false;
                match resp {
                    PairingWireResp::Pending => {}
                    PairingWireResp::Rejected { .. } => {
                        entry.state = EnrolleePairingState::Rejected;
                        changed = true;
                    }
                    PairingWireResp::Approved { sealed_bootstrap } => {
                        let (user_controls, domains) =
                            open_pairing_bootstrap(entry.ceremony, &candidate, &sealed_bootstrap)?;
                        self.node
                            .adopt_device_identity(entry.user, *seed_copy, user_controls, domains)
                            .await?;
                        self.add_peer(approver_ep);
                        self.sync_all_domains_with_peer(approver_ep).await;
                        entry.state = EnrolleePairingState::Enrolled;
                        changed = true;
                    }
                }
                if changed {
                    if let Ok(mut guard) = self.ceremonies.lock() {
                        guard.enrollee_pairing = Some(entry.clone());
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "watch channel may have no subscribers"
                    )]
                    let _ = self.events_tx.send(FabricEvent::PairingUpdated);
                }
            }
            stream.close().await;
        }
        Ok(Some(entry.snapshot()))
    }

    pub(crate) async fn approve_pairing_impl(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingSnapshot, FabricError> {
        let now_mono = self.node.env().monotonic_ms();
        let candidate = {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard
                .approver_pairings
                .retain(|_, e| now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS);
            let entry = guard
                .approver_pairings
                .get_mut(&ceremony)
                .ok_or(FabricError::Unauthorized)?;
            match entry.state {
                ApproverPairingState::Verified { candidate } => {
                    entry.state = ApproverPairingState::Approving { candidate };
                    candidate
                }
                ApproverPairingState::Offered
                | ApproverPairingState::Approving { .. }
                | ApproverPairingState::Approved { .. }
                | ApproverPairingState::Rejected { .. } => return Err(FabricError::Unauthorized),
            }
        };
        if let Err(err) = self
            .node
            .apply_local_user_control(UserControlOp::AuthorizeDevice {
                device: candidate.device,
                hpke_pubkey: candidate.hpke,
            })
            .await
        {
            // Roll back `Approving -> Verified` ONLY when `AuthorizeDevice` itself did not commit.
            if let Ok(mut guard) = self.ceremonies.lock()
                && let Some(entry) = guard.approver_pairings.get_mut(&ceremony)
                && matches!(entry.state, ApproverPairingState::Approving { .. })
            {
                entry.state = ApproverPairingState::Verified { candidate };
            }
            return Err(err.into());
        }
        let _ = self
            .node
            .apply_local_user_control(UserControlOp::SetDeviceEndpoint {
                device: candidate.device,
                endpoint: candidate.endpoint,
            })
            .await?;
        self.add_peer(candidate.endpoint);

        let snap = {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            let entry = guard
                .approver_pairings
                .get_mut(&ceremony)
                .ok_or(FabricError::Unauthorized)?;
            let ApproverPairingState::Approving { candidate } = entry.state else {
                return Err(FabricError::Unauthorized);
            };
            entry.state = ApproverPairingState::Approved {
                candidate,
                delivery: PairingDeliveryState::Ready,
            };
            entry.snapshot()
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::PairingUpdated);
        Ok(snap)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "invitation creation carries explicit grant metadata"
    )]
    pub(crate) async fn create_invitation_impl(
        &self,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        role: GrantableRole,
        audience: GrantAudience,
        expires_at_unix_secs: Option<NonZeroU64>,
        hint_space_name: Option<String>,
    ) -> Result<(InvitationId, InvitationBundleV1), FabricError> {
        let dev = self.node.local_device()?;
        let mut grant_bytes = [0u8; 32];
        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut grant_bytes);
        self.node.env().fill_random(&mut *secret_bytes);
        let grant_id = InvitationId::from_bytes(grant_bytes);
        let secret = CeremonySecret::from_bytes(*secret_bytes);
        let grant = JoinGrantSpec {
            grant_id,
            issuer: dev.device_ref(),
            role,
            include_history: true,
            audience,
            expires_at_unix_secs: expires_at_unix_secs.map(NonZeroU64::get),
        };
        use crate::facade::FabricFacade;
        let _ = self
            .apply_domain_control(
                domain,
                DomainControlOp::IssueJoinGrant {
                    grant: grant.clone(),
                },
            )
            .await?;
        let ep = self.node.raw_net().local_endpoint_id();
        let addrs = self.node.raw_net().local_addrs();
        let invitation = DomainInvitationV1::sign(grant, domain, space, secret.clone(), &dev, ep)?;
        {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.issued_invitation_secrets.insert(
                grant_id,
                IssuedInvitationSecretEntry {
                    secret,
                    expires_at_unix_secs,
                },
            );
        }
        self.persist_issued_invitation_secrets().await?;
        let bundle = InvitationBundleV1 {
            invitation,
            entrypoints: vec![InvitationEntrypoint {
                endpoint: ep,
                addrs,
            }],
            hint_space_name,
        };
        Ok((grant_id, bundle))
    }

    pub(crate) async fn claim_invitation_impl(
        &self,
        bundle: InvitationBundleV1,
    ) -> Result<PendingInvitationSnapshot, FabricError> {
        bundle.invitation.verify()?;
        let dev = self.node.local_device()?;
        let net = self.node.raw_net();
        // Dial ONLY the cryptographically signed `bundle.invitation.issuer_endpoint`; unsigned
        // `bundle.entrypoints` entries are accepted strictly as address hints matching that endpoint.
        let issuer_ep = bundle.invitation.issuer_endpoint;
        for ep in &bundle.entrypoints {
            if ep.endpoint == issuer_ep {
                net.add_peer_addrs(ep.endpoint, ep.addrs.clone());
            }
        }
        let dial_targets = vec![issuer_ep];
        let local_ep = net.local_endpoint_id();
        let claimer_sig = InvitationWireReq::sign_claim(&dev, &bundle.invitation, local_ep);
        let req = InvitationWireReq {
            invitation: bundle.invitation.clone(),
            claimer_user_controls: self.node.user_control_records(dev.user_id())?,
            claimer_device: dev.device_ref(),
            claimer_endpoint: local_ep,
            claimer_sig,
        };

        let invite_alpn = alpn(INVITATION_ALPN)?;
        let mut phase = InvitationClaimPhase::PendingHost;
        for target in dial_targets {
            if let Ok(stream) = net.open_raw_stream(target, invite_alpn.clone()).await {
                if stream
                    .send_frame(Bytes::from(req.to_canonical_bytes()))
                    .await
                    .is_ok()
                    && let Ok(Some(resp_bytes)) = self.recv_frame_timed(stream.as_ref()).await
                    && let Ok(resp) = InvitationWireResp::from_canonical_bytes(&resp_bytes)
                {
                    match resp {
                        InvitationWireResp::Admitted {
                            member_user_controls,
                            domain_controls,
                            phase_secrets,
                        } => {
                            // Fail-closed: reject empty or foreign-domain control payloads and
                            // verify on a pure snapshot that the admitted chain actually contains
                            // `bundle.invitation.grant` and admits our user BEFORE mutating state!
                            if domain_controls.is_empty()
                                || domain_controls
                                    .iter()
                                    .any(|dc| dc.domain != bundle.invitation.domain)
                            {
                                phase = InvitationClaimPhase::Rejected;
                                stream.close().await;
                                break;
                            }
                            let Ok(certified_prefix_ids) = self.node.preview_invitation_admission(
                                bundle.invitation.domain,
                                &bundle.invitation.grant,
                                dev.user_id(),
                                &member_user_controls,
                                &domain_controls,
                            ) else {
                                phase = InvitationClaimPhase::Rejected;
                                stream.close().await;
                                break;
                            };
                            for uc in member_user_controls {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort intake of verified bootstrap member user controls"
                                )]
                                let _ = self.node.apply_user_control(uc).await;
                            }
                            for dc in domain_controls {
                                let replay = certified_prefix_ids.contains(&dc.control_id());
                                let _ = self
                                    .node
                                    .apply_domain_control_with_fabric_ops_mode(
                                        dc,
                                        Vec::new(),
                                        replay,
                                    )
                                    .await?;
                            }
                            if self
                                .node
                                .effective_role(bundle.invitation.domain, dev.user_id())?
                                .is_none()
                            {
                                phase = InvitationClaimPhase::Rejected;
                                stream.close().await;
                                break;
                            }
                            for (cid, sec) in phase_secrets {
                                self.node
                                    .register_phase_secret(bundle.invitation.domain, cid, sec)
                                    .await?;
                            }
                            self.add_peer(target);
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort mesh topic join after space admission"
                            )]
                            let _ = self.join_domain_topic(bundle.invitation.domain).await;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort initial sync after space admission"
                            )]
                            let _ = self.sync_with_peer(target, bundle.invitation.domain).await;
                            phase = InvitationClaimPhase::Admitted;
                            stream.close().await;
                            break;
                        }
                        InvitationWireResp::Rejected { .. } => {
                            phase = InvitationClaimPhase::Rejected;
                            stream.close().await;
                            break;
                        }
                    }
                }
                stream.close().await;
            }
        }

        let expires_at_unix_secs = bundle
            .invitation
            .grant
            .expires_at_unix_secs
            .and_then(NonZeroU64::new);
        let snapshot = PendingInvitationSnapshot {
            invitation_id: bundle.invitation.grant.grant_id,
            domain: bundle.invitation.domain,
            space: bundle.invitation.space,
            hint_space_name: bundle.hint_space_name.clone(),
            role: bundle.invitation.grant.role,
            include_history: bundle.invitation.grant.include_history,
            phase,
            expires_at_unix_secs,
            inviter: bundle.invitation.grant.issuer.user,
        };
        let pending_status = match phase {
            InvitationClaimPhase::Admitted => None,
            InvitationClaimPhase::PendingHost => Some(PendingInvitationStatus::PendingHost),
            InvitationClaimPhase::Rejected => Some(PendingInvitationStatus::Rejected),
        };
        if let Some(status) = pending_status {
            let entry = PendingInvitationEntry {
                invitation_id: snapshot.invitation_id,
                domain: snapshot.domain,
                space: snapshot.space,
                hint_space_name: snapshot.hint_space_name.clone(),
                role: snapshot.role,
                include_history: snapshot.include_history,
                status,
                expires_at_unix_secs,
                inviter: snapshot.inviter,
            };
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.pending_invitations.insert(entry.invitation_id, entry);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::InvitationUpdated);
        Ok(snapshot)
    }

    pub(crate) async fn recover_identity_from_peer_impl(
        &self,
        user_identity: &UserIdentity,
        assist: RecoveryAssistBundleV1,
    ) -> Result<DeviceRef, FabricError> {
        // Fail-closed BEFORE dialing helper: never burn the helper's single-use assist secret
        // or append orphan UserControl records when this node already holds a persisted identity.
        if self.node.has_persisted_identity().await? {
            return Err(FabricError::Unauthorized);
        }
        let net = self.node.raw_net();
        net.add_peer_addrs(assist.endpoint, assist.addrs.clone());
        let stream = net
            .open_raw_stream(assist.endpoint, alpn(RECOVERY_ALPN)?)
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let start = RecoveryWireReq::Start {
            user: user_identity.user_id(),
            assist_secret: assist.assist_secret,
        };
        stream
            .send_frame(Bytes::from(start.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let Some(ch_bytes) = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Err(FabricError::Transport(
                "recovery stream closed early".into(),
            ));
        };
        let RecoveryWireResp::Challenge {
            nonce,
            existing_user_controls,
        } = RecoveryWireResp::from_canonical_bytes(&ch_bytes).map_err(KernelError::from)?
        else {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        };

        // Cryptographically verify `existing_user_controls` belong strictly to `user_identity`
        // and form a valid signed UserControlState chain BEFORE choosing `next_seq` & signing with root key!
        if existing_user_controls.is_empty()
            || existing_user_controls
                .iter()
                .any(|uc| uc.user != user_identity.user_id())
        {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        }
        let mut verified_uc_state = UserControlState::default();
        for uc in &existing_user_controls {
            verified_uc_state.apply(uc.clone())?;
        }
        let mut dev_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *dev_seed);
        let new_dev = DeviceIdentity::from_seed(user_identity.user_id(), *dev_seed);
        let next_seq = verified_uc_state.records().len() as u64;
        let c0 = UserControlRecordV1::sign(
            user_identity,
            next_seq,
            UserControlOp::AuthorizeDevice {
                device: new_dev.device_id(),
                hpke_pubkey: new_dev.hpke_public_key(),
            },
        );
        let c1 = UserControlRecordV1::sign(
            user_identity,
            next_seq.saturating_add(1),
            UserControlOp::SetDeviceEndpoint {
                device: new_dev.device_id(),
                endpoint: net.local_endpoint_id(),
            },
        );
        let c2 = UserControlRecordV1::sign(
            user_identity,
            next_seq.saturating_add(2),
            UserControlOp::SetManagementHost {
                device: new_dev.device_id(),
            },
        );
        let root_signature = RecoveryWireReq::sign_challenge(user_identity, &nonce);
        let prove = RecoveryWireReq::Prove {
            user: user_identity.user_id(),
            nonce,
            root_signature,
            new_controls: vec![c0, c1, c2],
        };
        stream
            .send_frame(Bytes::from(prove.to_canonical_bytes()))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let Some(final_bytes) = stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Err(FabricError::Transport(
                "recovery stream closed before completion".into(),
            ));
        };
        stream.close().await;
        let RecoveryWireResp::Recovered {
            user_controls,
            domains,
        } = RecoveryWireResp::from_canonical_bytes(&final_bytes).map_err(KernelError::from)?
        else {
            return Err(FabricError::Unauthorized);
        };
        let adopted = self
            .node
            .adopt_device_identity(user_identity.user_id(), *dev_seed, user_controls, domains)
            .await?;
        self.add_peer(assist.endpoint);
        self.sync_all_domains_with_peer(assist.endpoint).await;
        Ok(adopted.device_ref())
    }

    async fn sync_all_domains_with_peer(&self, peer: EndpointId) {
        if let Ok(domains) = self.node.list_domains() {
            for d in domains {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort post-enrollment topic join and initial sync"
                )]
                let _ = self.join_domain_topic(d).await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort post-enrollment topic join and initial sync"
                )]
                let _ = self.sync_with_peer(peer, d).await;
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod ceremony_security_tests {
    use std::collections::BTreeMap;
    use std::num::{NonZeroU32, NonZeroU64};
    use std::sync::Arc;

    use bytes::Bytes;
    use node_substrate::hal::AlpnId;
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        AccessDomainId, CeremonySecret, DeviceIdentity, DomainControlOp, DomainInvitationV1,
        DomainVisibility, EndpointId, GrantAudience, GrantableRole, INVITATION_ALPN, InvitationId,
        InvitationWireReq, InvitationWireResp, JoinGrantSpec, LocalNode, SpaceId, UserControlOp,
        UserControlRecordV1, UserIdentity, WireValue,
    };

    use crate::engine::FabricNode;
    use crate::facade::{DomainGenesisSpec, FabricFacade};
    use crate::wire::{PeerCaps, ProtocolFlags, StorageClass};

    #[tokio::test]
    async fn invitation_include_history_false_withholds_prior_phase_secrets() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(2001, 1_700_000_000_000));

        let alice_user = UserIdentity::from_seed([1; 32]);
        let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [11; 32]);
        let alice_ep = EndpointId::from_bytes([101; 32]);
        let alice_local = LocalNode::boot_from_store(
            alice_dev.clone(),
            hub.register_endpoint(alice_ep),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([201; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("alice local");
        alice_local
            .apply_user_control(UserControlRecordV1::sign(
                &alice_user,
                0,
                UserControlOp::AuthorizeDevice {
                    device: alice_dev.device_id(),
                    hpke_pubkey: alice_dev.hpke_public_key(),
                },
            ))
            .await
            .expect("alice uc");

        let bob_user = UserIdentity::from_seed([2; 32]);
        let bob_dev = DeviceIdentity::from_seed(bob_user.user_id(), [22; 32]);
        let bob_ep = EndpointId::from_bytes([102; 32]);
        let bob_local = LocalNode::boot_from_store(
            bob_dev.clone(),
            hub.register_endpoint(bob_ep),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([202; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("bob local");
        bob_local
            .apply_user_control(UserControlRecordV1::sign(
                &bob_user,
                0,
                UserControlOp::AuthorizeDevice {
                    device: bob_dev.device_id(),
                    hpke_pubkey: bob_dev.hpke_public_key(),
                },
            ))
            .await
            .expect("bob uc");

        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let alice_fab = FabricNode::boot(Arc::clone(&alice_local), caps)
            .await
            .expect("alice fab");
        let alice_tasks = alice_fab.spawn_handlers();

        let domain = AccessDomainId::from_bytes([0x61; 32]);
        let space = SpaceId::from_bytes([0x61; 32]);
        alice_fab
            .create_domain(DomainGenesisSpec {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("create domain");
        let _ = alice_fab
            .apply_domain_control(
                domain,
                DomainControlOp::SetDomainMeta {
                    label: Some("v2".into()),
                    app_tag: None,
                },
            )
            .await
            .expect("meta");
        assert!(
            alice_local
                .domain_all_phase_secrets(domain)
                .expect("secrets")
                .len()
                >= 2
        );

        let grant_id = InvitationId::from_bytes([0x71; 32]);
        let secret = CeremonySecret::from_bytes([0x72; 32]);
        let grant = JoinGrantSpec {
            grant_id,
            issuer: alice_dev.device_ref(),
            role: GrantableRole::Editor,
            include_history: false,
            audience: GrantAudience::Targeted(bob_user.user_id()),
            expires_at_unix_secs: Some(2_000_000_000),
        };
        let _ = alice_fab
            .apply_domain_control(
                domain,
                DomainControlOp::IssueJoinGrant {
                    grant: grant.clone(),
                },
            )
            .await
            .expect("issue grant");
        alice_fab
            .ceremonies
            .lock()
            .expect("lock")
            .issued_invitation_secrets
            .insert(
                grant_id,
                super::IssuedInvitationSecretEntry {
                    secret: secret.clone(),
                    expires_at_unix_secs: grant.expires_at_unix_secs.and_then(NonZeroU64::new),
                },
            );
        let invitation =
            DomainInvitationV1::sign(grant, domain, Some(space), secret, &alice_dev, alice_ep)
                .expect("sign invitation");
        let claimer_sig = InvitationWireReq::sign_claim(&bob_dev, &invitation, bob_ep);
        let req = InvitationWireReq {
            invitation,
            claimer_user_controls: bob_local
                .user_control_records(bob_user.user_id())
                .expect("uc"),
            claimer_device: bob_dev.device_ref(),
            claimer_endpoint: bob_ep,
            claimer_sig,
        };

        let stream = bob_local
            .raw_net()
            .open_raw_stream(
                alice_ep,
                AlpnId::try_from_bytes(INVITATION_ALPN).expect("alpn"),
            )
            .await
            .expect("open invite");
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .expect("send");
        let resp_bytes = stream.recv_frame().await.expect("recv").expect("frame");
        stream.close().await;
        match InvitationWireResp::from_canonical_bytes(&resp_bytes).expect("decode") {
            InvitationWireResp::Admitted { phase_secrets, .. } => {
                assert_eq!(
                    phase_secrets.len(),
                    1,
                    "include_history=false MUST return only the single admitted-head phase secret"
                );
            }
            other => panic!("expected Admitted, got {other:?}"),
        }

        for t in alice_tasks {
            t.abort();
        }
    }
}
