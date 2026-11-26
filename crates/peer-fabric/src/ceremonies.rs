//! L3 Ceremony protocols (`PAIRING_ALPN`, `INVITATION_ALPN`, `RECOVERY_ALPN`)
//! implemented purely over `node_substrate::hal::RawNetPort` (zero vendor imports).

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, AlpnId, DeviceId, DeviceIdentity, DeviceRef, DomainBootstrapBundle,
    DomainControlOp, DomainInvitationV1, EndpointId, GrantAudience, HpkePublicKey, INVITATION_ALPN,
    InvitationBundleV1, InvitationEntrypoint, InvitationId, InvitationWireReq, InvitationWireResp,
    JoinGrantSpec, KernelError, PAIRING_ALPN, PairingBundleV1, PairingCeremonyId, PairingOfferV1,
    PairingWireReq, PairingWireResp, RECOVERY_ALPN, RecoveryAssistBundleV1, RecoveryWireReq,
    RecoveryWireResp, Role, SpaceId, UserControlOp, UserControlRecordV1, UserControlState, UserId,
    UserIdentity, WireValue, open_pairing_bootstrap, seal_pairing_bootstrap,
};
use zeroize::Zeroizing;

use crate::engine::{FabricError, FabricNode};
use crate::facade::{
    ApproverPairingPhase, ApproverPairingSnapshot, EnrolleePairingPhase, EnrolleePairingSnapshot,
    FabricEvent, InvitationClaimPhase, PendingInvitationSnapshot,
};

#[derive(Clone, Debug)]
pub(crate) struct ApproverPairingEntry {
    pub ceremony: PairingCeremonyId,
    pub secret: [u8; 32],
    pub phase: ApproverPairingPhase,
    pub consumed: bool,
    pub delivering: bool,
    pub created_mono_ms: u64,
    pub seen_poll_nonces: BTreeSet<[u8; 32]>,
    pub candidate_user: Option<UserId>,
    pub candidate_device: Option<DeviceId>,
    pub candidate_hpke: Option<HpkePublicKey>,
    pub candidate_endpoint: Option<EndpointId>,
}

#[derive(Clone)]
pub(crate) struct EnrolleePairingEntry {
    pub ceremony: PairingCeremonyId,
    pub user: UserId,
    pub device: DeviceId,
    pub device_seed: Zeroizing<[u8; 32]>,
    pub approver_endpoint: EndpointId,
    pub secret: [u8; 32],
    pub phase: EnrolleePairingPhase,
}

#[derive(Clone, Debug)]
pub(crate) struct PendingInvitationEntry {
    pub invitation_id: InvitationId,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub hint_space_name: Option<String>,
    pub role: Role,
    pub include_history: bool,
    pub phase: InvitationClaimPhase,
    pub expires_at_unix_secs: Option<u64>,
    pub inviter: UserId,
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

#[derive(Clone, Copy, Debug)]
pub(crate) struct IssuedInvitationSecretEntry {
    pub secret: [u8; 32],
    pub expires_at_unix_secs: Option<u64>,
}

#[derive(Default)]
pub(crate) struct CeremonyRuntimeState {
    pub approver_pairings: BTreeMap<PairingCeremonyId, ApproverPairingEntry>,
    pub enrollee_pairing: Option<EnrolleePairingEntry>,
    pub pending_invitations: BTreeMap<InvitationId, PendingInvitationEntry>,
    pub issued_invitation_secrets: BTreeMap<InvitationId, IssuedInvitationSecretEntry>,
    /// Explicitly armed recovery-assist secrets (`secret -> expires_at_mono_ms`).
    /// Inbound `RECOVERY_ALPN` streams are rejected fail-closed unless a matching secret is active
    /// AND the caller recovers `local_user`.
    pub recovery_assist_secrets: BTreeMap<[u8; 32], u64>,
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
            let raw_secret = decoder.bounded_bytes(32).map_err(KernelError::from)?;
            let secret: [u8; 32] = raw_secret
                .try_into()
                .map_err(|_| KernelError::Decode(node_substrate::DecodeError::InvalidValue))?;
            let raw_exp = decoder.unsigned().map_err(KernelError::from)?;
            let expires_at_unix_secs = (raw_exp > 0).then_some(raw_exp);
            if expires_at_unix_secs.is_some_and(|exp| exp <= now_secs) {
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
            guard
                .issued_invitation_secrets
                .retain(|_, v| v.expires_at_unix_secs.is_none_or(|exp| exp > now_secs));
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
                .map(|(k, v)| (*k, *v))
                .collect()
        };
        let mut enc = node_substrate::Encoder::default();
        enc.array(2);
        node_substrate::SchemaVersion.encode(&mut enc);
        enc.array(entries.len() as u64);
        for (grant_id, entry) in entries {
            enc.array(3);
            grant_id.encode(&mut enc);
            enc.bytes(&entry.secret);
            enc.unsigned(entry.expires_at_unix_secs.unwrap_or(0));
        }
        self.node
            .put_sealed_local_kv(SEALED_INVITATION_SECRETS_KV_KEY, &enc.into_bytes())
            .await?;
        Ok(())
    }

    /// Collects all domain bootstrap bundles for `for_user` in topological order (root domains
    /// before managed child domains) AND all co-member `UserControlRecordV1` chains needed to
    /// replay those domains cleanly without `UnknownUser` or `MissingParentControlAnchor` (P1-1).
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
            if ctrls.is_empty() {
                continue;
            }
            included_domains.push(domain);
            let is_child = ctrls.first().is_some_and(|dc| {
                matches!(
                    &dc.op,
                    DomainControlOp::Genesis { spec, .. } if spec.parent_domain.is_some()
                )
            });
            if is_child {
                child_domains.push((ctrls, secrets));
            } else {
                root_domains.push((ctrls, secrets));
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
                for &u in dom.members.keys() {
                    seen_users.insert(u);
                }
                for snap in dom.members_by_control.values() {
                    for &u in snap.keys() {
                        seen_users.insert(u);
                    }
                }
            }
        }
        let domains = root_domains.into_iter().chain(child_domains).collect();
        Ok((user_controls, domains))
    }

    pub(crate) fn arm_recovery_assist_secret(&self) -> Result<[u8; 32], FabricError> {
        let mut secret = [0u8; 32];
        self.node.env().fill_random(&mut secret);
        let now = self.node.env().monotonic_ms();
        let expires = now.saturating_add(RECOVERY_ASSIST_TTL_MS);
        let mut guard = self
            .ceremonies
            .lock()
            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
        guard.recovery_assist_secrets.retain(|_, exp| *exp > now);
        while guard.recovery_assist_secrets.len() >= MAX_ACTIVE_RECOVERY_ASSISTS {
            if let Some(oldest_key) = guard
                .recovery_assist_secrets
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| *k)
            {
                guard.recovery_assist_secrets.remove(&oldest_key);
            } else {
                break;
            }
        }
        guard.recovery_assist_secrets.insert(secret, expires);
        Ok(secret)
    }

    pub(crate) async fn handle_inbound_pairing_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        let Some(frame) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Ok(());
        };
        let req = PairingWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        let now_mono = self.node.env().monotonic_ms();
        let mut deliver_ceremony: Option<PairingCeremonyId> = None;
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
                    let local_user = self.node.local_user_opt();
                    let mut guard = self
                        .ceremonies
                        .lock()
                        .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                    guard.approver_pairings.retain(|_, e| {
                        now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS
                    });
                    match guard.approver_pairings.get_mut(&ceremony) {
                        Some(entry) if ct_eq_32(&entry.secret, &secret) && !entry.consumed => {
                            let same_candidate = entry.candidate_device == Some(candidate_device)
                                && entry.candidate_hpke == Some(candidate_hpke);
                            match entry.phase {
                                ApproverPairingPhase::Offered
                                | ApproverPairingPhase::Challenged
                                    if entry.candidate_device.is_none() || same_candidate =>
                                {
                                    entry.candidate_user = local_user;
                                    entry.candidate_device = Some(candidate_device);
                                    entry.candidate_hpke = Some(candidate_hpke);
                                    entry.candidate_endpoint = Some(candidate_endpoint);
                                    entry.phase = ApproverPairingPhase::Verified;
                                    drop(guard);
                                    self.add_peer(candidate_endpoint);
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "watch channel may have no subscribers"
                                    )]
                                    let _ = self.events_tx.send(FabricEvent::PairingUpdated);
                                    PairingWireResp::Pending
                                }
                                ApproverPairingPhase::Verified if same_candidate => {
                                    PairingWireResp::Pending
                                }
                                _ => PairingWireResp::Rejected {
                                    reason: "pairing ceremony already bound or finalized".into(),
                                },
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
                    let poll_decision = {
                        let mut guard = self
                            .ceremonies
                            .lock()
                            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                        guard.approver_pairings.retain(|_, e| {
                            now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS
                        });
                        match guard.approver_pairings.get_mut(&ceremony) {
                            Some(e)
                                if ct_eq_32(&e.secret, &secret)
                                    && e.candidate_device == Some(candidate_device)
                                    && !e.consumed
                                    && !e.delivering =>
                            {
                                if e.seen_poll_nonces.contains(&poll_nonce)
                                    || e.seen_poll_nonces.len() >= MAX_SEEN_POLL_NONCES
                                {
                                    None
                                } else {
                                    e.seen_poll_nonces.insert(poll_nonce);
                                    match e.phase {
                                        ApproverPairingPhase::Approved => {
                                            if let Some(hpke) = e.candidate_hpke {
                                                // Mark in-flight delivering; finalize `consumed = true`
                                                // only after `send_frame` succeeds (prevents concurrent
                                                // double-delivery AND prevents bricking on transient drop).
                                                e.delivering = true;
                                                Some((ApproverPairingPhase::Approved, Some(hpke)))
                                            } else {
                                                None
                                            }
                                        }
                                        other => Some((other, None)),
                                    }
                                }
                            }
                            _ => None,
                        }
                    };
                    match poll_decision {
                        Some((ApproverPairingPhase::Approved, Some(cand_hpke))) => {
                            let user = self.node.local_device()?.user_id;
                            let (user_controls, domains) = self.collect_bootstrap_state(user)?;
                            let mut eph_seed = Zeroizing::new([0u8; 32]);
                            self.node.env().fill_random(&mut *eph_seed);
                            let sealed_bootstrap = match seal_pairing_bootstrap(
                                ceremony,
                                candidate_device,
                                &cand_hpke,
                                &user_controls,
                                &domains,
                                *eph_seed,
                            ) {
                                Ok(sealed) => {
                                    deliver_ceremony = Some(ceremony);
                                    sealed
                                }
                                Err(err) => {
                                    if let Ok(mut guard) = self.ceremonies.lock()
                                        && let Some(e) = guard.approver_pairings.get_mut(&ceremony)
                                    {
                                        e.delivering = false;
                                    }
                                    return Err(err.into());
                                }
                            };
                            PairingWireResp::Approved { sealed_bootstrap }
                        }
                        Some((ApproverPairingPhase::Rejected, _)) => PairingWireResp::Rejected {
                            reason: "pairing rejected by approver".into(),
                        },
                        Some(_) => PairingWireResp::Pending,
                        None => PairingWireResp::Rejected {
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
        if let Some(cid) = deliver_ceremony
            && let Ok(mut guard) = self.ceremonies.lock()
            && let Some(e) = guard.approver_pairings.get_mut(&cid)
        {
            e.delivering = false;
            if send_res.is_ok() {
                e.consumed = true;
            }
        }
        send_res?;
        inbound.stream.close().await;
        Ok(())
    }

    pub(crate) async fn handle_inbound_invitation_stream(
        &self,
        inbound: node_substrate::InboundRawStream,
    ) -> Result<(), FabricError> {
        let Some(frame) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
            return Ok(());
        };
        let req = InvitationWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        let resp = match self.process_inbound_invitation_claim(req).await {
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
        req: InvitationWireReq,
    ) -> Result<InvitationWireResp, FabricError> {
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
            .is_some_and(|s| ct_eq_32(&s.secret, &req.invitation.secret));
        if !secret_ok {
            return Err(FabricError::Unauthorized);
        }
        let on_chain_grant = self
            .node
            .domain_state(domain)?
            .and_then(|d| d.join_grants.get(&grant_id).cloned())
            .ok_or(FabricError::Unauthorized)?;
        if on_chain_grant.revoked {
            return Err(FabricError::Unauthorized);
        }
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        if on_chain_grant
            .spec
            .expires_at_unix_secs
            .is_some_and(|exp| now_secs > exp)
            || req
                .invitation
                .grant
                .expires_at_unix_secs
                .is_some_and(|exp| now_secs > exp)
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
            on_chain_grant.spec.include_history && req.invitation.grant.include_history;
        // Admit member via L1 DomainControlOp::AdmitByGrant!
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
            self.node
                .domain_phase_secret(domain, admitted_head)?
                .map(|sec| vec![(admitted_head, *sec.expose_secret())])
                .unwrap_or_default()
        };
        let member_user_controls = self.node.domain_member_user_controls(domain)?;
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
        let Some(frame) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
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
                g.recovery_assist_secrets.retain(|_, exp| *exp > now);
                let mut matched = false;
                for stored in g.recovery_assist_secrets.keys() {
                    matched |= ct_eq_32(stored, &assist_secret);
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

        let Some(prove_bytes) = inbound
            .stream
            .recv_frame()
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?
        else {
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
                                let mut matched_key: Option<[u8; 32]> = None;
                                for (&k, &exp) in &g.recovery_assist_secrets {
                                    if ct_eq_32(&k, &assist_secret) && exp > now_prove {
                                        matched_key = Some(k);
                                    }
                                }
                                if let Some(k) = matched_key {
                                    g.recovery_assist_secrets.remove(&k);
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
        let mut secret = [0u8; 32];
        self.node.env().fill_random(&mut ceremony_bytes);
        self.node.env().fill_random(&mut secret);
        let ceremony = PairingCeremonyId::from_bytes(ceremony_bytes);
        let ep = self.node.raw_net().local_endpoint_id();
        let offer = PairingOfferV1::sign(ceremony, secret, &dev, ep);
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
                    phase: ApproverPairingPhase::Offered,
                    consumed: false,
                    delivering: false,
                    created_mono_ms: now_mono,
                    seen_poll_nonces: BTreeSet::new(),
                    candidate_user: None,
                    candidate_device: None,
                    candidate_hpke: None,
                    candidate_endpoint: None,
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
        let net = self.node.raw_net();
        net.add_peer_addrs(bundle.offer.approver_endpoint, bundle.addrs.clone());
        let mut dev_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *dev_seed);
        let candidate = DeviceIdentity::from_seed(bundle.offer.user, *dev_seed);
        let local_ep = net.local_endpoint_id();

        let stream = net
            .open_raw_stream(
                bundle.offer.approver_endpoint,
                AlpnId::from_bytes(PAIRING_ALPN),
            )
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
            secret: bundle.offer.secret,
            candidate_device: candidate.device_id,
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
        let phase = match resp {
            PairingWireResp::Pending => EnrolleePairingPhase::ApproverVerified,
            PairingWireResp::Rejected { .. } => EnrolleePairingPhase::Rejected,
            PairingWireResp::Approved { sealed_bootstrap } => {
                let (user_controls, domains) =
                    open_pairing_bootstrap(bundle.offer.ceremony, &candidate, &sealed_bootstrap)?;
                self.node
                    .adopt_device_identity(bundle.offer.user, *dev_seed, user_controls, domains)
                    .await?;
                self.add_peer(bundle.offer.approver_endpoint);
                self.sync_all_domains_with_peer(bundle.offer.approver_endpoint)
                    .await;
                EnrolleePairingPhase::Enrolled
            }
        };
        let entry = EnrolleePairingEntry {
            ceremony: bundle.offer.ceremony,
            user: bundle.offer.user,
            device: candidate.device_id,
            device_seed: dev_seed,
            approver_endpoint: bundle.offer.approver_endpoint,
            secret: bundle.offer.secret,
            phase,
        };
        {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.enrollee_pairing = Some(entry.clone());
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::PairingUpdated);
        Ok(EnrolleePairingSnapshot {
            ceremony: entry.ceremony,
            phase: entry.phase,
            user: entry.user,
            device: entry.device,
        })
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
        if matches!(
            entry.phase,
            EnrolleePairingPhase::Initialized | EnrolleePairingPhase::ApproverVerified
        ) && let Ok(stream) = self
            .node
            .raw_net()
            .open_raw_stream(entry.approver_endpoint, AlpnId::from_bytes(PAIRING_ALPN))
            .await
        {
            let candidate = DeviceIdentity::from_seed(entry.user, *entry.device_seed);
            let mut poll_nonce = [0u8; 32];
            self.node.env().fill_random(&mut poll_nonce);
            let candidate_sig =
                PairingWireReq::sign_poll(&candidate, entry.ceremony, &entry.secret, &poll_nonce);
            let req = PairingWireReq::Poll {
                ceremony: entry.ceremony,
                secret: entry.secret,
                candidate_device: entry.device,
                poll_nonce,
                candidate_sig,
            };
            if stream
                .send_frame(Bytes::from(req.to_canonical_bytes()))
                .await
                .is_ok()
                && let Ok(Some(resp_bytes)) = stream.recv_frame().await
                && let Ok(resp) = PairingWireResp::from_canonical_bytes(&resp_bytes)
            {
                match resp {
                    PairingWireResp::Pending => {}
                    PairingWireResp::Rejected { .. } => {
                        entry.phase = EnrolleePairingPhase::Rejected;
                    }
                    PairingWireResp::Approved { sealed_bootstrap } => {
                        let (user_controls, domains) =
                            open_pairing_bootstrap(entry.ceremony, &candidate, &sealed_bootstrap)?;
                        self.node
                            .adopt_device_identity(
                                entry.user,
                                *entry.device_seed,
                                user_controls,
                                domains,
                            )
                            .await?;
                        self.add_peer(entry.approver_endpoint);
                        self.sync_all_domains_with_peer(entry.approver_endpoint)
                            .await;
                        entry.phase = EnrolleePairingPhase::Enrolled;
                    }
                }
                if let Ok(mut guard) = self.ceremonies.lock() {
                    guard.enrollee_pairing = Some(entry.clone());
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::PairingUpdated);
            }
            stream.close().await;
        }
        Ok(Some(EnrolleePairingSnapshot {
            ceremony: entry.ceremony,
            phase: entry.phase,
            user: entry.user,
            device: entry.device,
        }))
    }

    pub(crate) async fn approve_pairing_impl(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingSnapshot, FabricError> {
        let (cand_dev, cand_hpke, cand_ep) = {
            let guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            let entry = guard
                .approver_pairings
                .get(&ceremony)
                .ok_or(FabricError::Unauthorized)?;
            if entry.phase != ApproverPairingPhase::Verified || entry.consumed {
                return Err(FabricError::Unauthorized);
            }
            (
                entry.candidate_device.ok_or(FabricError::Unauthorized)?,
                entry.candidate_hpke.ok_or(FabricError::Unauthorized)?,
                entry.candidate_endpoint.ok_or(FabricError::Unauthorized)?,
            )
        };
        let _ = self
            .node
            .apply_local_user_control(UserControlOp::AuthorizeDevice {
                device: cand_dev,
                hpke_pubkey: cand_hpke,
            })
            .await?;
        let _ = self
            .node
            .apply_local_user_control(UserControlOp::SetDeviceEndpoint {
                device: cand_dev,
                endpoint: cand_ep,
            })
            .await?;
        self.add_peer(cand_ep);

        let snap = {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            let entry = guard
                .approver_pairings
                .get_mut(&ceremony)
                .ok_or(FabricError::Unauthorized)?;
            entry.phase = ApproverPairingPhase::Approved;
            ApproverPairingSnapshot {
                ceremony: entry.ceremony,
                phase: entry.phase,
                verified: true,
                candidate_user: entry.candidate_user,
                candidate_device: entry.candidate_device,
            }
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
        role: Role,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
        hint_space_name: Option<String>,
    ) -> Result<(InvitationId, InvitationBundleV1), FabricError> {
        let dev = self.node.local_device()?;
        let mut grant_bytes = [0u8; 32];
        let mut secret = [0u8; 32];
        self.node.env().fill_random(&mut grant_bytes);
        self.node.env().fill_random(&mut secret);
        let grant_id = InvitationId::from_bytes(grant_bytes);
        let grant = JoinGrantSpec {
            grant_id,
            issuer: dev.device_ref(),
            role,
            include_history: true,
            audience,
            expires_at_unix_secs,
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
        let invitation = DomainInvitationV1::sign(grant, domain, space, secret, &dev, ep);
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
        let mut dial_targets = Vec::new();
        for ep in &bundle.entrypoints {
            net.add_peer_addrs(ep.endpoint, ep.addrs.clone());
            dial_targets.push(ep.endpoint);
        }
        if dial_targets.is_empty() {
            dial_targets.push(bundle.invitation.issuer_endpoint);
        }
        let local_ep = net.local_endpoint_id();
        let claimer_sig = InvitationWireReq::sign_claim(&dev, &bundle.invitation, local_ep);
        let req = InvitationWireReq {
            invitation: bundle.invitation.clone(),
            claimer_user_controls: self.node.user_control_records(dev.user_id)?,
            claimer_device: dev.device_ref(),
            claimer_endpoint: local_ep,
            claimer_sig,
        };

        let mut phase = InvitationClaimPhase::PendingHost;
        for target in dial_targets {
            if let Ok(stream) = net
                .open_raw_stream(target, AlpnId::from_bytes(INVITATION_ALPN))
                .await
            {
                if stream
                    .send_frame(Bytes::from(req.to_canonical_bytes()))
                    .await
                    .is_ok()
                    && let Ok(Some(resp_bytes)) = stream.recv_frame().await
                    && let Ok(resp) = InvitationWireResp::from_canonical_bytes(&resp_bytes)
                {
                    match resp {
                        InvitationWireResp::Admitted {
                            member_user_controls,
                            domain_controls,
                            phase_secrets,
                        } => {
                            for uc in member_user_controls {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort intake of existing member user controls"
                                )]
                                let _ = self.node.apply_user_control(uc).await;
                            }
                            for dc in domain_controls {
                                let _ = self.node.apply_domain_control(dc).await?;
                            }
                            for (cid, raw) in phase_secrets {
                                self.node
                                    .register_phase_secret(
                                        bundle.invitation.domain,
                                        cid,
                                        node_substrate::PhaseSecret::from_bytes(raw),
                                    )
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

        let entry = PendingInvitationEntry {
            invitation_id: bundle.invitation.grant.grant_id,
            domain: bundle.invitation.domain,
            space: bundle.invitation.space,
            hint_space_name: bundle.hint_space_name,
            role: bundle.invitation.grant.role,
            include_history: bundle.invitation.grant.include_history,
            phase,
            expires_at_unix_secs: bundle.invitation.grant.expires_at_unix_secs,
            inviter: bundle.invitation.grant.issuer.user,
        };
        if phase != InvitationClaimPhase::Admitted {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard
                .pending_invitations
                .insert(entry.invitation_id, entry.clone());
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::InvitationUpdated);
        Ok(PendingInvitationSnapshot {
            invitation_id: entry.invitation_id,
            domain: entry.domain,
            space: entry.space,
            hint_space_name: entry.hint_space_name,
            role: entry.role,
            include_history: entry.include_history,
            phase: entry.phase,
            expires_at_unix_secs: entry.expires_at_unix_secs,
            inviter: entry.inviter,
        })
    }

    pub(crate) async fn recover_identity_from_peer_impl(
        &self,
        user_identity: &UserIdentity,
        assist: RecoveryAssistBundleV1,
    ) -> Result<DeviceRef, FabricError> {
        let net = self.node.raw_net();
        net.add_peer_addrs(assist.endpoint, assist.addrs.clone());
        let stream = net
            .open_raw_stream(assist.endpoint, AlpnId::from_bytes(RECOVERY_ALPN))
            .await
            .map_err(|e| FabricError::Transport(e.to_string()))?;

        let start = RecoveryWireReq::Start {
            user: user_identity.user_id,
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

        // P2-2: Cryptographically verify `existing_user_controls` belong strictly to `user_identity`
        // and form a valid signed UserControlState chain BEFORE choosing `next_seq` & signing with root key!
        if existing_user_controls.is_empty()
            || existing_user_controls
                .iter()
                .any(|uc| uc.user != user_identity.user_id)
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
        let new_dev = DeviceIdentity::from_seed(user_identity.user_id, *dev_seed);
        let next_seq = verified_uc_state.records.len() as u64;
        let c0 = UserControlRecordV1::sign(
            user_identity,
            next_seq,
            UserControlOp::AuthorizeDevice {
                device: new_dev.device_id,
                hpke_pubkey: new_dev.hpke_public_key(),
            },
        );
        let c1 = UserControlRecordV1::sign(
            user_identity,
            next_seq.saturating_add(1),
            UserControlOp::SetDeviceEndpoint {
                device: new_dev.device_id,
                endpoint: net.local_endpoint_id(),
            },
        );
        let c2 = UserControlRecordV1::sign(
            user_identity,
            next_seq.saturating_add(2),
            UserControlOp::SetManagementHost {
                device: new_dev.device_id,
            },
        );
        let root_signature = RecoveryWireReq::sign_challenge(user_identity, &nonce);
        let prove = RecoveryWireReq::Prove {
            user: user_identity.user_id,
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
            .adopt_device_identity(user_identity.user_id, *dev_seed, user_controls, domains)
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
    use std::sync::Arc;

    use bytes::Bytes;
    use node_substrate::hal::AlpnId;
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        AccessDomainId, DeviceIdentity, DomainControlOp, DomainInvitationV1, DomainVisibility,
        EndpointId, GrantAudience, INVITATION_ALPN, InvitationId, InvitationWireReq,
        InvitationWireResp, JoinGrantSpec, LocalNode, Role, SpaceId, UserControlOp,
        UserControlRecordV1, UserIdentity, WireValue,
    };

    use crate::engine::FabricNode;
    use crate::facade::{DomainGenesisSpec, FabricFacade};
    use crate::wire::{PeerCaps, StorageClass};

    #[tokio::test]
    async fn invitation_include_history_false_withholds_prior_phase_secrets() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(2001, 1_700_000_000_000));

        let alice_user = UserIdentity::from_seed([1; 32]);
        let alice_dev = DeviceIdentity::from_seed(alice_user.user_id, [11; 32]);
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
                    device: alice_dev.device_id,
                    hpke_pubkey: alice_dev.hpke_public_key(),
                },
            ))
            .await
            .expect("alice uc");

        let bob_user = UserIdentity::from_seed([2; 32]);
        let bob_dev = DeviceIdentity::from_seed(bob_user.user_id, [22; 32]);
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
                    device: bob_dev.device_id,
                    hpke_pubkey: bob_dev.hpke_public_key(),
                },
            ))
            .await
            .expect("bob uc");

        let caps = PeerCaps {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 256 * 1024,
            protocol_flags: 1,
        };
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
                initial_members: vec![(alice_user.user_id, Role::Owner)],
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
        let secret = [0x72; 32];
        let grant = JoinGrantSpec {
            grant_id,
            issuer: alice_dev.device_ref(),
            role: Role::Editor,
            include_history: false,
            audience: GrantAudience::Targeted(bob_user.user_id),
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
                    secret,
                    expires_at_unix_secs: grant.expires_at_unix_secs,
                },
            );
        let invitation =
            DomainInvitationV1::sign(grant, domain, Some(space), secret, &alice_dev, alice_ep);
        let claimer_sig = InvitationWireReq::sign_claim(&bob_dev, &invitation, bob_ep);
        let req = InvitationWireReq {
            invitation,
            claimer_user_controls: bob_local
                .user_control_records(bob_user.user_id)
                .expect("uc"),
            claimer_device: bob_dev.device_ref(),
            claimer_endpoint: bob_ep,
            claimer_sig,
        };

        let stream = bob_local
            .raw_net()
            .open_raw_stream(alice_ep, AlpnId::from_bytes(INVITATION_ALPN))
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
