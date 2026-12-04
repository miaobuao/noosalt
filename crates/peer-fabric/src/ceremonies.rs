//! Ceremony protocols (`Pairing`, `Invitation`, `Recovery`) dispatched on Stream #0 of
//! `SPACEKERNEL_ALPN` purely over `node_substrate::hal::RawNetPort` (zero vendor imports).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, ByteStream, CeremonySecret, ContentHash, DeviceEndpointBeaconV1, DeviceId,
    DeviceIdentity, DeviceRef, DomainBootstrapBundle, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainInvitationV1, DomainTopology, EndpointId, FabricKvOp,
    GrantAudience, GrantableRole, HpkePublicKey, InvitationBundleV1, InvitationEntrypoint,
    InvitationId, InvitationWireReq, InvitationWireResp, JoinGrantSpec, KernelError,
    PairingBundleV1, PairingCeremonyId, PairingOfferV1, PairingWireReq, PairingWireResp,
    PhaseSecret, RecoveryAssistBundleV1, RecoveryWireReq, RecoveryWireResp, SigningKeyPair,
    SpaceId, SymmetricKey, UserControlOp, UserControlRecordV1, UserControlState, UserId,
    UserIdentity, WireValue, open_pairing_bootstrap, seal_pairing_bootstrap,
};
use zeroize::Zeroizing;

use crate::drop::{
    BlindMailboxKeys, BlindPayloadV1, DropBucketId, DropCursorState, DropPutDecision,
    OfflineInviteAdmissionV1, OfflineInviteClaimV1, derive_invite_claim_mailbox_reader,
    derive_invite_claim_mailbox_writer, drop_cursor_kv_key,
};
use crate::engine::{FabricBucket, FabricError, FabricNode};
use crate::facade::{
    ApproverPairingSnapshot, ApproverPairingStateSnapshot, EnrolleePairingPhase,
    EnrolleePairingSnapshot, FabricEvent, InvitationClaimPhase, PendingInvitationSnapshot,
};

type BootstrapCollection = (
    Vec<UserControlRecordV1>,
    Vec<DeviceEndpointBeaconV1>,
    Vec<DomainBootstrapBundle>,
);
use crate::wire::{CeremonyKindV1, DropTtlMs};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PairingCandidate {
    pub user: UserId,
    pub device: DeviceId,
    pub hpke: HpkePublicKey,
    pub endpoint: EndpointId,
    pub beacon: DeviceEndpointBeaconV1,
}

impl PairingCandidate {
    pub const fn device_ref(&self) -> DeviceRef {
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
#[derive(Clone, Debug, Eq, PartialEq)]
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
        let state = match &self.state {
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
                    candidate: candidate.as_ref().map(PairingCandidate::device_ref),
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

pub(crate) type OfflineInviteAdmissionPage = (
    Vec<UserControlRecordV1>,
    Vec<DeviceEndpointBeaconV1>,
    Vec<DomainControlRecordV1>,
    BTreeMap<DomainControlId, PhaseSecret>,
);

#[derive(Clone)]
pub(crate) struct OfflinePendingInviteState {
    pub bundle: InvitationBundleV1,
    pub reply_write_seed: Zeroizing<[u8; 32]>,
    pub reply_read_seed: Zeroizing<[u8; 32]>,
    pub reply_secret: SymmetricKey,
    pub anchor_endpoints: Vec<EndpointId>,
    pub deposited_claim: bool,
    pub received_pages: BTreeMap<u16, OfflineInviteAdmissionPage>,
}

impl std::fmt::Debug for OfflinePendingInviteState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflinePendingInviteState")
            .field("grant_id", &self.bundle.invitation.grant.grant_id)
            .field("anchors", &self.anchor_endpoints.len())
            .field("deposited_claim", &self.deposited_claim)
            .finish()
    }
}

impl OfflinePendingInviteState {
    pub(crate) fn reply_mailbox_keys(&self) -> BlindMailboxKeys {
        BlindMailboxKeys::from_seeds(
            *self.reply_write_seed,
            *self.reply_read_seed,
            *self.reply_secret.expose_secret(),
        )
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PendingInvitationEntry {
    pub invitation_id: InvitationId,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub hint_space_name: Option<String>,
    pub role: GrantableRole,
    pub status: PendingInvitationStatus,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub inviter: UserId,
    pub offline: Option<OfflinePendingInviteState>,
}

impl PendingInvitationEntry {
    pub fn snapshot(&self) -> PendingInvitationSnapshot {
        PendingInvitationSnapshot {
            invitation_id: self.invitation_id,
            domain: self.domain,
            space: self.space,
            hint_space_name: self.hint_space_name.clone(),
            role: self.role,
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
const MAX_PERSISTED_PENDING_INVITATIONS: usize = 128;
const SEALED_INVITATION_SECRETS_KV_KEY: &[u8] = b"fabric/ceremonies/issued_invitation_secrets/v1";
const SEALED_PENDING_INVITATIONS_KV_KEY: &[u8] = b"fabric/ceremonies/pending_invitations/v1";
const MAX_INLINE_BOOTSTRAP_DOMAIN_CONTROLS: usize = 64;
const MAX_INLINE_BOOTSTRAP_PHASE_SECRETS: usize = 32;
const MAX_INLINE_BOOTSTRAP_TOTAL_CONTROLS: usize = 512;
const INVITATION_PAGE_ITEMS: usize = 256;
const MAX_INVITATION_PAGES: usize = 128;

fn is_public_relay_url(raw: &str) -> bool {
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        return !node_substrate::is_non_public_ip(ip);
    }
    true
}

/// Strips private/LAN/link-local/CGNAT/ULA IP addresses across ALL external ceremony exchange
/// exits (`pairing`, `invitation`, `recovery`). Loopback addresses are retained ONLY when no
/// public relay or globally routable direct address exists (e.g. local `--no-relay` loopback runs).
pub(crate) fn sanitize_ceremony_addrs(addrs: Vec<String>) -> Vec<String> {
    let mut public = Vec::new();
    let mut loopback_only = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            continue;
        }
        if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
            if sock.port() == 0 {
                continue;
            }
            if !node_substrate::is_non_public_ip(sock.ip()) {
                if !public.iter().any(|s| s == trimmed) {
                    public.push(trimmed.to_owned());
                }
            } else if sock.ip().is_loopback() && !loopback_only.iter().any(|s| s == trimmed) {
                loopback_only.push(trimmed.to_owned());
            }
        } else if is_public_relay_url(trimmed) && !public.iter().any(|s| s == trimmed) {
            public.push(trimmed.to_owned());
        }
    }
    if !public.is_empty() {
        public
    } else {
        loopback_only
    }
}

/// Constant-time 32-byte secret equality (avoids short-circuit timing leaks on ceremony secrets).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

#[derive(Clone)]
pub(crate) struct IssuedInvitationSecretEntry {
    pub secret: CeremonySecret,
    pub claim_read_seed: Option<Zeroizing<[u8; 32]>>,
    pub blind_anchors: Vec<EndpointId>,
    pub expires_at_unix_secs: Option<NonZeroU64>,
}

impl std::fmt::Debug for IssuedInvitationSecretEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedInvitationSecretEntry")
            .field("has_claim_read_seed", &self.claim_read_seed.is_some())
            .field("blind_anchors", &self.blind_anchors.len())
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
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
    /// Inbound recovery ceremony streams are rejected fail-closed unless a matching secret is active
    /// AND the caller recovers `local_user`.
    pub recovery_assist_secrets: Vec<ArmedRecoveryAssist>,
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
            decoder.array(5).map_err(KernelError::from)?;
            let grant_id = InvitationId::decode(&mut decoder).map_err(KernelError::from)?;
            let secret = CeremonySecret::decode(&mut decoder).map_err(KernelError::from)?;
            let claim_read_seed: Option<Zeroizing<[u8; 32]>> =
                if decoder.boolean().map_err(KernelError::from)? {
                    Some(Zeroizing::new(
                        decoder.fixed_bytes().map_err(KernelError::from)?,
                    ))
                } else {
                    None
                };
            let expires_at_unix_secs: Option<NonZeroU64> =
                if decoder.boolean().map_err(KernelError::from)? {
                    let raw_exp = decoder.unsigned().map_err(KernelError::from)?;
                    Some(NonZeroU64::new(raw_exp).ok_or(KernelError::Decode(
                        node_substrate::DecodeError::InvalidValue,
                    ))?)
                } else {
                    None
                };
            let na = decoder
                .bounded_array_len_max(16)
                .map_err(KernelError::from)?;
            let mut blind_anchors = Vec::with_capacity(na);
            for _ in 0..na {
                blind_anchors.push(EndpointId::decode(&mut decoder).map_err(KernelError::from)?);
            }
            if expires_at_unix_secs.is_some_and(|exp| exp.get() <= now_secs) {
                continue;
            }
            restored.insert(
                grant_id,
                IssuedInvitationSecretEntry {
                    secret,
                    claim_read_seed,
                    blind_anchors,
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
            enc.array(5);
            grant_id.encode(&mut enc);
            entry.secret.encode(&mut enc);
            if let Some(seed) = &entry.claim_read_seed {
                enc.boolean(true);
                enc.bytes(seed.as_slice());
            } else {
                enc.boolean(false);
            }
            if let Some(exp) = entry.expires_at_unix_secs {
                enc.boolean(true);
                enc.unsigned(exp.get());
            } else {
                enc.boolean(false);
            }
            enc.array(entry.blind_anchors.len() as u64);
            for ep in &entry.blind_anchors {
                ep.encode(&mut enc);
            }
        }
        self.node
            .put_sealed_local_kv(SEALED_INVITATION_SECRETS_KV_KEY, &enc.into_bytes())
            .await?;
        Ok(())
    }

    pub(crate) async fn hydrate_pending_invitations(&self) -> Result<(), FabricError> {
        let Some(raw) = self
            .node
            .get_sealed_local_kv(SEALED_PENDING_INVITATIONS_KV_KEY)
            .await?
        else {
            return Ok(());
        };
        let mut decoder = node_substrate::Decoder::new(&raw);
        decoder.array(2).map_err(KernelError::from)?;
        node_substrate::SchemaVersion::decode(&mut decoder).map_err(KernelError::from)?;
        let count = decoder
            .bounded_array_len_max(MAX_PERSISTED_PENDING_INVITATIONS)
            .map_err(KernelError::from)?;
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let mut restored = BTreeMap::new();
        for _ in 0..count {
            decoder.array(7).map_err(KernelError::from)?;
            let status_tag = decoder.unsigned().map_err(KernelError::from)?;
            let status = match status_tag {
                0 => PendingInvitationStatus::PendingHost,
                1 => PendingInvitationStatus::Rejected,
                _ => {
                    return Err(
                        KernelError::Decode(node_substrate::DecodeError::InvalidValue).into(),
                    );
                }
            };
            let bundle = InvitationBundleV1::decode(&mut decoder).map_err(KernelError::from)?;
            let reply_write_seed =
                Zeroizing::new(decoder.fixed_bytes().map_err(KernelError::from)?);
            let reply_read_seed = Zeroizing::new(decoder.fixed_bytes().map_err(KernelError::from)?);
            let reply_secret =
                SymmetricKey::from_bytes(decoder.fixed_bytes().map_err(KernelError::from)?);
            let na = decoder
                .bounded_array_len_max(16)
                .map_err(KernelError::from)?;
            let mut anchor_endpoints = Vec::with_capacity(na);
            for _ in 0..na {
                anchor_endpoints.push(EndpointId::decode(&mut decoder).map_err(KernelError::from)?);
            }
            let deposited_claim = decoder.boolean().map_err(KernelError::from)?;
            let expires_at_unix_secs = bundle
                .invitation
                .grant
                .expires_at_unix_secs
                .and_then(NonZeroU64::new);
            if expires_at_unix_secs.is_some_and(|exp| exp.get() <= now_secs) {
                continue;
            }
            let invitation_id = bundle.invitation.grant.grant_id;
            let entry = PendingInvitationEntry {
                invitation_id,
                domain: bundle.invitation.domain,
                space: bundle.invitation.space,
                hint_space_name: bundle.hint_space_name.clone(),
                role: bundle.invitation.grant.role,
                status,
                expires_at_unix_secs,
                inviter: bundle.invitation.grant.issuer.user,
                offline: Some(OfflinePendingInviteState {
                    bundle,
                    reply_write_seed,
                    reply_read_seed,
                    reply_secret,
                    anchor_endpoints,
                    deposited_claim,
                    received_pages: BTreeMap::new(),
                }),
            };
            restored.insert(invitation_id, entry);
        }
        decoder.finish().map_err(KernelError::from)?;
        let mut guard = self
            .ceremonies
            .lock()
            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
        for (k, v) in restored {
            guard.pending_invitations.entry(k).or_insert(v);
        }
        Ok(())
    }

    pub(crate) async fn persist_pending_invitations(&self) -> Result<(), FabricError> {
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let entries: Vec<PendingInvitationEntry> = {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.pending_invitations.retain(|_, v| {
                v.expires_at_unix_secs
                    .is_none_or(|exp| exp.get() > now_secs)
            });
            while guard.pending_invitations.len() > MAX_PERSISTED_PENDING_INVITATIONS {
                if let Some(first) = guard.pending_invitations.keys().next().copied() {
                    guard.pending_invitations.remove(&first);
                } else {
                    break;
                }
            }
            guard
                .pending_invitations
                .values()
                .filter(|v| v.offline.is_some())
                .cloned()
                .collect()
        };
        let mut enc = node_substrate::Encoder::default();
        enc.array(2);
        node_substrate::SchemaVersion.encode(&mut enc);
        enc.array(entries.len() as u64);
        for entry in entries {
            let Some(offline) = entry.offline else {
                continue;
            };
            enc.array(7);
            let status_tag = match entry.status {
                PendingInvitationStatus::PendingHost => 0u64,
                PendingInvitationStatus::Rejected => 1u64,
            };
            enc.unsigned(status_tag);
            offline.bundle.encode(&mut enc);
            enc.bytes(offline.reply_write_seed.as_slice());
            enc.bytes(offline.reply_read_seed.as_slice());
            enc.bytes(offline.reply_secret.expose_secret());
            enc.array(offline.anchor_endpoints.len() as u64);
            for ep in &offline.anchor_endpoints {
                ep.encode(&mut enc);
            }
            enc.boolean(offline.deposited_claim);
        }
        self.node
            .put_sealed_local_kv(SEALED_PENDING_INVITATIONS_KV_KEY, &enc.into_bytes())
            .await?;
        Ok(())
    }

    /// Returns all active issued invitation claim mailboxes (inviter side) with their target anchors.
    pub(crate) fn active_issued_invitation_claim_mailboxes(
        &self,
    ) -> Vec<(BlindMailboxKeys, Vec<EndpointId>)> {
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let Ok(guard) = self.ceremonies.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (&grant_id, entry) in &guard.issued_invitation_secrets {
            if entry
                .expires_at_unix_secs
                .is_some_and(|exp| exp.get() <= now_secs)
            {
                continue;
            }
            if let Some(seed) = &entry.claim_read_seed {
                let keys = derive_invite_claim_mailbox_reader(grant_id, &entry.secret, **seed);
                out.push((keys, entry.blind_anchors.clone()));
            }
        }
        out
    }

    /// Returns all pending offline invitation reply mailboxes (invitee side) with their target anchors.
    pub(crate) fn active_pending_invitation_reply_mailboxes(
        &self,
    ) -> Vec<(BlindMailboxKeys, Vec<EndpointId>)> {
        let now_secs = self.node.env().wall_clock_ms() / 1000;
        let Ok(guard) = self.ceremonies.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in guard.pending_invitations.values() {
            if entry.status != PendingInvitationStatus::PendingHost {
                continue;
            }
            if entry
                .expires_at_unix_secs
                .is_some_and(|exp| exp.get() <= now_secs)
            {
                continue;
            }
            if let Some(offline) = &entry.offline {
                out.push((
                    offline.reply_mailbox_keys(),
                    offline.anchor_endpoints.clone(),
                ));
            }
        }
        out
    }

    /// Retries depositing offline invite claims that have not yet been acknowledged by any anchor.
    pub(crate) async fn retry_pending_offline_invitation_claims(&self) {
        let Ok(dev) = self.node.local_device() else {
            return;
        };
        let local_ep = self.endpoint_id();
        let to_retry: Vec<(InvitationId, OfflinePendingInviteState)> = {
            let Ok(guard) = self.ceremonies.lock() else {
                return;
            };
            guard
                .pending_invitations
                .iter()
                .filter_map(|(&id, e)| {
                    if e.status == PendingInvitationStatus::PendingHost
                        && let Some(off) = &e.offline
                        && !off.deposited_claim
                    {
                        Some((id, off.clone()))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut any_deposited = false;
        for (grant_id, offline) in to_retry {
            let Some(claim_read_vk) = offline.bundle.invitation.claim_read_vk else {
                continue;
            };
            let Ok(claimer_user_controls) = self.node.user_control_records(dev.user_id()) else {
                continue;
            };
            let claimer_beacon = match self.node.device_endpoint_beacon(dev.device_ref()) {
                Ok(Some(b)) if b.endpoint == local_ep => b,
                _ => match DeviceEndpointBeaconV1::sign(&dev, local_ep, 0, Vec::new()) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
            };
            let claimer_sig =
                InvitationWireReq::sign_claim(&dev, &offline.bundle.invitation, local_ep);
            let req = InvitationWireReq {
                invitation: offline.bundle.invitation.clone(),
                claimer_user_controls,
                claimer_device: dev.device_ref(),
                claimer_endpoint: local_ep,
                claimer_beacon,
                claimer_sig,
            };
            let reply_keys = offline.reply_mailbox_keys();
            let offline_claim = OfflineInviteClaimV1 {
                claim: req,
                reply_write_seed: offline.reply_write_seed.clone(),
                reply_read_vk: reply_keys.read_vk,
                reply_secret: offline.reply_secret.clone(),
            };
            let claim_keys = derive_invite_claim_mailbox_writer(
                grant_id,
                &offline.bundle.invitation.secret,
                claim_read_vk,
            );
            let dedicated_only = self.is_dedicated_only();
            let mut targets = if dedicated_only {
                self.dedicated_blind_endpoints_snapshot()
            } else {
                let mut list = offline.anchor_endpoints.clone();
                for ep in self.blind_anchors_snapshot() {
                    if !list.contains(&ep) {
                        list.push(ep);
                    }
                }
                list
            };
            if targets.is_empty() && !dedicated_only {
                targets = self
                    .discover_blind_drop_custodians_async(
                        claim_keys.mailbox_id,
                        crate::drop::DHT_DEFAULT_REPLICATION_K,
                    )
                    .await;
            }
            let mut deposited = false;
            for ep in targets {
                if ep == local_ep {
                    continue;
                }
                if matches!(
                    self.drop_put_blind(
                        ep,
                        &claim_keys,
                        BlindPayloadV1::InviteClaim(Box::new(offline_claim.clone())),
                        DropTtlMs::default_ttl(),
                    )
                    .await,
                    Ok(DropPutDecision::Accepted { .. })
                ) {
                    deposited = true;
                }
            }
            if deposited {
                any_deposited = true;
                if let Ok(mut guard) = self.ceremonies.lock()
                    && let Some(entry) = guard.pending_invitations.get_mut(&grant_id)
                    && let Some(off) = entry.offline.as_mut()
                {
                    off.deposited_claim = true;
                }
            }
        }
        if any_deposited {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort persistence of deposited offline invitation claim state"
            )]
            let _ = self.persist_pending_invitations().await;
        }
    }

    /// Collects all domain bootstrap bundles for `for_user` in topological order (root domains
    /// before managed child domains) AND all co-member `UserControlRecordV1` chains needed to
    /// replay those domains cleanly without `UnknownUser` or `MissingParentControlAnchor`.
    fn collect_bootstrap_state(
        &self,
        for_user: UserId,
    ) -> Result<BootstrapCollection, FabricError> {
        let mut root_domains = Vec::new();
        let mut child_domains = Vec::new();
        let mut included_domains = Vec::new();
        let mut total_inline_controls = 0usize;
        let all_domains = self.node.list_domains()?;
        // Track parent domains that have active managed children so we keep parent anchors valid.
        let mut parents_with_children: BTreeSet<AccessDomainId> = BTreeSet::new();
        for &domain in &all_domains {
            if self.node.effective_role(domain, for_user)?.is_none() {
                continue;
            }
            if let Some(pid) = self
                .node
                .domain_state(domain)?
                .and_then(|d| d.genesis().parent_domain())
            {
                parents_with_children.insert(pid);
            }
        }
        for domain in all_domains {
            if self.node.effective_role(domain, for_user)?.is_none() {
                continue;
            }
            let ctrls = self.node.domain_control_records(domain)?;
            let secrets = self.node.domain_all_phase_secrets(domain)?;
            let is_child = ctrls.first().is_some_and(|dc| {
                matches!(
                    &dc.op,
                    DomainControlOp::Genesis { spec, .. }
                        if matches!(spec.topology, DomainTopology::ManagedChild { .. })
                )
            });
            let fits_inline = ctrls.len() <= MAX_INLINE_BOOTSTRAP_DOMAIN_CONTROLS
                && secrets.len() <= MAX_INLINE_BOOTSTRAP_PHASE_SECRETS
                && total_inline_controls.saturating_add(ctrls.len())
                    <= MAX_INLINE_BOOTSTRAP_TOTAL_CONTROLS;
            let (bundle_ctrls, bundle_secrets) = if fits_inline {
                total_inline_controls = total_inline_controls.saturating_add(ctrls.len());
                (ctrls, secrets)
            } else if !is_child && !parents_with_children.contains(&domain) {
                // Slim bootstrap anchor: emit only Genesis (+ genesis phase secret if known);
                // `sync_all_domains_with_peer` streams the remaining control history & phase
                // secrets via paginated `SyncControls` right after adoption.
                let Some(genesis) = ctrls.into_iter().next() else {
                    continue;
                };
                let gid = genesis.control_id();
                let mut slim_secrets = BTreeMap::new();
                if let Some(sec) = secrets.get(&gid) {
                    slim_secrets.insert(gid, sec.clone());
                }
                total_inline_controls = total_inline_controls.saturating_add(1);
                (vec![genesis], slim_secrets)
            } else {
                // Managed child or parent with active children: keep bounded inline set within
                // decode caps; SyncControls fills any remaining history after adoption.
                let capped_ctrls: Vec<_> = ctrls.into_iter().take(2048).collect();
                let capped_secrets: BTreeMap<_, _> = secrets.into_iter().take(512).collect();
                total_inline_controls = total_inline_controls.saturating_add(capped_ctrls.len());
                (capped_ctrls, capped_secrets)
            };
            let Ok(bundle) = DomainBootstrapBundle::new(bundle_ctrls, bundle_secrets) else {
                continue;
            };
            included_domains.push(domain);
            if is_child {
                child_domains.push(bundle);
            } else {
                root_domains.push(bundle);
            }
        }
        let mut user_controls = Vec::new();
        let mut seen_uc_hashes: BTreeSet<ContentHash> = BTreeSet::new();
        let mut included_users: BTreeSet<UserId> = BTreeSet::new();
        included_users.insert(for_user);
        for uc in self.node.user_control_records(for_user)? {
            if seen_uc_hashes.insert(uc.record_hash()) {
                included_users.insert(uc.user);
                user_controls.push(uc);
            }
        }
        for domain in included_domains {
            // Send ONLY essential control-chain UCRs (founder, owner, control signers, self);
            // passive co-members load lazily via paginated SyncControls.
            for uc in self
                .node
                .domain_essential_bootstrap_user_controls(domain, &[for_user])?
            {
                if seen_uc_hashes.insert(uc.record_hash()) {
                    included_users.insert(uc.user);
                    user_controls.push(uc);
                }
            }
        }
        let mut endpoint_beacons = self.node.endpoint_beacons_for_users(&included_users)?;
        endpoint_beacons.truncate(512);
        let domains = root_domains.into_iter().chain(child_domains).collect();
        Ok((user_controls, endpoint_beacons, domains))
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
        peer: EndpointId,
        stream: Box<dyn ByteStream>,
    ) -> Result<(), FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), crate::engine::PREAMBLE_TIMEOUT_MS)
            .await?
        else {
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
                candidate_beacon,
                candidate_sig,
            } => {
                if candidate_endpoint != peer {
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
                    if candidate_beacon.user != local_user
                        || candidate_beacon.device != candidate_device
                        || candidate_beacon.endpoint != candidate_endpoint
                        || candidate_beacon.verify().is_err()
                    {
                        PairingWireResp::Rejected {
                            reason: "invalid candidate endpoint beacon".into(),
                        }
                    } else {
                        let mut guard = self
                            .ceremonies
                            .lock()
                            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                        guard.approver_pairings.retain(|_, e| {
                            now_mono.saturating_sub(e.created_mono_ms) < PAIRING_OFFER_TTL_MS
                        });
                        match guard.approver_pairings.get_mut(&ceremony) {
                            Some(entry)
                                if ct_eq_32(
                                    entry.secret.expose_secret(),
                                    secret.expose_secret(),
                                ) =>
                            {
                                match &entry.state {
                                    ApproverPairingState::Offered => {
                                        entry.state = ApproverPairingState::Verified {
                                            candidate: PairingCandidate {
                                                user: local_user,
                                                device: candidate_device,
                                                hpke: candidate_hpke,
                                                endpoint: candidate_endpoint,
                                                beacon: *candidate_beacon,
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
                            let (user_controls, endpoint_beacons, domains) =
                                self.collect_bootstrap_state(user)?;
                            let mut eph_seed = Zeroizing::new([0u8; 32]);
                            self.node.env().fill_random(&mut *eph_seed);
                            let sealed_bootstrap = seal_pairing_bootstrap(
                                ceremony,
                                candidate_device,
                                &cand_hpke,
                                &user_controls,
                                &endpoint_beacons,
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
        let send_res = self
            .send_frame_timed(stream.as_ref(), Bytes::from(resp.to_canonical_bytes()))
            .await;
        if send_res.is_ok()
            && let Some(guard) = delivery_guard.as_mut()
        {
            guard.mark_consumed();
        }
        drop(delivery_guard);
        send_res?;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    pub(crate) async fn handle_inbound_invitation_stream(
        &self,
        peer: EndpointId,
        stream: Box<dyn ByteStream>,
    ) -> Result<(), FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), crate::engine::PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            return Ok(());
        };
        let req = InvitationWireReq::from_canonical_bytes(&frame).map_err(KernelError::from)?;
        match Box::pin(self.process_inbound_invitation_claim(peer, req)).await {
            Ok((all_ucs, all_beacons, all_dcs, all_secrets)) => {
                let secrets_vec: Vec<_> = all_secrets.into_iter().collect();
                let mut u_off = 0usize;
                let mut b_off = 0usize;
                let mut d_off = 0usize;
                let mut s_off = 0usize;
                loop {
                    let u_end = u_off
                        .saturating_add(INVITATION_PAGE_ITEMS)
                        .min(all_ucs.len());
                    let b_end = b_off
                        .saturating_add(INVITATION_PAGE_ITEMS)
                        .min(all_beacons.len());
                    let d_end = d_off
                        .saturating_add(INVITATION_PAGE_ITEMS)
                        .min(all_dcs.len());
                    let s_end = s_off
                        .saturating_add(INVITATION_PAGE_ITEMS)
                        .min(secrets_vec.len());
                    let has_more = u_end < all_ucs.len()
                        || b_end < all_beacons.len()
                        || d_end < all_dcs.len()
                        || s_end < secrets_vec.len();
                    let page_secrets: BTreeMap<_, _> = secrets_vec[s_off..s_end]
                        .iter()
                        .map(|(cid, sec)| (*cid, sec.clone()))
                        .collect();
                    let resp = InvitationWireResp::Admitted {
                        member_user_controls: all_ucs[u_off..u_end].to_vec(),
                        member_endpoint_beacons: all_beacons[b_off..b_end].to_vec(),
                        domain_controls: all_dcs[d_off..d_end].to_vec(),
                        phase_secrets: page_secrets,
                        has_more,
                    };
                    self.send_frame_timed(stream.as_ref(), Bytes::from(resp.to_canonical_bytes()))
                        .await?;
                    u_off = u_end;
                    b_off = b_end;
                    d_off = d_end;
                    s_off = s_end;
                    if !has_more {
                        break;
                    }
                }
            }
            Err(err) => {
                let resp = InvitationWireResp::Rejected {
                    reason: err.to_string(),
                };
                self.send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(resp.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await?;
            }
        }
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    async fn process_inbound_invitation_claim(
        &self,
        transport_peer: EndpointId,
        req: InvitationWireReq,
    ) -> Result<
        (
            Vec<UserControlRecordV1>,
            Vec<DeviceEndpointBeaconV1>,
            Vec<node_substrate::DomainControlRecordV1>,
            BTreeMap<node_substrate::DomainControlId, node_substrate::PhaseSecret>,
        ),
        FabricError,
    > {
        if req.claimer_endpoint != transport_peer {
            return Err(FabricError::Unauthorized);
        }
        Box::pin(self.admit_verified_invitation_claim(req)).await
    }

    async fn admit_verified_invitation_claim(
        &self,
        req: InvitationWireReq,
    ) -> Result<
        (
            Vec<UserControlRecordV1>,
            Vec<DeviceEndpointBeaconV1>,
            Vec<node_substrate::DomainControlRecordV1>,
            BTreeMap<node_substrate::DomainControlId, node_substrate::PhaseSecret>,
        ),
        FabricError,
    > {
        req.invitation.verify()?;
        // Cryptographically authenticate the claimer device over the invitation & endpoint
        // BEFORE accepting any user controls or admitting the claimer.
        req.verify_claim()?;
        if req.claimer_beacon.user != req.claimer_device.user
            || req.claimer_beacon.device != req.claimer_device.device
            || req.claimer_beacon.endpoint != req.claimer_endpoint
            || req.claimer_beacon.verify().is_err()
        {
            return Err(FabricError::Unauthorized);
        }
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
        // Serialize grant quota validation + admission + secret eviction on the per-domain
        // control gate so concurrent inbound invitation claims on multi-threaded runtimes cannot
        // race `max_uses` (TOCTOU double-admission) or block unrelated Spaces!
        let control_gate = self.domain_control_gate(domain)?;
        let _control_guard = control_gate.write().await;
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
        let mut retired_candidates = Vec::new();
        for uc in req.claimer_user_controls {
            if uc.user != req.claimer_device.user {
                return Err(FabricError::Unauthorized);
            }
            if let UserControlOp::RetireDevice { device } = uc.op {
                retired_candidates.push(DeviceRef {
                    user: uc.user,
                    device,
                });
            }
            self.node.apply_user_control(uc).await?;
        }
        for retired in retired_candidates {
            if !self.node.is_device_active(retired)? {
                self.enforce_retired_device_teardown(retired).await;
            }
        }
        if !self.node.is_device_active(req.claimer_device)? {
            return Err(FabricError::Unauthorized);
        }
        let _ = self
            .node
            .apply_device_endpoint_beacon(req.claimer_beacon)
            .await?;
        // Admit member via DomainControlOp::AdmitByGrant!
        let _admitted_head = self
            .apply_domain_control_unlocked(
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
        let phase_secrets = self.node.domain_all_phase_secrets(domain)?;
        // Send ONLY essential bootstrap UserControl chains required to cryptographically verify
        // `domain_controls` (founder + owner + control authors + claimer), avoiding 10k-member
        // invitation frame blowup; passive co-members load lazily via paginated SyncControls.
        let member_user_controls = self
            .node
            .domain_essential_bootstrap_user_controls(domain, &[req.claimer_device.user])?;
        let beacon_users: BTreeSet<UserId> = member_user_controls
            .iter()
            .map(|uc| uc.user)
            .chain(std::iter::once(req.claimer_device.user))
            .collect();
        let member_endpoint_beacons = self.node.endpoint_beacons_for_users(&beacon_users)?;
        Ok((
            member_user_controls,
            member_endpoint_beacons,
            domain_controls,
            phase_secrets,
        ))
    }

    pub(crate) async fn handle_inbound_recovery_stream(
        &self,
        _peer: EndpointId,
        stream: Box<dyn ByteStream>,
    ) -> Result<(), FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), crate::engine::PREAMBLE_TIMEOUT_MS)
            .await?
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
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(rej.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            self.drain_before_conn_close(stream.as_ref()).await;
            stream.close().await;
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
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(rej.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            self.drain_before_conn_close(stream.as_ref()).await;
            stream.close().await;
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
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(rej.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            self.drain_before_conn_close(stream.as_ref()).await;
            stream.close().await;
            return Ok(());
        }
        let mut nonce = [0u8; 32];
        self.node.env().fill_random(&mut nonce);
        let ch = RecoveryWireResp::Challenge {
            nonce,
            existing_user_controls: existing,
        };
        self.send_frame_timed(stream.as_ref(), Bytes::from(ch.to_canonical_bytes()))
            .await?;

        let Some(prove_bytes) = self.recv_frame_timed(stream.as_ref()).await? else {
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
                new_beacon,
            } if prove_user == user && echoed == nonce => {
                match RecoveryWireReq::verify_challenge(user, &nonce, &root_signature) {
                    Ok(()) => {
                        if new_controls.iter().any(|uc| uc.user != user) {
                            RecoveryWireResp::Rejected {
                                reason: "recovery controls must belong strictly to target user"
                                    .into(),
                            }
                        } else if new_beacon.user != user || new_beacon.verify().is_err() {
                            RecoveryWireResp::Rejected {
                                reason: "invalid recovery device endpoint beacon".into(),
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
                                let mut retired_candidates = Vec::new();
                                for uc in new_controls {
                                    if let UserControlOp::RetireDevice { device } = uc.op {
                                        retired_candidates.push(DeviceRef {
                                            user: uc.user,
                                            device,
                                        });
                                    }
                                    if let Err(e) = self.node.apply_user_control(uc).await {
                                        apply_err = Some(e);
                                        break;
                                    }
                                }
                                if apply_err.is_none()
                                    && let Err(e) =
                                        self.node.apply_device_endpoint_beacon(*new_beacon).await
                                {
                                    apply_err = Some(e);
                                }
                                for retired in retired_candidates {
                                    if !self.node.is_device_active(retired).unwrap_or(false) {
                                        self.enforce_retired_device_teardown(retired).await;
                                    }
                                }
                                if let Some(err) = apply_err {
                                    RecoveryWireResp::Rejected {
                                        reason: err.to_string(),
                                    }
                                } else {
                                    let (user_controls, endpoint_beacons, domains) =
                                        self.collect_bootstrap_state(user)?;
                                    RecoveryWireResp::Recovered {
                                        user_controls,
                                        endpoint_beacons,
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
        self.send_frame_timed(stream.as_ref(), Bytes::from(resp.to_canonical_bytes()))
            .await?;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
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
        self.node
            .raw_net()
            .wait_local_addrs_ready(std::time::Duration::from_secs(5))
            .await;
        let offer = PairingOfferV1::sign(ceremony, secret.clone(), &dev, ep);
        let addrs = sanitize_ceremony_addrs(self.node.raw_net().local_addrs());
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

        let (conn, stream) = self
            .open_ceremony_stream(bundle.offer.approver_endpoint, CeremonyKindV1::Pairing)
            .await?;
        let candidate_beacon = DeviceEndpointBeaconV1::sign(&candidate, local_ep, 0, Vec::new())?;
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
            candidate_beacon: Box::new(candidate_beacon),
            candidate_sig,
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(FabricError::Transport("pairing stream closed early".into()));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        conn.close().await;
        let resp = PairingWireResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        let state = match resp {
            PairingWireResp::Pending => EnrolleePairingState::PendingApproval {
                device_seed: dev_seed,
                approver_endpoint: bundle.offer.approver_endpoint,
                secret: bundle.offer.secret,
            },
            PairingWireResp::Rejected { .. } => EnrolleePairingState::Rejected,
            PairingWireResp::Approved { sealed_bootstrap } => {
                let (user_controls, endpoint_beacons, domains) =
                    open_pairing_bootstrap(bundle.offer.ceremony, &candidate, &sealed_bootstrap)?;
                self.node
                    .adopt_device_identity(target_user, *dev_seed, user_controls, domains)
                    .await?;
                let _ = self
                    .node
                    .apply_device_endpoint_beacons_batch(endpoint_beacons)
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
            && let Ok((conn, stream)) = self
                .open_ceremony_stream(*approver_endpoint, CeremonyKindV1::Pairing)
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
            let resp_opt = if self
                .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
                .await
                .is_ok()
                && let Ok(Some(resp_bytes)) = self.recv_frame_timed(stream.as_ref()).await
            {
                PairingWireResp::from_canonical_bytes(&resp_bytes).ok()
            } else {
                None
            };
            // Close the one-shot ceremony connection immediately so the approver's drain
            // completes right away and no extra QUIC connection lingers during domain sync.
            stream.close().await;
            conn.close().await;
            if let Some(resp) = resp_opt {
                let mut changed = false;
                match resp {
                    PairingWireResp::Pending => {}
                    PairingWireResp::Rejected { .. } => {
                        entry.state = EnrolleePairingState::Rejected;
                        changed = true;
                    }
                    PairingWireResp::Approved { sealed_bootstrap } => {
                        let (user_controls, endpoint_beacons, domains) =
                            open_pairing_bootstrap(entry.ceremony, &candidate, &sealed_bootstrap)?;
                        self.node
                            .adopt_device_identity(entry.user, *seed_copy, user_controls, domains)
                            .await?;
                        let _ = self
                            .node
                            .apply_device_endpoint_beacons_batch(endpoint_beacons)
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
            match &entry.state {
                ApproverPairingState::Verified { candidate } => {
                    let cand = candidate.clone();
                    entry.state = ApproverPairingState::Approving {
                        candidate: cand.clone(),
                    };
                    cand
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
            .apply_device_endpoint_beacon(candidate.beacon.clone())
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
            let ApproverPairingState::Approving { candidate } = &entry.state else {
                return Err(FabricError::Unauthorized);
            };
            entry.state = ApproverPairingState::Approved {
                candidate: candidate.clone(),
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
            audience,
            expires_at_unix_secs: expires_at_unix_secs.map(NonZeroU64::get),
        };
        use crate::facade::FabricDataPlane;
        let _ = self
            .apply_domain_control(
                domain,
                DomainControlOp::IssueJoinGrant {
                    grant: grant.clone(),
                },
            )
            .await?;
        let ep = self.node.raw_net().local_endpoint_id();
        self.node
            .raw_net()
            .wait_local_addrs_ready(std::time::Duration::from_secs(5))
            .await;
        let addrs = sanitize_ceremony_addrs(self.node.raw_net().local_addrs());
        let mut claim_read_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *claim_read_seed);
        let claim_read_vk = SigningKeyPair::from_seed(*claim_read_seed).verifying_key();
        let claim_mailbox_keys =
            derive_invite_claim_mailbox_reader(grant_id, &secret, *claim_read_seed);
        let anchor_eps = self
            .discover_blind_drop_custodians_async(
                claim_mailbox_keys.mailbox_id,
                crate::drop::DHT_DEFAULT_REPLICATION_K,
            )
            .await;
        let blind_anchors: Vec<InvitationEntrypoint> = anchor_eps
            .iter()
            .copied()
            .map(|endpoint| InvitationEntrypoint {
                endpoint,
                addrs: self.dht_contact_addrs(endpoint),
            })
            .collect();
        let invitation = DomainInvitationV1::sign_with_claim_read_vk(
            grant,
            domain,
            space,
            secret.clone(),
            &dev,
            ep,
            Some(claim_read_vk),
        )?;
        {
            let mut guard = self
                .ceremonies
                .lock()
                .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
            guard.issued_invitation_secrets.insert(
                grant_id,
                IssuedInvitationSecretEntry {
                    secret,
                    claim_read_seed: Some(claim_read_seed),
                    blind_anchors: anchor_eps,
                    expires_at_unix_secs,
                },
            );
        }
        self.persist_issued_invitation_secrets().await?;
        if let Some(fabric) = self.weak_self().upgrade() {
            drop(n0_future::task::spawn(async move {
                fabric.reconcile_drop_subscriptions().await;
            }));
        }
        let bundle = InvitationBundleV1 {
            invitation,
            entrypoints: vec![InvitationEntrypoint {
                endpoint: ep,
                addrs,
            }],
            hint_space_name,
            blind_anchors,
        };
        Ok((grant_id, bundle))
    }

    async fn apply_admitted_invitation_payload(
        &self,
        bundle: &InvitationBundleV1,
        member_user_controls: Vec<UserControlRecordV1>,
        member_endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
    ) -> Result<bool, FabricError> {
        let dev = self.node.local_device()?;
        if domain_controls.is_empty()
            || domain_controls
                .iter()
                .any(|dc| dc.domain != bundle.invitation.domain)
        {
            return Ok(false);
        }
        let Ok(certified_prefix_ids) = self.node.preview_invitation_admission(
            bundle.invitation.domain,
            &bundle.invitation.grant,
            dev.user_id(),
            &member_user_controls,
            &domain_controls,
        ) else {
            return Ok(false);
        };
        let mut retired_candidates = Vec::new();
        for uc in member_user_controls {
            if let UserControlOp::RetireDevice { device } = uc.op {
                retired_candidates.push(DeviceRef {
                    user: uc.user,
                    device,
                });
            }
            match self.node.apply_user_control(uc).await {
                Ok(_) | Err(node_substrate::NodeError::Kernel(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        for retired in retired_candidates {
            if !self.node.is_device_active(retired)? {
                self.enforce_retired_device_teardown(retired).await;
            }
        }
        if !member_endpoint_beacons.is_empty() {
            let _ = self
                .node
                .apply_device_endpoint_beacons_batch(member_endpoint_beacons)
                .await?;
        }
        let mut last_head = None;
        for dc in domain_controls {
            let replay = certified_prefix_ids.contains(&dc.control_id());
            let head = self
                .node
                .apply_domain_control_with_fabric_ops_mode(dc, Vec::new(), replay)
                .await?;
            last_head = Some(head);
        }
        if self
            .node
            .effective_role(bundle.invitation.domain, dev.user_id())?
            .is_none()
        {
            return Ok(false);
        }
        for (cid, sec) in phase_secrets {
            self.node
                .register_phase_secret(bundle.invitation.domain, cid, sec)
                .await?;
        }
        self.add_peer(bundle.invitation.issuer_endpoint);
        let drop_mode = if self.has_blind_drop_targets() {
            crate::hot_cold::DropReconcileMode::SpawnOnChange
        } else {
            crate::hot_cold::DropReconcileMode::None
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort hot-domain promotion after space admission"
        )]
        let _ = self
            .record_domain_activity_and_reconcile(bundle.invitation.domain, drop_mode)
            .await;
        if let Some(head) = last_head {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::DomainControlUpdated {
                domain: bundle.invitation.domain,
                head,
            });
        }
        Ok(true)
    }

    pub(crate) async fn handle_inbound_offline_invite_claim(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        offline_claim: OfflineInviteClaimV1,
    ) -> Result<(), FabricError> {
        {
            let _recv_gate = self.drop_recv_gate.lock().await;
            let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
            if prev.boot_epoch() == Some(custodian_boot_epoch) && seq.get() <= prev.last_seq() {
                return Ok(());
            }
        }

        let grant_id = offline_claim.claim.invitation.grant.grant_id;
        let reply_keys = BlindMailboxKeys::write_only(
            *offline_claim.reply_write_seed,
            offline_claim.reply_read_vk,
            *offline_claim.reply_secret.expose_secret(),
        );
        let reply_anchors: Vec<EndpointId> = if self.is_dedicated_only() {
            let dedicated = self.dedicated_blind_endpoints_snapshot();
            let mut list = Vec::with_capacity(dedicated.len());
            if dedicated.contains(&custodian) {
                list.push(custodian);
            }
            for ep in dedicated {
                if !list.contains(&ep) {
                    list.push(ep);
                }
            }
            list
        } else {
            let mut list = vec![custodian];
            if let Ok(guard) = self.ceremonies.lock()
                && let Some(entry) = guard.issued_invitation_secrets.get(&grant_id)
            {
                for &ep in &entry.blind_anchors {
                    if !list.contains(&ep) {
                        list.push(ep);
                    }
                }
            }
            list
        };

        let reply_pages: Vec<OfflineInviteAdmissionV1> =
            match Box::pin(self.admit_verified_invitation_claim(offline_claim.claim)).await {
                Ok((all_ucs, all_beacons, all_dcs, all_secrets)) => {
                    // Persist updated secret map in case single-use / max_uses grant was evicted.
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort persistence after offline grant admission"
                    )]
                    let _ = self.persist_issued_invitation_secrets().await;
                    let secrets_vec: Vec<_> = all_secrets.into_iter().collect();
                    let mut chunks = Vec::new();
                    let mut u_off = 0usize;
                    let mut b_off = 0usize;
                    let mut d_off = 0usize;
                    let mut s_off = 0usize;
                    loop {
                        let u_end = u_off
                            .saturating_add(INVITATION_PAGE_ITEMS)
                            .min(all_ucs.len());
                        let b_end = b_off
                            .saturating_add(INVITATION_PAGE_ITEMS)
                            .min(all_beacons.len());
                        let d_end = d_off
                            .saturating_add(INVITATION_PAGE_ITEMS)
                            .min(all_dcs.len());
                        let s_end = s_off
                            .saturating_add(INVITATION_PAGE_ITEMS)
                            .min(secrets_vec.len());
                        let page_secrets: BTreeMap<_, _> = secrets_vec[s_off..s_end]
                            .iter()
                            .map(|(cid, sec)| (*cid, sec.clone()))
                            .collect();
                        chunks.push((
                            all_ucs[u_off..u_end].to_vec(),
                            all_beacons[b_off..b_end].to_vec(),
                            all_dcs[d_off..d_end].to_vec(),
                            page_secrets,
                        ));
                        u_off = u_end;
                        b_off = b_end;
                        d_off = d_end;
                        s_off = s_end;
                        if u_off >= all_ucs.len()
                            && b_off >= all_beacons.len()
                            && d_off >= all_dcs.len()
                            && s_off >= secrets_vec.len()
                        {
                            break;
                        }
                    }
                    let total_pages = u16::try_from(chunks.len())
                        .unwrap_or(crate::drop::MAX_OFFLINE_INVITE_PAGES);
                    chunks
                        .into_iter()
                        .enumerate()
                        .take(usize::from(total_pages))
                        .map(|(idx, (ucs, beacons, dcs, secs))| {
                            OfflineInviteAdmissionV1::AdmittedPage {
                                invitation_id: grant_id,
                                page_index: u16::try_from(idx).unwrap_or(u16::MAX),
                                total_pages,
                                member_user_controls: ucs,
                                member_endpoint_beacons: beacons,
                                domain_controls: dcs,
                                phase_secrets: secs,
                            }
                        })
                        .collect()
                }
                Err(err) => vec![OfflineInviteAdmissionV1::Rejected {
                    invitation_id: grant_id,
                    reason: err.to_string(),
                }],
            };

        for page in reply_pages {
            for &anchor in &reply_anchors {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort deposit of offline invitation admission reply"
                )]
                let _ = self
                    .drop_put_blind(
                        anchor,
                        &reply_keys,
                        BlindPayloadV1::InviteAdmission(Box::new(page.clone())),
                        DropTtlMs::default_ttl(),
                    )
                    .await;
            }
        }

        let _recv_gate = self.drop_recv_gate.lock().await;
        let next_cursor = DropCursorState::Anchored {
            custodian_boot_epoch,
            last_seq: seq.get(),
        };
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Put {
                bucket: FabricBucket::DropCursors as u8,
                key: drop_cursor_kv_key(custodian, bucket),
                value: Bytes::from(next_cursor.to_canonical_bytes()),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.cursors.insert((custodian, bucket), next_cursor);
        }
        Ok(())
    }

    pub(crate) async fn handle_inbound_offline_invite_admission(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        admission: OfflineInviteAdmissionV1,
    ) -> Result<(), FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;
        let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
        if prev.boot_epoch() == Some(custodian_boot_epoch) && seq.get() <= prev.last_seq() {
            return Ok(());
        }

        let mut should_reconcile_subs = false;
        let mut persist_pending = false;
        let mut emit_updated = false;
        let mut advance_cursor = true;

        match admission {
            OfflineInviteAdmissionV1::Rejected { invitation_id, .. } => {
                if let Ok(mut guard) = self.ceremonies.lock()
                    && let Some(entry) = guard.pending_invitations.get_mut(&invitation_id)
                    && entry
                        .offline
                        .as_ref()
                        .is_some_and(|off| off.reply_mailbox_keys().mailbox_id == bucket)
                {
                    entry.status = PendingInvitationStatus::Rejected;
                    persist_pending = true;
                    emit_updated = true;
                }
            }
            OfflineInviteAdmissionV1::AdmittedPage {
                invitation_id,
                page_index,
                total_pages,
                member_user_controls,
                member_endpoint_beacons,
                domain_controls,
                phase_secrets,
            } => {
                if total_pages == 0
                    || total_pages > crate::drop::MAX_OFFLINE_INVITE_PAGES
                    || page_index >= total_pages
                {
                    // Invalid pagination envelope: advance cursor (anti-poison-pill) and ignore.
                } else {
                    let (maybe_complete, pending_more_pages) = {
                        let mut guard = self
                            .ceremonies
                            .lock()
                            .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                        if let Some(entry) = guard.pending_invitations.get_mut(&invitation_id)
                            && let Some(off) = entry.offline.as_mut()
                            && off.reply_mailbox_keys().mailbox_id == bucket
                        {
                            off.received_pages.insert(
                                page_index,
                                (
                                    member_user_controls,
                                    member_endpoint_beacons,
                                    domain_controls,
                                    phase_secrets,
                                ),
                            );
                            if off.received_pages.len() == usize::from(total_pages)
                                && (0..total_pages).all(|idx| off.received_pages.contains_key(&idx))
                            {
                                let bundle = off.bundle.clone();
                                let mut all_ucs = Vec::new();
                                let mut all_beacons = Vec::new();
                                let mut all_dcs = Vec::new();
                                let mut all_secs = BTreeMap::new();
                                for idx in 0..total_pages {
                                    if let Some((ucs, beacons, dcs, secs)) =
                                        off.received_pages.remove(&idx)
                                    {
                                        all_ucs.extend(ucs);
                                        all_beacons.extend(beacons);
                                        all_dcs.extend(dcs);
                                        all_secs.extend(secs);
                                    }
                                }
                                (
                                    Some((bundle, all_ucs, all_beacons, all_dcs, all_secs)),
                                    false,
                                )
                            } else {
                                (None, true)
                            }
                        } else {
                            (None, false)
                        }
                    };
                    if pending_more_pages {
                        // Do NOT advance durable cursor before all pages arrive so a mid-transfer
                        // crash replays all pages cleanly on reboot.
                        advance_cursor = false;
                    }
                    if let Some((bundle, all_ucs, all_beacons, all_dcs, all_secs)) = maybe_complete
                    {
                        let admitted = self
                            .apply_admitted_invitation_payload(
                                &bundle,
                                all_ucs,
                                all_beacons,
                                all_dcs,
                                all_secs,
                            )
                            .await?;
                        if let Ok(mut guard) = self.ceremonies.lock() {
                            if admitted {
                                guard.pending_invitations.remove(&invitation_id);
                            } else if let Some(entry) =
                                guard.pending_invitations.get_mut(&invitation_id)
                            {
                                entry.status = PendingInvitationStatus::Rejected;
                            }
                        }
                        persist_pending = true;
                        emit_updated = true;
                        if admitted {
                            should_reconcile_subs = true;
                        }
                    }
                }
            }
        }

        if advance_cursor {
            let next_cursor = DropCursorState::Anchored {
                custodian_boot_epoch,
                last_seq: seq.get(),
            };
            self.node
                .fabric_kv()
                .commit(vec![FabricKvOp::Put {
                    bucket: FabricBucket::DropCursors as u8,
                    key: drop_cursor_kv_key(custodian, bucket),
                    value: Bytes::from(next_cursor.to_canonical_bytes()),
                }])
                .await?;
            if let Ok(mut st) = self.drop.lock() {
                st.cursors.insert((custodian, bucket), next_cursor);
            }
        }
        drop(_recv_gate);

        if persist_pending {
            self.persist_pending_invitations().await?;
        }
        if emit_updated {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(FabricEvent::InvitationUpdated);
        }
        if should_reconcile_subs && let Some(fabric) = self.weak_self().upgrade() {
            drop(n0_future::task::spawn(async move {
                fabric.reconcile_drop_subscriptions().await;
            }));
        }
        Ok(())
    }

    pub(crate) async fn claim_invitation_impl(
        &self,
        bundle: InvitationBundleV1,
    ) -> Result<PendingInvitationSnapshot, FabricError> {
        bundle.invitation.verify()?;
        let dev = self.node.local_device()?;
        let net = self.node.raw_net();
        net.wait_local_addrs_ready(std::time::Duration::from_secs(5))
            .await;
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
        let claimer_beacon = match self.node.device_endpoint_beacon(dev.device_ref())? {
            Some(b) if b.endpoint == local_ep => b,
            _ => DeviceEndpointBeaconV1::sign(&dev, local_ep, 0, Vec::new())?,
        };
        let claimer_sig = InvitationWireReq::sign_claim(&dev, &bundle.invitation, local_ep);
        let req = InvitationWireReq {
            invitation: bundle.invitation.clone(),
            claimer_user_controls: self.node.user_control_records(dev.user_id())?,
            claimer_device: dev.device_ref(),
            claimer_endpoint: local_ep,
            claimer_beacon,
            claimer_sig,
        };

        let mut phase = InvitationClaimPhase::PendingHost;
        for target in dial_targets {
            if let Ok((conn, stream)) = self
                .open_ceremony_stream(target, CeremonyKindV1::Invitation)
                .await
            {
                if self
                    .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
                    .await
                    .is_ok()
                {
                    let mut member_user_controls = Vec::new();
                    let mut member_endpoint_beacons = Vec::new();
                    let mut domain_controls = Vec::new();
                    let mut phase_secrets = BTreeMap::new();
                    let mut got_admitted = false;
                    let mut completed_pages = false;
                    let mut stream_rejected = false;
                    for _ in 0..MAX_INVITATION_PAGES {
                        let Ok(Some(resp_bytes)) = self.recv_frame_timed(stream.as_ref()).await
                        else {
                            if got_admitted {
                                stream_rejected = true;
                            }
                            break;
                        };
                        let Ok(resp) = InvitationWireResp::from_canonical_bytes(&resp_bytes) else {
                            stream_rejected = true;
                            break;
                        };
                        match resp {
                            InvitationWireResp::Admitted {
                                member_user_controls: page_ucs,
                                member_endpoint_beacons: page_beacons,
                                domain_controls: page_dcs,
                                phase_secrets: page_secs,
                                has_more,
                            } => {
                                got_admitted = true;
                                member_user_controls.extend(page_ucs);
                                member_endpoint_beacons.extend(page_beacons);
                                domain_controls.extend(page_dcs);
                                for (cid, sec) in page_secs {
                                    phase_secrets.insert(cid, sec);
                                }
                                if !has_more {
                                    completed_pages = true;
                                    break;
                                }
                            }
                            InvitationWireResp::Rejected { .. } => {
                                stream_rejected = true;
                                break;
                            }
                        }
                    }
                    if got_admitted && !completed_pages {
                        stream_rejected = true;
                    }
                    // Close the one-shot ceremony connection immediately once all pages are read
                    // so the issuer's drain completes right away before we open a Session for sync.
                    stream.close().await;
                    conn.close().await;
                    if stream_rejected {
                        phase = InvitationClaimPhase::Rejected;
                        break;
                    }
                    if got_admitted {
                        let admitted = self
                            .apply_admitted_invitation_payload(
                                &bundle,
                                member_user_controls,
                                member_endpoint_beacons,
                                domain_controls,
                                phase_secrets,
                            )
                            .await?;
                        if !admitted {
                            phase = InvitationClaimPhase::Rejected;
                            break;
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort initial sync after space admission"
                        )]
                        let _ = self.sync_with_peer(target, bundle.invitation.domain).await;
                        phase = InvitationClaimPhase::Admitted;
                        break;
                    }
                } else {
                    stream.close().await;
                    conn.close().await;
                }
            }
        }

        // Offline BlindDrop fallback: when the inviter is unreachable, deposit the signed claim
        // into the inviter's self-certifying claim mailbox and persist one-shot reply credentials
        // so admission completes asynchronously even across app restarts.
        let mut offline_state: Option<OfflinePendingInviteState> = None;
        if phase == InvitationClaimPhase::PendingHost
            && let Some(claim_read_vk) = bundle.invitation.claim_read_vk
        {
            let dedicated_only = self.is_dedicated_only();
            let mut anchor_endpoints = Vec::new();
            if dedicated_only {
                for ep in self.dedicated_blind_endpoints_snapshot() {
                    if ep != local_ep && !anchor_endpoints.contains(&ep) {
                        anchor_endpoints.push(ep);
                    }
                }
            } else {
                for ep in &bundle.blind_anchors {
                    if !ep.addrs.is_empty() {
                        net.add_peer_addrs(ep.endpoint, ep.addrs.clone());
                    }
                    if ep.endpoint != local_ep && !anchor_endpoints.contains(&ep.endpoint) {
                        anchor_endpoints.push(ep.endpoint);
                    }
                }
                for ep in self.blind_anchors_snapshot() {
                    if ep != local_ep && !anchor_endpoints.contains(&ep) {
                        anchor_endpoints.push(ep);
                    }
                }
            }

            let mut reply_write_seed = Zeroizing::new([0u8; 32]);
            let mut reply_read_seed = Zeroizing::new([0u8; 32]);
            let mut reply_secret_bytes = Zeroizing::new([0u8; 32]);
            self.node.env().fill_random(&mut *reply_write_seed);
            self.node.env().fill_random(&mut *reply_read_seed);
            self.node.env().fill_random(&mut *reply_secret_bytes);
            let reply_secret = SymmetricKey::from_bytes(*reply_secret_bytes);
            let reply_keys = BlindMailboxKeys::from_seeds(
                *reply_write_seed,
                *reply_read_seed,
                *reply_secret.expose_secret(),
            );
            let claim_keys = derive_invite_claim_mailbox_writer(
                bundle.invitation.grant.grant_id,
                &bundle.invitation.secret,
                claim_read_vk,
            );
            if !dedicated_only && anchor_endpoints.len() < crate::drop::DHT_DEFAULT_REPLICATION_K {
                for ep in self
                    .discover_blind_drop_custodians_async(
                        claim_keys.mailbox_id,
                        crate::drop::DHT_DEFAULT_REPLICATION_K,
                    )
                    .await
                {
                    if ep != local_ep && !anchor_endpoints.contains(&ep) {
                        anchor_endpoints.push(ep);
                    }
                }
            }
            let offline_claim = OfflineInviteClaimV1 {
                claim: req,
                reply_write_seed: reply_write_seed.clone(),
                reply_read_vk: reply_keys.read_vk,
                reply_secret: reply_secret.clone(),
            };
            let mut deposited_claim = false;
            for &anchor in &anchor_endpoints {
                if matches!(
                    self.drop_put_blind(
                        anchor,
                        &claim_keys,
                        BlindPayloadV1::InviteClaim(Box::new(offline_claim.clone())),
                        DropTtlMs::default_ttl(),
                    )
                    .await,
                    Ok(DropPutDecision::Accepted { .. })
                ) {
                    deposited_claim = true;
                }
            }
            offline_state = Some(OfflinePendingInviteState {
                bundle: bundle.clone(),
                reply_write_seed,
                reply_read_seed,
                reply_secret,
                anchor_endpoints,
                deposited_claim,
                received_pages: BTreeMap::new(),
            });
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
            let has_offline = offline_state.is_some();
            let entry = PendingInvitationEntry {
                invitation_id: snapshot.invitation_id,
                domain: snapshot.domain,
                space: snapshot.space,
                hint_space_name: snapshot.hint_space_name.clone(),
                role: snapshot.role,
                status,
                expires_at_unix_secs,
                inviter: snapshot.inviter,
                offline: offline_state,
            };
            {
                let mut guard = self
                    .ceremonies
                    .lock()
                    .map_err(|_| FabricError::Transport("ceremony lock poisoned".into()))?;
                guard.pending_invitations.insert(entry.invitation_id, entry);
            }
            if has_offline {
                self.persist_pending_invitations().await?;
                if let Some(fabric) = self.weak_self().upgrade() {
                    drop(n0_future::task::spawn(async move {
                        fabric.reconcile_drop_subscriptions().await;
                    }));
                }
            }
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
        Box::pin(self.recover_identity_from_peer_internal(user_identity, None, assist)).await
    }

    pub(crate) async fn recover_identity_from_peer_with_root_impl(
        &self,
        root_entropy: [u8; 32],
        assist: RecoveryAssistBundleV1,
    ) -> Result<DeviceRef, FabricError> {
        let phrase = node_substrate::RecoveryPhrase::from_entropy(root_entropy)
            .map_err(|_| FabricError::from(KernelError::InvalidControlChain))?;
        let user_identity = phrase.user_identity();
        Box::pin(self.recover_identity_from_peer_internal(
            &user_identity,
            Some(root_entropy),
            assist,
        ))
        .await
    }

    pub(crate) async fn recover_identity_standalone_impl(
        &self,
        root_entropy: [u8; 32],
    ) -> Result<DeviceRef, FabricError> {
        if self.node.has_persisted_identity().await? {
            return Err(FabricError::Unauthorized);
        }
        let mut dev_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *dev_seed);
        let dev = self
            .node
            .initialize_identity_with_root_entropy(root_entropy, *dev_seed)
            .await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::HostChanged);
        Ok(dev.device_ref())
    }

    async fn recover_identity_from_peer_internal(
        &self,
        user_identity: &UserIdentity,
        sealed_root_entropy: Option<[u8; 32]>,
        assist: RecoveryAssistBundleV1,
    ) -> Result<DeviceRef, FabricError> {
        // Fail-closed BEFORE dialing helper: never burn the helper's single-use assist secret
        // or append orphan UserControl records when this node already holds a persisted identity.
        if self.node.has_persisted_identity().await? {
            return Err(FabricError::Unauthorized);
        }
        let net = self.node.raw_net();
        net.add_peer_addrs(assist.endpoint, assist.addrs.clone());
        let (conn, stream) = self
            .open_ceremony_stream(assist.endpoint, CeremonyKindV1::Recovery)
            .await?;

        let start = RecoveryWireReq::Start {
            user: user_identity.user_id(),
            assist_secret: assist.assist_secret,
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(start.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let ch_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(FabricError::Transport(
                    "recovery stream closed early".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        let RecoveryWireResp::Challenge {
            nonce,
            existing_user_controls,
        } = RecoveryWireResp::from_canonical_bytes(&ch_bytes).map_err(KernelError::from)?
        else {
            stream.close().await;
            conn.close().await;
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
            conn.close().await;
            return Err(FabricError::Unauthorized);
        }
        let mut verified_uc_state = UserControlState::default();
        for uc in &existing_user_controls {
            verified_uc_state.apply(uc.clone())?;
        }
        let mut dev_seed = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut *dev_seed);
        let new_dev = DeviceIdentity::from_seed(user_identity.user_id(), *dev_seed);
        let next_seq = verified_uc_state.next_seq();
        let prev_hash = verified_uc_state.head_hash();
        let c0 = UserControlRecordV1::sign_with_prev(
            user_identity,
            next_seq,
            prev_hash,
            UserControlOp::AuthorizeDevice {
                device: new_dev.device_id(),
                hpke_pubkey: new_dev.hpke_public_key(),
            },
        );
        let c1 = UserControlRecordV1::sign_next(
            user_identity,
            &c0,
            UserControlOp::SetManagementHost {
                device: new_dev.device_id(),
            },
        );
        let new_beacon =
            DeviceEndpointBeaconV1::sign(&new_dev, net.local_endpoint_id(), 0, Vec::new())?;
        let root_signature = RecoveryWireReq::sign_challenge(user_identity, &nonce);
        let prove = RecoveryWireReq::Prove {
            user: user_identity.user_id(),
            nonce,
            root_signature,
            new_controls: vec![c0, c1],
            new_beacon: Box::new(new_beacon),
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(prove.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let final_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(FabricError::Transport(
                    "recovery stream closed before completion".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        conn.close().await;
        let RecoveryWireResp::Recovered {
            user_controls,
            endpoint_beacons,
            domains,
        } = RecoveryWireResp::from_canonical_bytes(&final_bytes).map_err(KernelError::from)?
        else {
            return Err(FabricError::Unauthorized);
        };
        let adopted = self
            .node
            .adopt_device_identity_with_root(
                user_identity.user_id(),
                *dev_seed,
                sealed_root_entropy,
                user_controls,
                domains,
            )
            .await?;
        let _ = self
            .node
            .apply_device_endpoint_beacons_batch(endpoint_beacons)
            .await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self.events_tx.send(FabricEvent::HostChanged);
        self.add_peer(assist.endpoint);
        self.sync_all_domains_with_peer(assist.endpoint).await;
        Ok(adopted.device_ref())
    }

    async fn sync_all_domains_with_peer(&self, peer: EndpointId) {
        if let Ok(domains) = self.node.list_domains() {
            let mut roots = Vec::new();
            let mut children = Vec::new();
            for d in domains {
                let is_child = self
                    .node
                    .domain_state(d)
                    .ok()
                    .flatten()
                    .is_some_and(|st| st.genesis().is_managed_child());
                if is_child {
                    children.push(d);
                } else {
                    roots.push(d);
                }
            }
            for d in roots.into_iter().chain(children) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort post-enrollment initial sync"
                )]
                let _ = self.sync_with_peer(peer, d).await;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hot-domain gossip reconciliation after enrollment sync"
            )]
            let _ = self.reconcile_hot_domains().await;
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod ceremony_security_tests {
    use super::sanitize_ceremony_addrs;

    #[test]
    fn sanitize_ceremony_addrs_strips_private_lan_and_loopback_when_public_present() {
        let raw = vec![
            "192.168.1.42:4433".to_owned(),
            "10.0.0.5:4433".to_owned(),
            "172.16.20.1:4433".to_owned(),
            "100.64.1.2:4433".to_owned(),
            "169.254.1.2:4433".to_owned(),
            "127.0.0.1:4433".to_owned(),
            "[fe80::1]:4433".to_owned(),
            "[fc00::1]:4433".to_owned(),
            "[::1]:4433".to_owned(),
            "https://localhost:8443/".to_owned(),
            "https://192.168.1.1:8443/".to_owned(),
            "https://relay.example.org/".to_owned(),
            "203.0.114.9:4433".to_owned(),
        ];
        assert_eq!(
            sanitize_ceremony_addrs(raw),
            vec![
                "https://relay.example.org/".to_owned(),
                "203.0.114.9:4433".to_owned(),
            ]
        );
        // When only LAN private IPs exist (no relay/public IP), LAN IPs are STILL stripped!
        assert!(
            sanitize_ceremony_addrs(vec![
                "192.168.1.42:4433".to_owned(),
                "10.0.0.5:4433".to_owned(),
            ])
            .is_empty()
        );
        // Local --no-relay loopback-only fallback works when no public addr exists.
        assert_eq!(
            sanitize_ceremony_addrs(vec![
                "192.168.1.42:4433".to_owned(),
                "127.0.0.1:4433".to_owned(),
            ]),
            vec!["127.0.0.1:4433".to_owned()]
        );
    }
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
        EndpointId, GrantAudience, GrantableRole, InvitationId, InvitationWireReq,
        InvitationWireResp, JoinGrantSpec, LocalNode, SpaceId, UserControlOp, UserControlRecordV1,
        UserIdentity, WireValue,
    };

    use crate::engine::FabricNode;
    use crate::facade::{DomainGenesisSpec, FabricDataPlane};
    use crate::wire::{
        CeremonyKindV1, ConnectionPreambleV1, PeerCaps, ProtocolFlags, SPACEKERNEL_ALPN,
        StorageClass,
    };

    #[tokio::test]
    async fn invitation_delivers_all_non_preempted_domain_phase_secrets() {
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
            .apply_user_control(UserControlRecordV1::sign_genesis(
                &alice_user,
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
            .apply_user_control(UserControlRecordV1::sign_genesis(
                &bob_user,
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
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("create domain");
        let meta_head = alice_fab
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
                .domain_phase_secret(domain, meta_head)
                .expect("meta secret lookup")
                .is_some()
        );
        let _ = alice_fab
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("rotate phase");
        let expected_secret_count = alice_local
            .domain_all_phase_secrets(domain)
            .expect("secrets")
            .len();
        assert!(expected_secret_count >= 2);

        let grant_id = InvitationId::from_bytes([0x71; 32]);
        let secret = CeremonySecret::from_bytes([0x72; 32]);
        let grant = JoinGrantSpec {
            grant_id,
            issuer: alice_dev.device_ref(),
            role: GrantableRole::Editor,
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
                    claim_read_seed: None,
                    blind_anchors: Vec::new(),
                    expires_at_unix_secs: grant.expires_at_unix_secs.and_then(NonZeroU64::new),
                },
            );
        let invitation =
            DomainInvitationV1::sign(grant, domain, Some(space), secret, &alice_dev, alice_ep)
                .expect("sign invitation");
        let claimer_beacon =
            node_substrate::DeviceEndpointBeaconV1::sign(&bob_dev, bob_ep, 0, Vec::new())
                .expect("beacon");
        let claimer_sig = InvitationWireReq::sign_claim(&bob_dev, &invitation, bob_ep);
        let req = InvitationWireReq {
            invitation,
            claimer_user_controls: bob_local
                .user_control_records(bob_user.user_id())
                .expect("uc"),
            claimer_device: bob_dev.device_ref(),
            claimer_endpoint: bob_ep,
            claimer_beacon,
            claimer_sig,
        };

        let conn = bob_local
            .raw_net()
            .connect(
                alice_ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("connect invite");
        let stream = conn.open_bi().await.expect("open_bi invite");
        stream
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Ceremony(CeremonyKindV1::Invitation).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble");
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .expect("send");
        let resp_bytes = stream.recv_frame().await.expect("recv").expect("frame");
        stream.close().await;
        conn.close().await;
        match InvitationWireResp::from_canonical_bytes(&resp_bytes).expect("decode") {
            InvitationWireResp::Admitted { phase_secrets, .. } => {
                assert!(
                    phase_secrets.len() >= expected_secret_count,
                    "admitted member MUST receive all domain historical phase secrets"
                );
            }
            other => panic!("expected Admitted, got {other:?}"),
        }

        for t in alice_tasks {
            t.abort();
        }
    }
}
