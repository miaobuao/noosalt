use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use futures_util::stream::StreamExt;
use hkdf::Hkdf;
use iroh_gossip::{Event as GossipEvent, GossipReceiver, GossipSender, JoinOptions, TopicId};
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::{Instant, sleep};
use protocol_crypto::{EntropySource, PhaseSecret};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::PhaseSecretCommitment;
use protocol_types::{
    AccessDomainId, EndpointId, ResourceId, ResourceKind, SpaceId, UserControlId, UserId,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::actor::{RuntimeInner, RuntimeState};

pub(crate) const MAX_GOSSIP_BOOTSTRAP_PEERS: usize = 8;
pub(crate) const GOSSIP_MAX_MESSAGE_SIZE: usize = 64 * 1024;
pub(crate) const GOSSIP_MAX_PEER_STREAMS: u32 = 1024;

const GOSSIP_HKDF_SALT: &[u8] = b"noosalt/gossip/v1";
const MAX_RESOURCES_PER_HINT: usize = 4096;
const RETIRED_TOPIC_DRAIN: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SyncHintKind {
    DomainControlUpdated,
    ResourcesUpdated(Vec<(ResourceId, ResourceKind)>),
    SpaceInitialized(SpaceId),
}

impl WireValue for SyncHintKind {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DomainControlUpdated => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::ResourcesUpdated(items) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(items.len() as u64);
                for (res, kind) in items {
                    encoder.array(2);
                    res.encode(encoder);
                    encoder.unsigned(match kind {
                        ResourceKind::Directory => 0,
                        ResourceKind::File => 1,
                    });
                }
            }
            Self::SpaceInitialized(space) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                space.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (fields, tag) {
            (2, 0) => Ok(Self::DomainControlUpdated),
            (3, 1) => {
                let items = decoder.decode_vec_max(MAX_RESOURCES_PER_HINT, |decoder| {
                    decoder.array(2)?;
                    let res = ResourceId::decode(decoder)?;
                    let kind = match decoder.unsigned()? {
                        0 => ResourceKind::Directory,
                        1 => ResourceKind::File,
                        _ => return Err(DecodeError::UnsupportedProfile),
                    };
                    Ok((res, kind))
                })?;
                if items.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::ResourcesUpdated(items))
            }
            (3, 2) => Ok(Self::SpaceInitialized(SpaceId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum GossipPlaintextV1 {
    DomainHint {
        sender: EndpointId,
        seq: u64,
        hint: SyncHintKind,
    },
    UserHint {
        sender: EndpointId,
        seq: u64,
    },
}

impl GossipPlaintextV1 {
    fn kind_byte(&self) -> u8 {
        match self {
            Self::DomainHint { .. } => 0,
            Self::UserHint { .. } => 1,
        }
    }
}

impl WireValue for GossipPlaintextV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DomainHint { sender, seq, hint } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                sender.encode(encoder);
                encoder.unsigned(*seq);
                hint.encode(encoder);
            }
            Self::UserHint { sender, seq } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                sender.encode(encoder);
                encoder.unsigned(*seq);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (fields, tag) {
            (5, 0) => Ok(Self::DomainHint {
                sender: EndpointId::decode(decoder)?,
                seq: decoder.unsigned()?,
                hint: SyncHintKind::decode(decoder)?,
            }),
            (4, 1) => Ok(Self::UserHint {
                sender: EndpointId::decode(decoder)?,
                seq: decoder.unsigned()?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GossipEnvelopeV1 {
    kind: u8,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl GossipEnvelopeV1 {
    fn aad(&self, topic_id: TopicId, commitment: &[u8; 32]) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(4);
        SchemaVersion.encode(&mut encoder);
        encoder.bytes(topic_id.as_bytes());
        encoder.bytes(commitment);
        encoder.unsigned(u64::from(self.kind));
        encoder.into_bytes()
    }
}

impl WireValue for GossipEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.kind));
        encoder.bytes(&self.nonce);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let kind = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if kind > 1 {
            return Err(DecodeError::UnsupportedProfile);
        }
        let nonce = decoder.fixed_bytes()?;
        let ciphertext = decoder.bytes()?.to_vec();
        Ok(Self {
            kind,
            nonce,
            ciphertext,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DomainSyncHint {
    pub control_dirty: bool,
    pub catalog_dirty: bool,
    pub resources: BTreeMap<ResourceId, ResourceKind>,
}

impl DomainSyncHint {
    pub(crate) fn merge_from(&mut self, other: DomainSyncHint) {
        self.control_dirty |= other.control_dirty;
        self.catalog_dirty |= other.catalog_dirty;
        self.resources.extend(other.resources);
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PeerSyncHints {
    pub full_sync: bool,
    pub user_sync: bool,
    pub domains: BTreeMap<AccessDomainId, DomainSyncHint>,
}

impl PeerSyncHints {
    pub(crate) fn full() -> Self {
        Self {
            full_sync: true,
            user_sync: false,
            domains: BTreeMap::new(),
        }
    }

    pub(crate) fn apply_domain_hint(&mut self, domain: AccessDomainId, hint: &SyncHintKind) {
        let entry = self.domains.entry(domain).or_default();
        match hint {
            SyncHintKind::DomainControlUpdated => {
                entry.control_dirty = true;
                entry.catalog_dirty = true;
            }
            SyncHintKind::ResourcesUpdated(items) => {
                for (res, kind) in items {
                    entry.resources.insert(*res, *kind);
                }
            }
            SyncHintKind::SpaceInitialized(space) => {
                entry.control_dirty = true;
                entry.catalog_dirty = true;
                entry
                    .resources
                    .insert(space.root_directory(), ResourceKind::Directory);
            }
        }
    }

    pub(crate) fn merge_from(&mut self, other: PeerSyncHints) {
        self.full_sync |= other.full_sync;
        self.user_sync |= other.user_sync;
        for (domain, dom_hint) in other.domains {
            self.domains.entry(domain).or_default().merge_from(dom_hint);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.full_sync && !self.user_sync && self.domains.is_empty()
    }
}

#[derive(Clone, Debug)]
pub(crate) enum OutboundGossipEvent {
    ReconcileTopics,
    DomainHint {
        domain: AccessDomainId,
        hint: SyncHintKind,
    },
    UserHint,
    ResetAllTopics,
}

fn derive_domain_topic_id(
    domain: AccessDomainId,
    commitment: PhaseSecretCommitment,
    secret: &PhaseSecret,
) -> TopicId {
    let mut info = Encoder::default();
    info.array(4);
    SchemaVersion.encode(&mut info);
    info.bytes(b"domain-topic-v1");
    domain.encode(&mut info);
    commitment.encode(&mut info);
    let hkdf = Hkdf::<Sha256>::new(Some(GOSSIP_HKDF_SALT), secret.expose_secret());
    let mut out = [0_u8; 32];
    if hkdf.expand(&info.into_bytes(), &mut out).is_err() {
        unreachable!("32 bytes fit the HKDF-SHA256 output bound");
    }
    TopicId::from_bytes(out)
}

fn derive_domain_gossip_key(
    domain: AccessDomainId,
    commitment: PhaseSecretCommitment,
    secret: &PhaseSecret,
) -> Zeroizing<[u8; 32]> {
    let mut info = Encoder::default();
    info.array(4);
    SchemaVersion.encode(&mut info);
    info.bytes(b"domain-key-v1");
    domain.encode(&mut info);
    commitment.encode(&mut info);
    let hkdf = Hkdf::<Sha256>::new(Some(GOSSIP_HKDF_SALT), secret.expose_secret());
    let mut out = Zeroizing::new([0_u8; 32]);
    if hkdf.expand(&info.into_bytes(), &mut *out).is_err() {
        unreachable!("32 bytes fit the HKDF-SHA256 output bound");
    }
    out
}

fn derive_user_topic_and_key(
    user: UserId,
    genesis: UserControlId,
) -> (TopicId, Zeroizing<[u8; 32]>) {
    let mut ikm_enc = Encoder::default();
    ikm_enc.array(3);
    SchemaVersion.encode(&mut ikm_enc);
    user.encode(&mut ikm_enc);
    genesis.encode(&mut ikm_enc);
    let ikm = Zeroizing::new(ikm_enc.into_bytes());
    let hkdf = Hkdf::<Sha256>::new(Some(GOSSIP_HKDF_SALT), &ikm);

    let mut topic_bytes = [0_u8; 32];
    if hkdf.expand(b"user-topic-v1", &mut topic_bytes).is_err() {
        unreachable!("32 bytes fit the HKDF-SHA256 output bound");
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    if hkdf.expand(b"user-key-v1", &mut *key).is_err() {
        unreachable!("32 bytes fit the HKDF-SHA256 output bound");
    }
    (TopicId::from_bytes(topic_bytes), key)
}

fn seal_envelope(
    topic_id: TopicId,
    commitment: &[u8; 32],
    key: &[u8; 32],
    nonce: [u8; 12],
    plaintext: &GossipPlaintextV1,
) -> Option<Bytes> {
    let mut env = GossipEnvelopeV1 {
        kind: plaintext.kind_byte(),
        nonce,
        ciphertext: Vec::new(),
    };
    let aad = env.aad(topic_id, commitment);
    let raw_plain = Zeroizing::new(plaintext.to_canonical_bytes());
    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: raw_plain.as_slice(),
                aad: &aad,
            },
        )
        .ok()?;
    env.ciphertext = ciphertext;
    Some(Bytes::from(env.to_canonical_bytes()))
}

fn open_envelope(
    topic_id: TopicId,
    commitment: &[u8; 32],
    key: &[u8; 32],
    bytes: &[u8],
) -> Option<GossipPlaintextV1> {
    let env = GossipEnvelopeV1::from_canonical_bytes(bytes).ok()?;
    let aad = env.aad(topic_id, commitment);
    let cipher = ChaCha20Poly1305::new(key.into());
    let raw_plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&env.nonce),
                Payload {
                    msg: &env.ciphertext,
                    aad: &aad,
                },
            )
            .ok()?,
    );
    let decoded = GossipPlaintextV1::from_canonical_bytes(&raw_plain).ok()?;
    if decoded.kind_byte() != env.kind {
        return None;
    }
    Some(decoded)
}

#[derive(Clone)]
struct DesiredDomainTopic {
    domain: AccessDomainId,
    commitment: PhaseSecretCommitment,
    topic_id: TopicId,
    key: Zeroizing<[u8; 32]>,
    bootstrap: Vec<EndpointId>,
}

#[derive(Clone)]
struct DesiredUserTopic {
    user: UserId,
    genesis: UserControlId,
    topic_id: TopicId,
    key: Zeroizing<[u8; 32]>,
    bootstrap: Vec<EndpointId>,
}

enum InboundTopicEvent {
    DomainMessage {
        domain: AccessDomainId,
        commitment: PhaseSecretCommitment,
        content: Bytes,
        delivered_from: EndpointId,
    },
    DomainLagged {
        domain: AccessDomainId,
        commitment: PhaseSecretCommitment,
    },
    DomainNeighborUp {
        domain: AccessDomainId,
        commitment: PhaseSecretCommitment,
        peer: EndpointId,
    },
    DomainNeighborDown {
        domain: AccessDomainId,
        commitment: PhaseSecretCommitment,
        peer: EndpointId,
    },
    UserMessage {
        user: UserId,
        content: Bytes,
        delivered_from: EndpointId,
    },
    UserLagged,
    UserNeighborUp {
        user: UserId,
        peer: EndpointId,
    },
    UserNeighborDown {
        user: UserId,
        peer: EndpointId,
    },
}

/// Outcome of reconciling a domain's desired active gossip phase commitment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcilePhaseOutcome {
    /// Already subscribed to this commitment; active and draining sets unchanged.
    Unchanged,
    /// Activated the commitment when no prior active commitment existed.
    Subscribed,
    /// Rotated from `retired` (moved into draining) to the newly active commitment.
    Rotated { retired: PhaseSecretCommitment },
}

/// Pure, deterministic per-domain gossip phase-rotation, drain-window,
/// anti-replay watermark, and lag-recovery state machine.
///
/// Shared directly between production `run_gossip_loop` and formal trace conformance.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GossipTopicModel {
    active: Option<PhaseSecretCommitment>,
    draining: BTreeSet<[u8; 32]>,
    last_seen_seq: BTreeMap<EndpointId, u64>,
    control_dirty: bool,
    catalog_dirty: bool,
}

impl GossipTopicModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active(&self) -> Option<PhaseSecretCommitment> {
        self.active
    }

    pub fn is_draining(&self, topic: PhaseSecretCommitment) -> bool {
        self.draining.contains(topic.as_bytes())
    }

    pub fn draining_count(&self) -> usize {
        self.draining.len()
    }

    pub fn is_open(&self, topic: PhaseSecretCommitment) -> bool {
        self.active == Some(topic) || self.is_draining(topic)
    }

    pub fn last_seen_seq(&self, sender: EndpointId) -> u64 {
        self.last_seen_seq.get(&sender).copied().unwrap_or(0)
    }

    pub fn last_seen_watermarks(&self) -> &BTreeMap<EndpointId, u64> {
        &self.last_seen_seq
    }

    pub fn control_dirty(&self) -> bool {
        self.control_dirty
    }

    pub fn catalog_dirty(&self) -> bool {
        self.catalog_dirty
    }

    pub fn is_full_dirty(&self) -> bool {
        self.control_dirty && self.catalog_dirty
    }

    pub fn clear_dirty(&mut self) {
        self.control_dirty = false;
        self.catalog_dirty = false;
    }

    pub fn reconcile_phase(&mut self, topic: PhaseSecretCommitment) -> ReconcilePhaseOutcome {
        if self.active == Some(topic) {
            return ReconcilePhaseOutcome::Unchanged;
        }
        let retired = self.active.replace(topic);
        if let Some(prev) = retired {
            self.draining.insert(*prev.as_bytes());
        }
        self.draining.remove(topic.as_bytes());
        match retired {
            Some(retired) => ReconcilePhaseOutcome::Rotated { retired },
            None => ReconcilePhaseOutcome::Subscribed,
        }
    }

    pub fn deliver_hint(
        &mut self,
        topic: PhaseSecretCommitment,
        sender: EndpointId,
        seq: u64,
    ) -> bool {
        if !self.is_open(topic) {
            return false;
        }
        if !accept_inbound_seq(&mut self.last_seen_seq, sender, seq) {
            return false;
        }
        self.catalog_dirty = true;
        true
    }

    pub fn expire_drain(&mut self, topic: PhaseSecretCommitment) -> bool {
        self.draining.remove(topic.as_bytes())
    }

    pub fn handle_lag(&mut self, topic: PhaseSecretCommitment) -> bool {
        if !self.is_open(topic) {
            return false;
        }
        self.control_dirty = true;
        self.catalog_dirty = true;
        true
    }

    pub fn reset(&mut self) {
        self.active = None;
        self.draining.clear();
        self.last_seen_seq.clear();
        self.control_dirty = false;
        self.catalog_dirty = false;
    }
}

struct DomainSub {
    commitment: PhaseSecretCommitment,
    topic_id: TopicId,
    key: Zeroizing<[u8; 32]>,
    sender: GossipSender,
    joined_peers: BTreeSet<EndpointId>,
    active_neighbors: BTreeSet<EndpointId>,
    pending_hint: Option<SyncHintKind>,
    _forwarder: AbortOnDropHandle<()>,
}

struct RetiringDomainSub {
    domain: AccessDomainId,
    commitment: PhaseSecretCommitment,
    topic_id: TopicId,
    key: Zeroizing<[u8; 32]>,
    until: Instant,
    _sender: GossipSender,
    _forwarder: AbortOnDropHandle<()>,
}

struct UserSub {
    user: UserId,
    genesis: UserControlId,
    topic_id: TopicId,
    key: Zeroizing<[u8; 32]>,
    sender: GossipSender,
    joined_peers: BTreeSet<EndpointId>,
    active_neighbors: BTreeSet<EndpointId>,
    last_seen_seq: BTreeMap<EndpointId, u64>,
    pending_hint: bool,
    _forwarder: AbortOnDropHandle<()>,
}

fn accept_inbound_seq(
    last_seen: &mut BTreeMap<EndpointId, u64>,
    sender: EndpointId,
    seq: u64,
) -> bool {
    if seq == 0 {
        return false;
    }
    if let Some(&prev) = last_seen.get(&sender)
        && seq <= prev
    {
        return false;
    }
    last_seen.insert(sender, seq);
    true
}

fn select_lag_recovery_peers(
    local_ep: EndpointId,
    scope_bytes: &[u8; 32],
    active_neighbors: &BTreeSet<EndpointId>,
    all_peers: Vec<EndpointId>,
    known_addrs: &BTreeMap<EndpointId, std::collections::VecDeque<iroh::TransportAddr>>,
) -> Vec<EndpointId> {
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for &peer in active_neighbors {
        if peer != local_ep && seen.insert(peer) {
            selected.push(peer);
        }
    }
    let remaining = all_peers
        .into_iter()
        .filter(|ep| *ep != local_ep && !seen.contains(ep));
    for peer in select_bootstrap_peers(local_ep, scope_bytes, remaining, known_addrs) {
        if seen.insert(peer) {
            selected.push(peer);
        }
    }
    selected
}

fn select_bootstrap_peers(
    local_ep: EndpointId,
    scope_bytes: &[u8; 32],
    candidates: impl IntoIterator<Item = EndpointId>,
    known_addrs: &BTreeMap<EndpointId, std::collections::VecDeque<iroh::TransportAddr>>,
) -> Vec<EndpointId> {
    let mut unique: BTreeSet<EndpointId> = candidates.into_iter().collect();
    unique.remove(&local_ep);
    let mut ranked: Vec<(bool, [u8; 32], EndpointId)> = unique
        .into_iter()
        .map(|ep| {
            let has_addr = known_addrs.get(&ep).is_some_and(|q| !q.is_empty());
            let mut hasher = Sha256::new();
            hasher.update(GOSSIP_HKDF_SALT);
            hasher.update(local_ep.as_bytes());
            hasher.update(scope_bytes);
            hasher.update(ep.as_bytes());
            let digest: [u8; 32] = hasher.finalize().into();
            (!has_addr, digest, ep)
        })
        .collect();
    ranked.sort_unstable();
    ranked
        .into_iter()
        .take(MAX_GOSSIP_BOOTSTRAP_PEERS)
        .map(|(_, _, ep)| ep)
        .collect()
}

fn collect_desired_topics<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    local_ep: EndpointId,
) -> (Vec<DesiredDomainTopic>, Option<DesiredUserTopic>) {
    let Some(host) = state.host.as_mut() else {
        return (Vec::new(), None);
    };
    if host.caller().is_err() {
        return (Vec::new(), None);
    }
    let peer_addrs = &state.peer_addrs;

    let mut domains_out = Vec::new();
    let mut user_out = None;

    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort topic discovery; empty lists simply defer subscription until host is unlocked"
    )]
    let _ = host.with_session_and_objects(|session, _, caller| {
        let kernel = session.kernel()?;
        let local_subj = kernel.caller_subject(caller)?;
        if let Ok(identity) = kernel.identity(local_subj.user) {
            let genesis = identity.genesis_control();
            let (topic_id, key) = derive_user_topic_and_key(local_subj.user, genesis);
            let mut candidates = Vec::new();
            if let Ok(devs) = identity.active_devices() {
                for dev in devs {
                    let ep = dev.registration().endpoint;
                    if ep != local_ep {
                        candidates.push(ep);
                    }
                }
            }
            let bootstrap = select_bootstrap_peers(
                local_ep,
                local_subj.user.as_bytes(),
                candidates,
                peer_addrs,
            );
            user_out = Some(DesiredUserTopic {
                user: local_subj.user,
                genesis,
                topic_id,
                key,
                bootstrap,
            });
        }

        let domain_ids = kernel.domain_ids();
        for domain in domain_ids {
            let Ok(authority) = kernel.authority(domain) else {
                continue;
            };
            if authority.can_read_content(local_subj.user).is_err() {
                continue;
            }
            let Ok(handle) = kernel.open_phase_secret_handle(caller, domain) else {
                continue;
            };
            let Ok(binding) = kernel.phase_secret_binding(&handle) else {
                continue;
            };
            let commitment = binding.commitment;
            let Ok(secret) = session.load_phase_secret(caller, &handle) else {
                continue;
            };
            let Ok(members) = authority.member_roles() else {
                continue;
            };
            let mut candidates = Vec::new();
            for member in members.keys() {
                if let Ok(id) = kernel.identity(*member)
                    && let Ok(devs) = id.active_devices()
                {
                    for dev in devs {
                        let ep = dev.registration().endpoint;
                        if ep != local_ep {
                            candidates.push(ep);
                        }
                    }
                }
            }
            let bootstrap =
                select_bootstrap_peers(local_ep, domain.as_bytes(), candidates, peer_addrs);
            let topic_id = derive_domain_topic_id(domain, commitment, &secret);
            let key = derive_domain_gossip_key(domain, commitment, &secret);
            domains_out.push(DesiredDomainTopic {
                domain,
                commitment,
                topic_id,
                key,
                bootstrap,
            });
        }
        Ok(())
    });
    (domains_out, user_out)
}

fn spawn_domain_forwarder(
    domain: AccessDomainId,
    commitment: PhaseSecretCommitment,
    mut receiver: GossipReceiver,
    tx: mpsc::UnboundedSender<InboundTopicEvent>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(spawn(async move {
        while let Some(item) = receiver.next().await {
            let evt = match item {
                Ok(GossipEvent::Received(msg)) => InboundTopicEvent::DomainMessage {
                    domain,
                    commitment,
                    content: msg.content,
                    delivered_from: EndpointId::from_bytes(*msg.delivered_from.as_bytes()),
                },
                Ok(GossipEvent::Lagged) => InboundTopicEvent::DomainLagged { domain, commitment },
                Ok(GossipEvent::NeighborUp(peer)) => InboundTopicEvent::DomainNeighborUp {
                    domain,
                    commitment,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(GossipEvent::NeighborDown(peer)) => InboundTopicEvent::DomainNeighborDown {
                    domain,
                    commitment,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(_) => continue,
                Err(_) => break,
            };
            if tx.send(evt).is_err() {
                break;
            }
        }
    }))
}

fn spawn_user_forwarder(
    user: UserId,
    mut receiver: GossipReceiver,
    tx: mpsc::UnboundedSender<InboundTopicEvent>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(spawn(async move {
        while let Some(item) = receiver.next().await {
            let evt = match item {
                Ok(GossipEvent::Received(msg)) => InboundTopicEvent::UserMessage {
                    user,
                    content: msg.content,
                    delivered_from: EndpointId::from_bytes(*msg.delivered_from.as_bytes()),
                },
                Ok(GossipEvent::Lagged) => InboundTopicEvent::UserLagged,
                Ok(GossipEvent::NeighborUp(peer)) => InboundTopicEvent::UserNeighborUp {
                    user,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(GossipEvent::NeighborDown(peer)) => InboundTopicEvent::UserNeighborDown {
                    user,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(_) => continue,
                Err(_) => break,
            };
            if tx.send(evt).is_err() {
                break;
            }
        }
    }))
}

fn next_nonce<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
) -> Option<[u8; 12]> {
    let mut guard = inner.state.lock().ok()?;
    let mut rand = [0_u8; 32];
    guard.entropy.fill_256_bits(&mut rand).ok()?;
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&rand[..12]);
    Some(nonce)
}

fn convert_peers(peers: &[EndpointId]) -> Vec<iroh::EndpointId> {
    peers
        .iter()
        .filter_map(|ep| iroh::PublicKey::from_bytes(ep.as_bytes()).ok())
        .collect()
}

fn coalesce_sync_hint(slot: &mut Option<SyncHintKind>, hint: SyncHintKind) {
    match (slot.as_mut(), hint) {
        (None, new_hint) => *slot = Some(new_hint),
        (Some(SyncHintKind::DomainControlUpdated), _) => {}
        (Some(existing), SyncHintKind::DomainControlUpdated) => {
            *existing = SyncHintKind::DomainControlUpdated;
        }
        (Some(SyncHintKind::SpaceInitialized(_)), SyncHintKind::SpaceInitialized(s)) => {
            *slot = Some(SyncHintKind::SpaceInitialized(s));
        }
        (Some(SyncHintKind::SpaceInitialized(_)), _)
        | (Some(SyncHintKind::ResourcesUpdated(_)), SyncHintKind::SpaceInitialized(_)) => {
            *slot = Some(SyncHintKind::DomainControlUpdated);
        }
        (
            Some(SyncHintKind::ResourcesUpdated(existing)),
            SyncHintKind::ResourcesUpdated(incoming),
        ) => {
            let mut map: BTreeMap<ResourceId, ResourceKind> = existing.drain(..).collect();
            for (res, kind) in incoming {
                map.insert(res, kind);
            }
            if map.len() > MAX_RESOURCES_PER_HINT {
                *slot = Some(SyncHintKind::DomainControlUpdated);
            } else {
                *existing = map.into_iter().collect();
            }
        }
    }
}

async fn broadcast_domain_hint<R, O>(
    inner: &RuntimeInner<R, O>,
    local_ep: EndpointId,
    seq: &mut u64,
    sub: &DomainSub,
    hint: &SyncHintKind,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    if let Some(nonce) = next_nonce(inner) {
        let msg_seq = *seq;
        *seq = seq.saturating_add(1);
        let plaintext = GossipPlaintextV1::DomainHint {
            sender: local_ep,
            seq: msg_seq,
            hint: hint.clone(),
        };
        if let Some(bytes) = seal_envelope(
            sub.topic_id,
            sub.commitment.as_bytes(),
            &sub.key,
            nonce,
            &plaintext,
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "gossip domain hint broadcast is advisory; anti-entropy guarantees convergence"
            )]
            let _ = sub.sender.broadcast(bytes).await;
        }
    }
}

async fn broadcast_user_hint<R, O>(
    inner: &RuntimeInner<R, O>,
    local_ep: EndpointId,
    seq: &mut u64,
    sub: &UserSub,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    if let Some(nonce) = next_nonce(inner) {
        let msg_seq = *seq;
        *seq = seq.saturating_add(1);
        let plaintext = GossipPlaintextV1::UserHint {
            sender: local_ep,
            seq: msg_seq,
        };
        if let Some(bytes) = seal_envelope(sub.topic_id, &[0_u8; 32], &sub.key, nonce, &plaintext) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "gossip user hint broadcast is advisory; anti-entropy guarantees convergence"
            )]
            let _ = sub.sender.broadcast(bytes).await;
        }
    }
}

fn expire_due_retiring(
    now: Instant,
    retiring: &mut Vec<RetiringDomainSub>,
    domain_models: &mut BTreeMap<AccessDomainId, GossipTopicModel>,
) {
    let mut idx = 0;
    while idx < retiring.len() {
        if retiring[idx].until <= now {
            let expired = retiring.swap_remove(idx);
            if let Some(model) = domain_models.get_mut(&expired.domain) {
                model.expire_drain(expired.commitment);
            }
        } else {
            idx += 1;
        }
    }
}

pub(crate) async fn run_gossip_loop<R, O>(
    inner: Arc<RuntimeInner<R, O>>,
    mut outbound_rx: mpsc::UnboundedReceiver<OutboundGossipEvent>,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut shutdown_rx = inner.subscribe_shutdown();
    let local_ep = inner.endpoint.id();
    let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();

    let mut domain_models: BTreeMap<AccessDomainId, GossipTopicModel> = BTreeMap::new();
    let mut domain_subs: BTreeMap<AccessDomainId, DomainSub> = BTreeMap::new();
    let mut user_sub: Option<UserSub> = None;
    let mut retiring: Vec<RetiringDomainSub> = Vec::new();
    let mut seq: u64 = crate::actor::current_unix_secs()
        .saturating_mul(1_000)
        .max(1);

    loop {
        if *shutdown_rx.borrow() || inner.is_shutdown() {
            break;
        }
        let now = Instant::now();
        expire_due_retiring(now, &mut retiring, &mut domain_models);
        let retire_wait = retiring.iter().map(|entry| entry.until).min();

        tokio::select! {
            biased;
            _ = crate::actor::wait_for_shutdown(&mut shutdown_rx) => break,
            () = async {
                match retire_wait {
                    Some(until) => sleep(until.saturating_duration_since(Instant::now())).await,
                    None => std::future::pending::<()>().await,
                }
            }, if retire_wait.is_some() => {
                let now = Instant::now();
                expire_due_retiring(now, &mut retiring, &mut domain_models);
            }
            out = outbound_rx.recv() => {
                let Some(cmd) = out else {
                    break;
                };
                match cmd {
                    OutboundGossipEvent::ResetAllTopics => {
                        for model in domain_models.values_mut() {
                            model.reset();
                        }
                        domain_models.clear();
                        domain_subs.clear();
                        user_sub = None;
                        retiring.clear();
                    }
                    OutboundGossipEvent::ReconcileTopics => {
                        reconcile_subscriptions(
                            &inner,
                            local_ep,
                            &inbound_tx,
                            &mut domain_models,
                            &mut domain_subs,
                            &mut user_sub,
                            &mut retiring,
                            &mut seq,
                        )
                        .await;
                    }
                    OutboundGossipEvent::DomainHint { domain, hint } => {
                        if inner.with_committed_state(|_| Ok(())).await.is_err() {
                            continue;
                        }
                        if !domain_subs.contains_key(&domain) {
                            reconcile_subscriptions(
                                &inner,
                                local_ep,
                                &inbound_tx,
                                &mut domain_models,
                                &mut domain_subs,
                                &mut user_sub,
                                &mut retiring,
                                &mut seq,
                            )
                            .await;
                        }
                        if let Some(sub) = domain_subs.get_mut(&domain) {
                            if sub.active_neighbors.is_empty() {
                                coalesce_sync_hint(&mut sub.pending_hint, hint.clone());
                            }
                            broadcast_domain_hint(&inner, local_ep, &mut seq, sub, &hint).await;
                        }
                    }
                    OutboundGossipEvent::UserHint => {
                        if inner.with_committed_state(|_| Ok(())).await.is_err() {
                            continue;
                        }
                        if user_sub.is_none() {
                            reconcile_subscriptions(
                                &inner,
                                local_ep,
                                &inbound_tx,
                                &mut domain_models,
                                &mut domain_subs,
                                &mut user_sub,
                                &mut retiring,
                                &mut seq,
                            )
                            .await;
                        }
                        if let Some(sub) = user_sub.as_mut() {
                            if sub.active_neighbors.is_empty() {
                                sub.pending_hint = true;
                            }
                            broadcast_user_hint(&inner, local_ep, &mut seq, sub).await;
                        }
                    }
                }
            }
            inc = inbound_rx.recv() => {
                let Some(event) = inc else {
                    break;
                };
                match event {
                    InboundTopicEvent::DomainNeighborUp {
                        domain,
                        commitment,
                        peer,
                    } => {
                        if let Some(sub) = domain_subs.get_mut(&domain)
                            && sub.commitment == commitment
                        {
                            sub.active_neighbors.insert(peer);
                            if let Some(hint) = sub.pending_hint.take() {
                                broadcast_domain_hint(&inner, local_ep, &mut seq, sub, &hint).await;
                            }
                        }
                    }
                    InboundTopicEvent::DomainNeighborDown {
                        domain,
                        commitment,
                        peer,
                    } => {
                        if let Some(sub) = domain_subs.get_mut(&domain)
                            && sub.commitment == commitment
                        {
                            sub.active_neighbors.remove(&peer);
                        }
                    }
                    InboundTopicEvent::UserNeighborUp { user, peer } => {
                        if let Some(sub) = user_sub.as_mut()
                            && sub.user == user
                        {
                            sub.active_neighbors.insert(peer);
                            if std::mem::take(&mut sub.pending_hint) {
                                broadcast_user_hint(&inner, local_ep, &mut seq, sub).await;
                            }
                        }
                    }
                    InboundTopicEvent::UserNeighborDown { user, peer } => {
                        if let Some(sub) = user_sub.as_mut()
                            && sub.user == user
                        {
                            sub.active_neighbors.remove(&peer);
                        }
                    }
                    other => {
                        handle_inbound_topic_event(
                            &inner,
                            local_ep,
                            &mut domain_models,
                            &domain_subs,
                            &retiring,
                            user_sub.as_mut(),
                            other,
                        );
                    }
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
async fn reconcile_subscriptions<R, O>(
    inner: &RuntimeInner<R, O>,
    local_ep: EndpointId,
    inbound_tx: &mpsc::UnboundedSender<InboundTopicEvent>,
    domain_models: &mut BTreeMap<AccessDomainId, GossipTopicModel>,
    domain_subs: &mut BTreeMap<AccessDomainId, DomainSub>,
    user_sub: &mut Option<UserSub>,
    retiring: &mut Vec<RetiringDomainSub>,
    seq: &mut u64,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Ok((desired_domains, desired_user)) =
        inner.with_state(|state| Ok(collect_desired_topics(state, local_ep)))
    else {
        return;
    };

    // Reconcile user topic
    match desired_user {
        None => {
            *user_sub = None;
        }
        Some(desired) => {
            let needs_replace = user_sub
                .as_ref()
                .is_none_or(|cur| cur.user != desired.user || cur.genesis != desired.genesis);
            if needs_replace {
                *user_sub = None;
                let opts = JoinOptions::with_bootstrap(convert_peers(&desired.bootstrap));
                if let Ok(topic) = inner
                    .gossip
                    .subscribe_with_opts(desired.topic_id, opts)
                    .await
                {
                    let (sender, receiver) = topic.split();
                    let forwarder =
                        spawn_user_forwarder(desired.user, receiver, inbound_tx.clone());
                    *user_sub = Some(UserSub {
                        user: desired.user,
                        genesis: desired.genesis,
                        topic_id: desired.topic_id,
                        key: desired.key,
                        sender,
                        joined_peers: desired.bootstrap.into_iter().collect(),
                        active_neighbors: BTreeSet::new(),
                        last_seen_seq: BTreeMap::new(),
                        pending_hint: false,
                        _forwarder: forwarder,
                    });
                }
            } else if let Some(cur) = user_sub.as_mut() {
                let mut additions = Vec::new();
                for ep in desired.bootstrap {
                    if cur.joined_peers.len() + additions.len() >= MAX_GOSSIP_BOOTSTRAP_PEERS {
                        break;
                    }
                    if !cur.joined_peers.contains(&ep) {
                        additions.push(ep);
                    }
                }
                if !additions.is_empty()
                    && cur
                        .sender
                        .join_peers(convert_peers(&additions))
                        .await
                        .is_ok()
                {
                    cur.joined_peers.extend(additions);
                }
            }
        }
    }

    // Remove domains no longer accessible or present
    let desired_set: BTreeSet<AccessDomainId> = desired_domains.iter().map(|d| d.domain).collect();
    domain_subs.retain(|dom, _| desired_set.contains(dom));
    retiring.retain(|entry| desired_set.contains(&entry.domain));
    domain_models.retain(|dom, model| {
        if desired_set.contains(dom) {
            true
        } else {
            model.reset();
            false
        }
    });

    // Reconcile each readable domain topic
    for desired in desired_domains {
        let existing_matches = domain_models
            .get(&desired.domain)
            .is_some_and(|model| model.active() == Some(desired.commitment))
            && domain_subs
                .get(&desired.domain)
                .is_some_and(|cur| cur.commitment == desired.commitment);
        if existing_matches {
            if let Some(cur) = domain_subs.get_mut(&desired.domain) {
                let mut additions = Vec::new();
                for ep in desired.bootstrap {
                    if cur.joined_peers.len() + additions.len() >= MAX_GOSSIP_BOOTSTRAP_PEERS {
                        break;
                    }
                    if !cur.joined_peers.contains(&ep) {
                        additions.push(ep);
                    }
                }
                if !additions.is_empty()
                    && cur
                        .sender
                        .join_peers(convert_peers(&additions))
                        .await
                        .is_ok()
                {
                    cur.joined_peers.extend(additions);
                }
            }
            continue;
        }

        let opts = JoinOptions::with_bootstrap(convert_peers(&desired.bootstrap));
        if let Ok(topic) = inner
            .gossip
            .subscribe_with_opts(desired.topic_id, opts)
            .await
        {
            // If rotating phase on an existing domain, notify remaining peers on the
            // retiring topic to pull control so they rotate onto the new phase too,
            // and keep the retiring topic open briefly until its drain window expires.
            if let Some(old_sub) = domain_subs.remove(&desired.domain) {
                if let Some(nonce) = next_nonce(inner) {
                    let msg_seq = *seq;
                    *seq = seq.saturating_add(1);
                    let wake = GossipPlaintextV1::DomainHint {
                        sender: local_ep,
                        seq: msg_seq,
                        hint: SyncHintKind::DomainControlUpdated,
                    };
                    if let Some(bytes) = seal_envelope(
                        old_sub.topic_id,
                        old_sub.commitment.as_bytes(),
                        &old_sub.key,
                        nonce,
                        &wake,
                    ) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "gossip rotation wake on retiring topic is advisory; anti-entropy guarantees convergence"
                        )]
                        let _ = old_sub.sender.broadcast(bytes).await;
                    }
                }
                retiring.push(RetiringDomainSub {
                    domain: desired.domain,
                    commitment: old_sub.commitment,
                    topic_id: old_sub.topic_id,
                    key: old_sub.key,
                    until: Instant::now() + RETIRED_TOPIC_DRAIN,
                    _sender: old_sub.sender,
                    _forwarder: old_sub._forwarder,
                });
            }

            let model = domain_models.entry(desired.domain).or_default();
            let _ = model.reconcile_phase(desired.commitment);
            retiring.retain(|entry| {
                !(entry.domain == desired.domain && entry.commitment == desired.commitment)
            });

            let (sender, receiver) = topic.split();
            let forwarder = spawn_domain_forwarder(
                desired.domain,
                desired.commitment,
                receiver,
                inbound_tx.clone(),
            );
            domain_subs.insert(
                desired.domain,
                DomainSub {
                    commitment: desired.commitment,
                    topic_id: desired.topic_id,
                    key: desired.key,
                    sender,
                    joined_peers: desired.bootstrap.into_iter().collect(),
                    active_neighbors: BTreeSet::new(),
                    pending_hint: None,
                    _forwarder: forwarder,
                },
            );
        }
    }
}

fn handle_inbound_topic_event<R, O>(
    inner: &RuntimeInner<R, O>,
    local_ep: EndpointId,
    domain_models: &mut BTreeMap<AccessDomainId, GossipTopicModel>,
    domain_subs: &BTreeMap<AccessDomainId, DomainSub>,
    retiring: &[RetiringDomainSub],
    mut user_sub: Option<&mut UserSub>,
    event: InboundTopicEvent,
) where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut woke = false;
    inner.update_state_if_active(|state| {
        if state.host.as_ref().is_none_or(|h| h.caller().is_err()) {
            return;
        }
        match event {
            InboundTopicEvent::DomainMessage {
                domain,
                commitment,
                content,
                delivered_from,
            } => {
                let Some(model) = domain_models.get_mut(&domain) else {
                    return;
                };
                if !model.is_open(commitment) {
                    return;
                }
                let Some((topic_id, key)) = domain_subs
                    .get(&domain)
                    .filter(|sub| sub.commitment == commitment)
                    .map(|sub| (sub.topic_id, &sub.key))
                    .or_else(|| {
                        retiring
                            .iter()
                            .find(|entry| entry.domain == domain && entry.commitment == commitment)
                            .map(|entry| (entry.topic_id, &entry.key))
                    })
                else {
                    return;
                };
                let Some(GossipPlaintextV1::DomainHint { sender, seq, hint }) =
                    open_envelope(topic_id, commitment.as_bytes(), key, &content)
                else {
                    return;
                };
                if sender == local_ep {
                    return;
                }
                if !model.deliver_hint(commitment, sender, seq) {
                    return;
                }
                model.clear_dirty();
                let target_peer =
                    resolve_domain_hint_target(state, domain, sender, delivered_from, local_ep);
                if let Some(peer_ep) = target_peer {
                    state.peer_idle.remove(&peer_ep);
                    if peer_ep == delivered_from {
                        state.peer_backoff.remove(&peer_ep);
                    }
                    state
                        .peer_hints
                        .entry(peer_ep)
                        .or_default()
                        .apply_domain_hint(domain, &hint);
                    state.sync_state.request_sync(peer_ep);
                    woke = true;
                }
            }
            InboundTopicEvent::DomainLagged { domain, commitment } => {
                let Some(model) = domain_models.get_mut(&domain) else {
                    return;
                };
                if !model.handle_lag(commitment) {
                    return;
                }
                let full_dirty = model.is_full_dirty();
                model.clear_dirty();
                let empty_neighbors = BTreeSet::new();
                let active_neighbors = domain_subs
                    .get(&domain)
                    .map(|sub| &sub.active_neighbors)
                    .unwrap_or(&empty_neighbors);
                let all_peers = collect_domain_endpoints(state, domain, local_ep);
                let peers = select_lag_recovery_peers(
                    local_ep,
                    domain.as_bytes(),
                    active_neighbors,
                    all_peers,
                    &state.peer_addrs,
                );
                for peer_ep in peers {
                    state.peer_idle.remove(&peer_ep);
                    let entry = state.peer_hints.entry(peer_ep).or_default();
                    let dom = entry.domains.entry(domain).or_default();
                    dom.control_dirty |= full_dirty;
                    dom.catalog_dirty |= full_dirty;
                    state.sync_state.request_sync(peer_ep);
                    woke = true;
                }
            }
            InboundTopicEvent::UserMessage {
                user,
                content,
                delivered_from,
            } => {
                let Some(sub) = user_sub.as_deref_mut() else {
                    return;
                };
                if sub.user != user {
                    return;
                }
                let Some(GossipPlaintextV1::UserHint { sender, seq }) =
                    open_envelope(sub.topic_id, &[0_u8; 32], &sub.key, &content)
                else {
                    return;
                };
                if sender == local_ep {
                    return;
                }
                if !accept_inbound_seq(&mut sub.last_seen_seq, sender, seq) {
                    return;
                }
                if is_active_user_device(state, user, delivered_from)
                    && is_active_user_device(state, user, sender)
                {
                    state.peer_idle.remove(&sender);
                    if delivered_from == sender {
                        state.peer_backoff.remove(&sender);
                    }
                    state.peer_hints.entry(sender).or_default().user_sync = true;
                    state.sync_state.request_sync(sender);
                    woke = true;
                }
            }
            InboundTopicEvent::UserLagged => {
                if let Some(sub) = user_sub.as_deref() {
                    let all_peers = collect_user_device_endpoints(state, sub.user, local_ep);
                    let peers = select_lag_recovery_peers(
                        local_ep,
                        sub.user.as_bytes(),
                        &sub.active_neighbors,
                        all_peers,
                        &state.peer_addrs,
                    );
                    for peer_ep in peers {
                        state.peer_idle.remove(&peer_ep);
                        state.peer_hints.entry(peer_ep).or_default().user_sync = true;
                        state.sync_state.request_sync(peer_ep);
                        woke = true;
                    }
                }
            }
            InboundTopicEvent::DomainNeighborUp { .. }
            | InboundTopicEvent::DomainNeighborDown { .. }
            | InboundTopicEvent::UserNeighborUp { .. }
            | InboundTopicEvent::UserNeighborDown { .. } => {}
        }
    });
    if woke {
        inner.work_notify.notify_one();
    }
}

fn is_active_user_device<R: InstallationRepository, O: ObjectRepository>(
    state: &RuntimeState<R, O>,
    user: UserId,
    endpoint: EndpointId,
) -> bool {
    let Ok(session) = state.session() else {
        return false;
    };
    let Ok(kernel) = session.kernel() else {
        return false;
    };
    kernel
        .subject_for_endpoint(endpoint)
        .is_ok_and(|subj| subj.user == user)
}

fn is_domain_authorized_endpoint<R: InstallationRepository, O: ObjectRepository>(
    state: &RuntimeState<R, O>,
    domain: AccessDomainId,
    endpoint: EndpointId,
) -> bool {
    let Ok(session) = state.session() else {
        return false;
    };
    let Ok(kernel) = session.kernel() else {
        return false;
    };
    let Ok(authority) = kernel.authority(domain) else {
        return false;
    };
    let Ok(members) = authority.member_roles() else {
        return false;
    };
    kernel
        .subject_for_endpoint(endpoint)
        .is_ok_and(|subj| members.contains_key(&subj.user))
}

fn resolve_domain_hint_target<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    domain: AccessDomainId,
    sender: EndpointId,
    delivered_from: EndpointId,
    local_ep: EndpointId,
) -> Option<EndpointId> {
    if sender != local_ep && is_domain_authorized_endpoint(state, domain, sender) {
        return Some(sender);
    }
    if delivered_from != local_ep && is_domain_authorized_endpoint(state, domain, delivered_from) {
        return Some(delivered_from);
    }
    let auth = state.authoritative_peer_endpoints();
    if sender != local_ep && auth.contains(&sender) {
        return Some(sender);
    }
    if delivered_from != local_ep && auth.contains(&delivered_from) {
        return Some(delivered_from);
    }
    None
}

fn collect_domain_endpoints<R: InstallationRepository, O: ObjectRepository>(
    state: &RuntimeState<R, O>,
    domain: AccessDomainId,
    local_ep: EndpointId,
) -> Vec<EndpointId> {
    let mut out = Vec::new();
    let Ok(session) = state.session() else {
        return out;
    };
    let Ok(kernel) = session.kernel() else {
        return out;
    };
    let Ok(authority) = kernel.authority(domain) else {
        return out;
    };
    let Ok(members) = authority.member_roles() else {
        return out;
    };
    for user in members.keys() {
        if let Ok(id) = kernel.identity(*user)
            && let Ok(devs) = id.active_devices()
        {
            for dev in devs {
                let ep = dev.registration().endpoint;
                if ep != local_ep {
                    out.push(ep);
                }
            }
        }
    }
    out
}

fn collect_user_device_endpoints<R: InstallationRepository, O: ObjectRepository>(
    state: &RuntimeState<R, O>,
    user: UserId,
    local_ep: EndpointId,
) -> Vec<EndpointId> {
    let mut out = Vec::new();
    let Ok(session) = state.session() else {
        return out;
    };
    let Ok(kernel) = session.kernel() else {
        return out;
    };
    if let Ok(id) = kernel.identity(user)
        && let Ok(devs) = id.active_devices()
    {
        for dev in devs {
            let ep = dev.registration().endpoint;
            if ep != local_ep {
                out.push(ep);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_and_domain_key_isolation() {
        let domain = AccessDomainId::from_bytes([0x11; 32]);
        let commitment_1 = PhaseSecretCommitment::from_bytes([0x22; 32]);
        let commitment_2 = PhaseSecretCommitment::from_bytes([0x33; 32]);
        let secret_1 = PhaseSecret::from_bytes([0x44; 32]);
        let secret_2 = PhaseSecret::from_bytes([0x55; 32]);
        let topic_1 = derive_domain_topic_id(domain, commitment_1, &secret_1);
        let topic_2 = derive_domain_topic_id(domain, commitment_2, &secret_2);
        assert_ne!(topic_1, topic_2);

        let key_1 = derive_domain_gossip_key(domain, commitment_1, &secret_1);
        let key_2 = derive_domain_gossip_key(domain, commitment_2, &secret_2);
        let sender = EndpointId::from_bytes([0x66; 32]);
        let res = ResourceId::from_bytes([0x77; 32]);
        let msg = GossipPlaintextV1::DomainHint {
            sender,
            seq: 9,
            hint: SyncHintKind::ResourcesUpdated(vec![(res, ResourceKind::File)]),
        };
        let sealed =
            seal_envelope(topic_1, commitment_1.as_bytes(), &key_1, [1; 12], &msg).unwrap();
        let opened = open_envelope(topic_1, commitment_1.as_bytes(), &key_1, &sealed).unwrap();
        assert_eq!(opened, msg);
        assert!(open_envelope(topic_2, commitment_2.as_bytes(), &key_2, &sealed).is_none());
        assert!(open_envelope(topic_1, commitment_2.as_bytes(), &key_1, &sealed).is_none());
    }

    #[test]
    fn inbound_seq_tracker_rejects_replays_and_stale_hints() {
        let mut last_seen = BTreeMap::new();
        let p1 = EndpointId::from_bytes([0x11; 32]);
        let p2 = EndpointId::from_bytes([0x22; 32]);

        assert!(!accept_inbound_seq(&mut last_seen, p1, 0));
        assert!(accept_inbound_seq(&mut last_seen, p1, 10));
        assert!(!accept_inbound_seq(&mut last_seen, p1, 10));
        assert!(!accept_inbound_seq(&mut last_seen, p1, 9));
        assert!(accept_inbound_seq(&mut last_seen, p1, 11));
        assert!(accept_inbound_seq(&mut last_seen, p2, 1));
        assert!(!accept_inbound_seq(&mut last_seen, p2, 1));
    }

    #[test]
    fn lag_recovery_bounds_peer_fanout_for_large_domains() {
        let local = EndpointId::from_bytes([0xff; 32]);
        let scope = [0xab; 32];
        let mut neighbors = BTreeSet::new();
        let n1 = EndpointId::from_bytes([0x01; 32]);
        let n2 = EndpointId::from_bytes([0x02; 32]);
        neighbors.insert(n1);
        neighbors.insert(n2);

        let mut all_peers = Vec::new();
        for i in 0_u32..1_500 {
            let mut raw = [0_u8; 32];
            raw[..4].copy_from_slice(&i.to_be_bytes());
            all_peers.push(EndpointId::from_bytes(raw));
        }

        let selected =
            select_lag_recovery_peers(local, &scope, &neighbors, all_peers, &BTreeMap::new());
        assert!(selected.contains(&n1));
        assert!(selected.contains(&n2));
        assert_eq!(selected.len(), neighbors.len() + MAX_GOSSIP_BOOTSTRAP_PEERS);
    }

    #[test]
    fn sync_hint_decode_rejects_giant_and_32bit_wrapping_array_lengths() {
        for declared_len in [
            (MAX_RESOURCES_PER_HINT as u64) + 1,
            (1_u64 << 32) + 1,
            u64::MAX,
        ] {
            let mut enc = Encoder::default();
            enc.array(3);
            SchemaVersion.encode(&mut enc);
            enc.unsigned(1); // ResourcesUpdated
            enc.array(declared_len);
            let err = SyncHintKind::from_canonical_bytes(&enc.into_bytes()).unwrap_err();
            assert_eq!(err, DecodeError::InvalidValue);
        }
    }
}
