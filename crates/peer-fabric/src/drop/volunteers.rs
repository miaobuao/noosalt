//! Equal-peer decentralized BlindDrop volunteer discovery (Gossip + PEX + local persistence).
//!
//! No official custodian or central directory is required:
//! - Nodes enter the public [`blind_volunteer_topic_id`] gossip overlay via any peer they have
//!   met (device pairing, any Space, LAN discovery, locally persisted volunteers, or optional
//!   replaceable seeds).
//! - Any opt-in desktop/CLI node broadcasts a self-signed [`BlindVolunteerCardV1`] with
//!   lightweight BLAKE3 PoW (blocking Sybil floods). Its `volunteer_vk` is pinned per `endpoint`
//!   so third parties cannot forge `Draining`/`Off` griefing updates.
//! - On [`MeshEvent::NeighborUp`], peers exchange bounded `PeerExchange` snapshots (PEX) so
//!   volunteers discovered in one Space propagate cleanly across unrelated Spaces and survive
//!   reboots via `FabricBucket::DropVolunteers`.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use node_substrate::{
    DecodeError, Decoder, Ed25519PublicKey, Ed25519Signature, Encoder, EndpointId, FabricKvOp,
    NodeError, SchemaVersion, SigningKeyPair, TopicId, WireValue, domain_separated_hash,
    verify_ed25519,
};
use zeroize::Zeroizing;

use super::bucket::{DropCandidate, has_leading_zero_bits};
use super::wire::BlindDropCustodianMode;
use crate::engine::{FabricBucket, SCAN_PAGE_LIMIT};
use crate::wire::StorageClass;

const PURPOSE_BLIND_VOLUNTEER_TOPIC: &[u8] = b"spacekernel/blind-volunteers-topic/v1";
const PURPOSE_BLIND_VOLUNTEER_SIG: &[u8] = b"spacekernel/blind-volunteer-sig/v1";
const PURPOSE_BLIND_VOLUNTEER_POW: &[u8] = b"spacekernel/blind-volunteer-pow/v1";
pub(crate) const SEALED_KEY_VOLUNTEER_SIGNER: &[u8] = b"blind_volunteer_signer_v1";

/// PoW difficulty for volunteer cards (12 leading zero bits; ~4K BLAKE3 hashes, < 1 ms).
pub const DEFAULT_VOLUNTEER_POW_BITS: u8 = 12;
/// Hard bound on locally tracked volunteers (blocks memory/KV exhaustion).
pub const MAX_KNOWN_VOLUNTEERS: usize = 256;
/// Hard bound on cards per single PEX gossip frame.
pub const MAX_PEX_CARDS: usize = 16;
/// Hard bound on address hints per volunteer card.
const MAX_VOLUNTEER_ADDRS: usize = 8;
/// Stale volunteer eviction horizon (24h monotonic).
const VOLUNTEER_STALE_MS: u64 = 24 * 60 * 60 * 1000;
/// Periodic re-announce interval for active volunteers (3 min monotonic).
const VOLUNTEER_REANNOUNCE_INTERVAL_MS: u64 = 180_000;

/// Public equal-peer gossip topic for BlindDrop volunteer discovery & PEX.
pub fn blind_volunteer_topic_id() -> TopicId {
    TopicId::from_bytes(domain_separated_hash(PURPOSE_BLIND_VOLUNTEER_TOPIC, &[]))
}

fn compute_volunteer_pow_hash(
    endpoint: EndpointId,
    volunteer_vk: Ed25519PublicKey,
    seq: u64,
    pow_nonce: u64,
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_BLIND_VOLUNTEER_POW,
        &[
            endpoint.as_bytes(),
            volunteer_vk.as_bytes(),
            &seq.to_be_bytes(),
            &pow_nonce.to_be_bytes(),
        ],
    )
}

pub fn verify_volunteer_pow(
    endpoint: EndpointId,
    volunteer_vk: Ed25519PublicKey,
    seq: u64,
    pow_nonce: u64,
    difficulty_bits: u8,
) -> bool {
    let hash = compute_volunteer_pow_hash(endpoint, volunteer_vk, seq, pow_nonce);
    has_leading_zero_bits(&hash, difficulty_bits)
}

pub fn solve_volunteer_pow(
    endpoint: EndpointId,
    volunteer_vk: Ed25519PublicKey,
    seq: u64,
    difficulty_bits: u8,
) -> u64 {
    let mut nonce = 0u64;
    loop {
        if verify_volunteer_pow(endpoint, volunteer_vk, seq, nonce, difficulty_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Self-authenticated equal-peer volunteer announcement card (contains zero Space or User identity).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindVolunteerCardV1 {
    pub endpoint: EndpointId,
    pub storage_class: StorageClass,
    pub mode: BlindDropCustodianMode,
    pub seq: u64,
    pub addrs: Vec<String>,
    pub volunteer_vk: Ed25519PublicKey,
    pub pow_nonce: u64,
    pub sig: Ed25519Signature,
}

impl BlindVolunteerCardV1 {
    fn signable_bytes(
        endpoint: EndpointId,
        storage_class: StorageClass,
        mode: BlindDropCustodianMode,
        seq: u64,
        addrs: &[String],
        volunteer_vk: Ed25519PublicKey,
        pow_nonce: u64,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(8);
        SchemaVersion.encode(&mut enc);
        endpoint.encode(&mut enc);
        storage_class.encode(&mut enc);
        mode.encode(&mut enc);
        enc.unsigned(seq);
        enc.array(addrs.len() as u64);
        for addr in addrs {
            enc.text(addr);
        }
        volunteer_vk.encode(&mut enc);
        enc.unsigned(pow_nonce);
        enc.into_bytes()
    }

    pub fn sign_with_pow_nonce(
        endpoint: EndpointId,
        storage_class: StorageClass,
        mode: BlindDropCustodianMode,
        seq: u64,
        addrs: Vec<String>,
        pow_nonce: u64,
        signer: &SigningKeyPair,
    ) -> Self {
        let bounded_addrs: Vec<String> = addrs
            .into_iter()
            .filter(|a| !a.is_empty() && a.len() <= 256)
            .take(MAX_VOLUNTEER_ADDRS)
            .collect();
        let volunteer_vk = signer.verifying_key();
        let msg = Self::signable_bytes(
            endpoint,
            storage_class,
            mode,
            seq,
            &bounded_addrs,
            volunteer_vk,
            pow_nonce,
        );
        let sig = signer.sign(PURPOSE_BLIND_VOLUNTEER_SIG, &msg);
        Self {
            endpoint,
            storage_class,
            mode,
            seq,
            addrs: bounded_addrs,
            volunteer_vk,
            pow_nonce,
            sig,
        }
    }

    pub fn sign(
        endpoint: EndpointId,
        storage_class: StorageClass,
        mode: BlindDropCustodianMode,
        seq: u64,
        addrs: Vec<String>,
        signer: &SigningKeyPair,
    ) -> Self {
        let volunteer_vk = signer.verifying_key();
        let pow_nonce =
            solve_volunteer_pow(endpoint, volunteer_vk, seq, DEFAULT_VOLUNTEER_POW_BITS);
        Self::sign_with_pow_nonce(endpoint, storage_class, mode, seq, addrs, pow_nonce, signer)
    }

    /// Verifies cryptographic signature, bounded addresses, non-Ephemeral storage class, and PoW.
    pub fn verify(&self) -> bool {
        if self.storage_class == StorageClass::Ephemeral || self.addrs.len() > MAX_VOLUNTEER_ADDRS {
            return false;
        }
        if !verify_volunteer_pow(
            self.endpoint,
            self.volunteer_vk,
            self.seq,
            self.pow_nonce,
            DEFAULT_VOLUNTEER_POW_BITS,
        ) {
            return false;
        }
        let msg = Self::signable_bytes(
            self.endpoint,
            self.storage_class,
            self.mode,
            self.seq,
            &self.addrs,
            self.volunteer_vk,
            self.pow_nonce,
        );
        verify_ed25519(
            &self.volunteer_vk,
            PURPOSE_BLIND_VOLUNTEER_SIG,
            &msg,
            &self.sig,
        )
        .is_ok()
    }
}

impl WireValue for BlindVolunteerCardV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.endpoint.encode(encoder);
        self.storage_class.encode(encoder);
        self.mode.encode(encoder);
        encoder.unsigned(self.seq);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
        self.volunteer_vk.encode(encoder);
        encoder.unsigned(self.pow_nonce);
        self.sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let mode = BlindDropCustodianMode::decode(decoder)?;
        let seq = decoder.unsigned()?;
        let n_addrs = decoder.bounded_array_len_max(MAX_VOLUNTEER_ADDRS)?;
        let mut addrs = Vec::with_capacity(n_addrs);
        for _ in 0..n_addrs {
            addrs.push(decoder.text(256)?);
        }
        let volunteer_vk = Ed25519PublicKey::decode(decoder)?;
        let pow_nonce = decoder.unsigned()?;
        let sig = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            endpoint,
            storage_class,
            mode,
            seq,
            addrs,
            volunteer_vk,
            pow_nonce,
            sig,
        })
    }
}

/// Wire frame exchanged on [`blind_volunteer_topic_id`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindVolunteerGossipV1 {
    Announce(Box<BlindVolunteerCardV1>),
    PeerExchange(Vec<BlindVolunteerCardV1>),
}

impl WireValue for BlindVolunteerGossipV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Announce(card) => {
                encoder.unsigned(0);
                card.encode(encoder);
            }
            Self::PeerExchange(cards) => {
                encoder.unsigned(1);
                encoder.array(cards.len() as u64);
                for card in cards {
                    card.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Announce(Box::new(BlindVolunteerCardV1::decode(
                decoder,
            )?))),
            1 => {
                let len = decoder.bounded_array_len_max(MAX_PEX_CARDS)?;
                let mut cards = Vec::with_capacity(len);
                for _ in 0..len {
                    cards.push(BlindVolunteerCardV1::decode(decoder)?);
                }
                Ok(Self::PeerExchange(cards))
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Sealed local volunteer identity seed + monotonic sequence counter (`NS_SEALED_LOCAL_KV`).
struct PersistedVolunteerSigner {
    seed: Zeroizing<[u8; 32]>,
    seq: u64,
}

impl WireValue for PersistedVolunteerSigner {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(self.seed.as_slice());
        encoder.unsigned(self.seq);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let seed = Zeroizing::new(decoder.fixed_bytes()?);
        let seq = decoder.unsigned()?;
        Ok(Self { seed, seq })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StoredVolunteerEntry {
    pub card: BlindVolunteerCardV1,
    pub last_seen_mono_ms: u64,
}

#[derive(Clone, Debug)]
pub(crate) enum VolunteerIngestAction {
    Ignored,
    PersistActive {
        card: BlindVolunteerCardV1,
        evicted: Option<EndpointId>,
    },
    RemoveInactive {
        endpoint: EndpointId,
    },
}

#[derive(Default)]
pub(crate) struct VolunteerDirectoryState {
    pub local_seed: Zeroizing<[u8; 32]>,
    pub local_seed_initialized: bool,
    pub local_seq: u64,
    pub last_announced_mono_ms: Option<u64>,
    pub last_announced_mode: Option<BlindDropCustodianMode>,
    pub announce_enabled: bool,
    pub local_card: Option<BlindVolunteerCardV1>,
    pub cards: BTreeMap<EndpointId, StoredVolunteerEntry>,
    pub topic_joined: bool,
    pub joined_peers: BTreeSet<EndpointId>,
}

impl VolunteerDirectoryState {
    pub fn ingest_card(
        &mut self,
        self_endpoint: EndpointId,
        card: BlindVolunteerCardV1,
        now_mono_ms: u64,
    ) -> VolunteerIngestAction {
        if card.endpoint == self_endpoint || !card.verify() {
            return VolunteerIngestAction::Ignored;
        }
        if let Some(existing) = self.cards.get(&card.endpoint) {
            let stale = now_mono_ms.saturating_sub(existing.last_seen_mono_ms) > VOLUNTEER_STALE_MS;
            if existing.card.volunteer_vk != card.volunteer_vk && !stale {
                return VolunteerIngestAction::Ignored;
            }
            if existing.card.volunteer_vk == card.volunteer_vk && card.seq < existing.card.seq {
                return VolunteerIngestAction::Ignored;
            }
            if existing.card.volunteer_vk == card.volunteer_vk
                && card.seq == existing.card.seq
                && card.mode == existing.card.mode
            {
                if let Some(entry) = self.cards.get_mut(&card.endpoint) {
                    entry.last_seen_mono_ms = now_mono_ms;
                }
                return VolunteerIngestAction::Ignored;
            }
        }

        let ep = card.endpoint;
        if card.mode != BlindDropCustodianMode::Active {
            // Retain in-memory tombstone with pinned `volunteer_vk` & `seq` so stale Active cards
            // from lagging peers cannot resurrect a draining/stopped volunteer.
            self.cards.insert(
                ep,
                StoredVolunteerEntry {
                    card,
                    last_seen_mono_ms: now_mono_ms,
                },
            );
            return VolunteerIngestAction::RemoveInactive { endpoint: ep };
        }

        let mut evicted = None;
        if !self.cards.contains_key(&ep) && self.cards.len() >= MAX_KNOWN_VOLUNTEERS {
            // Prefer evicting inactive tombstones first, otherwise oldest seen entry.
            let victim = self
                .cards
                .iter()
                .filter(|(_, v)| v.card.mode != BlindDropCustodianMode::Active)
                .min_by_key(|(_, v)| v.last_seen_mono_ms)
                .or_else(|| self.cards.iter().min_by_key(|(_, v)| v.last_seen_mono_ms))
                .map(|(&k, _)| k);
            if let Some(v) = victim {
                self.cards.remove(&v);
                evicted = Some(v);
            }
        }
        self.cards.insert(
            ep,
            StoredVolunteerEntry {
                card: card.clone(),
                last_seen_mono_ms: now_mono_ms,
            },
        );
        VolunteerIngestAction::PersistActive { card, evicted }
    }

    pub fn active_candidates(&self) -> Vec<DropCandidate> {
        self.cards
            .values()
            .filter(|entry| entry.card.mode == BlindDropCustodianMode::Active)
            .map(|entry| DropCandidate {
                endpoint: entry.card.endpoint,
                storage_class: entry.card.storage_class,
                is_in_audience: false,
            })
            .collect()
    }

    pub fn has_active_volunteers(&self) -> bool {
        self.cards
            .values()
            .any(|entry| entry.card.mode == BlindDropCustodianMode::Active)
    }

    pub fn pex_snapshot(&self, limit: usize) -> Vec<BlindVolunteerCardV1> {
        let cap = limit.min(MAX_PEX_CARDS);
        let mut out = Vec::with_capacity(cap);
        if let Some(ref own) = self.local_card
            && own.mode == BlindDropCustodianMode::Active
            && out.len() < cap
        {
            out.push(own.clone());
        }
        let mut actives: Vec<&StoredVolunteerEntry> = self
            .cards
            .values()
            .filter(|e| e.card.mode == BlindDropCustodianMode::Active)
            .collect();
        actives.sort_by(|a, b| {
            b.last_seen_mono_ms
                .cmp(&a.last_seen_mono_ms)
                .then_with(|| a.card.endpoint.cmp(&b.card.endpoint))
        });
        for entry in actives {
            if out.len() >= cap {
                break;
            }
            out.push(entry.card.clone());
        }
        out
    }
}

impl crate::engine::FabricNode {
    /// Hydrates or initializes the local volunteer Ed25519 signer seed inside AEAD-sealed
    /// local KV (`NS_SEALED_LOCAL_KV`). Safe to call while locked/uninitialized (no-op until
    /// unlock or identity creation).
    pub(crate) async fn ensure_volunteer_signer_hydrated(
        &self,
    ) -> Result<(), crate::engine::FabricError> {
        if self
            .drop
            .lock()
            .is_ok_and(|st| st.volunteers.local_seed_initialized)
        {
            return Ok(());
        }
        let persisted_signer = match self
            .node
            .get_sealed_local_kv(SEALED_KEY_VOLUNTEER_SIGNER)
            .await
        {
            Ok(Some(raw)) => PersistedVolunteerSigner::from_canonical_bytes(&raw).ok(),
            Ok(None) => None,
            Err(NodeError::Locked) => return Ok(()),
            Err(err) => return Err(err.into()),
        };

        let (seed, seq, need_persist_signer) = match persisted_signer {
            Some(s) => (s.seed, s.seq, false),
            None => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *fresh);
                (fresh, 0, true)
            }
        };
        if need_persist_signer {
            let doc = PersistedVolunteerSigner {
                seed: seed.clone(),
                seq,
            };
            let encoded = Zeroizing::new(doc.to_canonical_bytes());
            match self
                .node
                .put_sealed_local_kv(SEALED_KEY_VOLUNTEER_SIGNER, &encoded)
                .await
            {
                Ok(()) => {}
                Err(NodeError::Locked) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
        if let Ok(mut st) = self.drop.lock()
            && !st.volunteers.local_seed_initialized
        {
            st.volunteers.local_seed = seed;
            st.volunteers.local_seed_initialized = true;
            st.volunteers.local_seq = seq;
        }
        Ok(())
    }

    /// Hydrates locally persisted equal-peer volunteer cards and local volunteer signer state on boot.
    pub(crate) async fn boot_volunteer_directory(&self) -> Result<(), crate::engine::FabricError> {
        let kv = self.node.fabric_kv();
        let now_mono = self.node.env().monotonic_ms();
        self.ensure_volunteer_signer_hydrated().await?;

        let mut loaded_cards = BTreeMap::new();
        let mut cursor = None;
        let self_ep = self.endpoint_id();
        loop {
            let (entries, next) = kv
                .scan_prefix(
                    FabricBucket::DropVolunteers as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                if let Ok(card) = BlindVolunteerCardV1::from_canonical_bytes(&val)
                    && card.endpoint != self_ep
                    && card.mode == BlindDropCustodianMode::Active
                    && card.verify()
                {
                    if !card.addrs.is_empty() {
                        self.node
                            .raw_net()
                            .add_peer_addrs(card.endpoint, card.addrs.clone());
                    }
                    loaded_cards.insert(
                        card.endpoint,
                        StoredVolunteerEntry {
                            card,
                            last_seen_mono_ms: now_mono,
                        },
                    );
                }
            }
            if next.is_none() || loaded_cards.len() >= MAX_KNOWN_VOLUNTEERS {
                break;
            }
            cursor = next;
        }

        if let Ok(mut st) = self.drop.lock() {
            st.volunteers.cards = loaded_cards;
        }
        Ok(())
    }

    /// Returns active volunteer candidates discovered via Gossip/PEX or persisted locally.
    pub fn active_volunteer_candidates(&self) -> Vec<DropCandidate> {
        self.drop
            .lock()
            .map(|st| st.volunteers.active_candidates())
            .unwrap_or_default()
    }

    /// Returns known sanitized address hints for an active volunteer endpoint.
    pub(crate) fn volunteer_addrs(&self, endpoint: EndpointId) -> Vec<String> {
        self.drop
            .lock()
            .ok()
            .and_then(|st| {
                st.volunteers
                    .cards
                    .get(&endpoint)
                    .map(|e| e.card.addrs.clone())
            })
            .unwrap_or_default()
    }

    /// Returns `true` when this node has either explicit blind anchors or Gossip/PEX-discovered
    /// active volunteer custodians available for automatic BlindDrop replication.
    pub fn has_blind_drop_targets(&self) -> bool {
        self.drop
            .lock()
            .map(|st| !st.blind_anchors.is_empty() || st.volunteers.has_active_volunteers())
            .unwrap_or(false)
    }

    /// Joins/updates the equal-peer public volunteer gossip mesh with all newly known peers
    /// (from Spaces, pairing, LAN discovery, persisted volunteers, and optional manifest seeds)
    /// and announces/refreshes this node's own `BlindVolunteerCardV1` when opted in.
    pub async fn reconcile_volunteer_mesh(&self) {
        if !self.is_local_device_unlocked_and_active() {
            return;
        }
        let self_ep = self.endpoint_id();
        let topic = blind_volunteer_topic_id();

        let mut candidate_peers: BTreeSet<EndpointId> =
            self.known_peers_snapshot().into_iter().collect();
        for ep in self.blind_anchors_snapshot() {
            candidate_peers.insert(ep);
        }
        let (should_join, prev_joined, delta_peers): (bool, bool, Vec<EndpointId>) = {
            let Ok(mut st) = self.drop.lock() else {
                return;
            };
            for &ep in st.volunteers.cards.keys() {
                candidate_peers.insert(ep);
            }
            candidate_peers.remove(&self_ep);
            let delta: Vec<EndpointId> = candidate_peers
                .into_iter()
                .filter(|ep| !st.volunteers.joined_peers.contains(ep))
                .take(8)
                .collect();
            let prev = st.volunteers.topic_joined;
            let join = !prev || !delta.is_empty();
            if join {
                st.volunteers.topic_joined = true;
                for &ep in &delta {
                    st.volunteers.joined_peers.insert(ep);
                }
            }
            (join, prev, delta)
        };

        if should_join
            && self
                .node
                .raw_net()
                .join_topic(topic, delta_peers.clone())
                .await
                .is_err()
            && let Ok(mut st) = self.drop.lock()
        {
            st.volunteers.topic_joined = prev_joined;
            for ep in delta_peers {
                st.volunteers.joined_peers.remove(&ep);
            }
        }

        self.maybe_broadcast_local_volunteer_card(false).await;
    }

    /// Builds (or refreshes) this node's signed [`BlindVolunteerCardV1`] for gossip announcement or
    /// optional volunteer directory heartbeat. Returns `None` on Ephemeral nodes or when volunteer
    /// mode was never enabled.
    pub async fn build_local_volunteer_card(&self, force: bool) -> Option<BlindVolunteerCardV1> {
        if !self.is_local_device_unlocked_and_active()
            || self.caps.storage_class == StorageClass::Ephemeral
        {
            return None;
        }
        if self.ensure_volunteer_signer_hydrated().await.is_err() {
            return None;
        }
        let now_mono = self.node.env().monotonic_ms();
        let current_mode = self.blind_drop_custodian_mode();
        let (need_new, seed, next_seq, cached_card) = {
            let Ok(st) = self.drop.lock() else {
                return None;
            };
            if !st.volunteers.local_seed_initialized {
                return None;
            }
            let should_build = if st.volunteers.announce_enabled
                && current_mode == BlindDropCustodianMode::Active
            {
                force
                    || st.volunteers.local_card.is_none()
                    || st.volunteers.last_announced_mode != Some(BlindDropCustodianMode::Active)
                    || st.volunteers.last_announced_mono_ms.is_none_or(|t| {
                        now_mono.saturating_sub(t) >= VOLUNTEER_REANNOUNCE_INTERVAL_MS
                    })
            } else {
                st.volunteers.last_announced_mode == Some(BlindDropCustodianMode::Active)
            };
            if should_build {
                (
                    true,
                    st.volunteers.local_seed.clone(),
                    st.volunteers.local_seq.saturating_add(1),
                    None,
                )
            } else if st.volunteers.announce_enabled
                && current_mode == BlindDropCustodianMode::Active
            {
                (
                    false,
                    Zeroizing::new([0u8; 32]),
                    0,
                    st.volunteers.local_card.clone(),
                )
            } else {
                (false, Zeroizing::new([0u8; 32]), 0, None)
            }
        };
        if !need_new {
            return cached_card;
        }

        let signer = SigningKeyPair::from_seed(*seed);
        let addrs = crate::ceremonies::sanitize_ceremony_addrs(self.node.raw_net().local_addrs());
        let card = BlindVolunteerCardV1::sign(
            self.endpoint_id(),
            self.caps.storage_class,
            current_mode,
            next_seq,
            addrs,
            &signer,
        );
        let doc = PersistedVolunteerSigner {
            seed,
            seq: next_seq,
        };
        let encoded = Zeroizing::new(doc.to_canonical_bytes());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort sealed persistence of monotonic volunteer card sequence"
        )]
        let _ = self
            .node
            .put_sealed_local_kv(SEALED_KEY_VOLUNTEER_SIGNER, &encoded)
            .await;
        if let Ok(mut st) = self.drop.lock() {
            st.volunteers.local_seq = next_seq;
            st.volunteers.last_announced_mono_ms = Some(now_mono);
            st.volunteers.last_announced_mode = Some(current_mode);
            st.volunteers.local_card = Some(card.clone());
        }
        Some(card)
    }

    /// Broadcasts this node's signed [`BlindVolunteerCardV1`] on the equal-peer volunteer mesh
    /// when `force` is true (policy toggle) or when the re-announce interval elapsed.
    pub(crate) async fn maybe_broadcast_local_volunteer_card(&self, force: bool) {
        if !self.is_local_device_unlocked_and_active()
            || self.caps.storage_class == StorageClass::Ephemeral
        {
            return;
        }
        if self.ensure_volunteer_signer_hydrated().await.is_err() {
            return;
        }
        let now_mono = self.node.env().monotonic_ms();
        let current_mode = self.blind_drop_custodian_mode();
        let should_broadcast = {
            let Ok(st) = self.drop.lock() else {
                return;
            };
            if !st.volunteers.local_seed_initialized {
                return;
            }
            if st.volunteers.announce_enabled && current_mode == BlindDropCustodianMode::Active {
                force
                    || st.volunteers.last_announced_mode != Some(BlindDropCustodianMode::Active)
                    || st.volunteers.last_announced_mono_ms.is_none_or(|t| {
                        now_mono.saturating_sub(t) >= VOLUNTEER_REANNOUNCE_INTERVAL_MS
                    })
            } else {
                st.volunteers.last_announced_mode == Some(BlindDropCustodianMode::Active)
            }
        };
        if !should_broadcast {
            return;
        }
        let Some(card) = self.build_local_volunteer_card(true).await else {
            return;
        };

        let frame = BlindVolunteerGossipV1::Announce(Box::new(card));
        let topic = blind_volunteer_topic_id();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort volunteer gossip announcement"
        )]
        let _ = self
            .node
            .raw_net()
            .broadcast(topic, Bytes::from(frame.to_canonical_bytes()))
            .await;
    }

    /// Handles a `NeighborUp` event on [`blind_volunteer_topic_id`] by sharing a bounded PEX snapshot.
    pub(crate) async fn handle_volunteer_neighbor_up(&self, peer: EndpointId) {
        if !self.is_local_device_unlocked_and_active() || peer == self.endpoint_id() {
            return;
        }
        let snapshot = self
            .drop
            .lock()
            .map(|st| st.volunteers.pex_snapshot(MAX_PEX_CARDS))
            .unwrap_or_default();
        if snapshot.is_empty() {
            return;
        }
        let frame = BlindVolunteerGossipV1::PeerExchange(snapshot);
        let topic = blind_volunteer_topic_id();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort volunteer PEX broadcast on neighbor up"
        )]
        let _ = self
            .node
            .raw_net()
            .broadcast(topic, Bytes::from(frame.to_canonical_bytes()))
            .await;
    }

    /// Verifies and ingests a batch of externally fetched self-signed [`BlindVolunteerCardV1`]
    /// records (e.g. from an optional cold-start volunteer directory snapshot) using the exact same
    /// PoW, Ed25519, key-pinning, and persistence rules as Gossip/PEX.
    pub async fn ingest_external_volunteer_cards(&self, cards: Vec<BlindVolunteerCardV1>) -> usize {
        if !self.is_local_device_unlocked_and_active() || cards.is_empty() {
            return 0;
        }
        let self_ep = self.endpoint_id();
        let now_mono = self.node.env().monotonic_ms();
        let mut kv_ops = Vec::new();
        let mut newly_active_peers = Vec::new();
        let mut changed = 0usize;

        {
            let Ok(mut st) = self.drop.lock() else {
                return 0;
            };
            for card in cards {
                match st.volunteers.ingest_card(self_ep, card, now_mono) {
                    VolunteerIngestAction::Ignored => {}
                    VolunteerIngestAction::PersistActive { card, evicted } => {
                        changed += 1;
                        if let Some(ev) = evicted {
                            kv_ops.push(FabricKvOp::Delete {
                                bucket: FabricBucket::DropVolunteers as u8,
                                key: ev.as_bytes().to_vec(),
                            });
                        }
                        if !card.addrs.is_empty() {
                            self.node
                                .raw_net()
                                .add_peer_addrs(card.endpoint, card.addrs.clone());
                        }
                        if !st.volunteers.joined_peers.contains(&card.endpoint) {
                            st.volunteers.joined_peers.insert(card.endpoint);
                            newly_active_peers.push(card.endpoint);
                        }
                        kv_ops.push(FabricKvOp::Put {
                            bucket: FabricBucket::DropVolunteers as u8,
                            key: card.endpoint.as_bytes().to_vec(),
                            value: Bytes::from(card.to_canonical_bytes()),
                        });
                    }
                    VolunteerIngestAction::RemoveInactive { endpoint } => {
                        changed += 1;
                        kv_ops.push(FabricKvOp::Delete {
                            bucket: FabricBucket::DropVolunteers as u8,
                            key: endpoint.as_bytes().to_vec(),
                        });
                    }
                }
            }
        }

        if !kv_ops.is_empty() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort persistence of discovered BlindDrop volunteers"
            )]
            let _ = self.node.fabric_kv().commit(kv_ops).await;
        }
        if !newly_active_peers.is_empty() {
            for chunk in newly_active_peers.chunks(8) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort join of newly discovered volunteer peers"
                )]
                let _ = self
                    .node
                    .raw_net()
                    .join_topic(blind_volunteer_topic_id(), chunk.to_vec())
                    .await;
            }
        }
        if changed > 0
            && let Some(fabric) = self.weak_self().upgrade()
        {
            drop(n0_future::task::spawn(async move {
                fabric.reconcile_drop_subscriptions().await;
            }));
        }
        changed
    }

    /// Handles an inbound gossip message on [`blind_volunteer_topic_id`].
    pub(crate) async fn handle_volunteer_gossip_message(&self, frame: &[u8]) {
        if !self.is_local_device_unlocked_and_active() {
            return;
        }
        let Ok(msg) = BlindVolunteerGossipV1::from_canonical_bytes(frame) else {
            return;
        };
        let cards = match msg {
            BlindVolunteerGossipV1::Announce(card) => vec![*card],
            BlindVolunteerGossipV1::PeerExchange(list) => list,
        };
        let _ = self.ingest_external_volunteer_cards(cards).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_volunteer_card_deterministic_cbor_vector_verifies() {
        let ep = EndpointId::from_bytes([0x11; 32]);
        let signer = SigningKeyPair::from_seed([0x22; 32]);
        let card = BlindVolunteerCardV1::sign(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            7,
            vec!["https://relay.example.com/".to_owned()],
            &signer,
        );
        assert!(card.verify());
        let raw = card.to_canonical_bytes();
        let decoded = BlindVolunteerCardV1::from_canonical_bytes(&raw).expect("roundtrip");
        assert_eq!(decoded, card);
    }
}
