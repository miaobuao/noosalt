//! Decentralized Blind Kademlia DHT for self-certifying `BlindDrop` custodian discovery.
//!
//! Security & scalability invariants:
//! - S/Kademlia static 16-bit BLAKE3 PoW bound strictly to `EndpointId`:
//!   `dht_node_id = BLAKE3("spacekernel/blind-dht-node-id/v1" || endpoint || dht_pow_nonce_be)`.
//!   Solved once per node and persisted in `FabricBucket::Meta` across reboots.
//! - Self-authenticated [`BlindDhtNodeCardV1`] with TOFU `card_vk` pinning per `EndpointId`
//!   (blocking forged third-party `Draining`/`Off` griefing updates).
//! - Strict server vs client-only role separation: only unlocked non-`Ephemeral` nodes in
//!   `BlindDropCustodianMode::Active` participate as DHT routing servers (`is_dht_server()`).
//!   Mobile, Web/WASM, `Ephemeral`, `Off`, and `Draining` nodes stay strictly client-only
//!   (send `sender_card: None` on outbound RPCs, never enter remote routing tables, and keep
//!   only a bounded read-only [`ClientDhtCache`]).
//! - S/Kademlia anti-eclipse subnet diversity: enforces `<= 2` contacts per `/24` IPv4 or `/48`
//!   IPv6 prefix per k-bucket, `<= 8` globally, and `<= 10` unverified/relay-only contacts per
//!   k-bucket, using authoritative `RawConnection::remote_ip()` whenever connected directly.
//! - Iterative concurrent `FIND_NODE` (`alpha = 3`, `k = 20`) over dedicated
//!   `ConnectionPreambleV1::BlindDrop(DhtPing | DhtFindNode)` streams under the `ControlRpc` pool.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use bytes::Bytes;
use n0_future::join_all;
use node_substrate::{
    CanonicalSubnetPrefix, DecodeError, Decoder, Ed25519PublicKey, Ed25519Signature, Encoder,
    EndpointId, FabricKvOp, HalError, NodeError, SchemaVersion, SigningKeyPair, WireValue,
    domain_separated_hash, extract_public_ip_from_addrs, normalize_ip, verify_ed25519,
};
use zeroize::Zeroizing;

use super::bucket::{DropBucketId, has_leading_zero_bits, leading_zero_bits};
use super::wire::{BlindDropCustodianMode, BlindDropStreamKind};
use crate::engine::{FabricBucket, PREAMBLE_TIMEOUT_MS, SCAN_PAGE_LIMIT};
use crate::wire::StorageClass;

pub const PURPOSE_BLIND_DHT_NODE_ID: &[u8] = b"spacekernel/blind-dht-node-id/v1";
pub const PURPOSE_BLIND_DHT_ID_POW: &[u8] = b"spacekernel/blind-dht-id-pow/v1";
pub const PURPOSE_BLIND_DHT_CARD_SIG: &[u8] = b"spacekernel/blind-dht-card-sig/v1";

/// S/Kademlia static PoW difficulty bound to `EndpointId` (16 leading zero bits).
pub const DEFAULT_DHT_ID_POW_BITS: u8 = 16;
/// Maximum transport address hints in a single [`BlindDhtNodeCardV1`].
pub const MAX_DHT_CARD_ADDRS: usize = 8;
/// Maximum UTF-8 byte length for a single address hint in [`BlindDhtNodeCardV1`].
pub const MAX_DHT_CARD_ADDR_BYTES: usize = 256;
/// Hard byte cap for a canonical CBOR-encoded [`BlindDhtNodeCardV1`].
pub const MAX_DHT_CARD_BYTES: usize = 4096;

/// Kademlia k-bucket width (`k = 20`).
pub const DHT_K: usize = 20;
/// Kademlia iterative lookup concurrency (`alpha = 3`).
pub const DHT_ALPHA: usize = 3;
/// Default BlindDrop replication fanout (`k = 3` closest custodians).
pub const DHT_DEFAULT_REPLICATION_K: usize = 3;
/// Maximum contacts sharing a canonical public `/24` (IPv4) or `/48` (IPv6) subnet in one k-bucket.
pub const MAX_CONTACTS_PER_SUBNET_PER_BUCKET: usize = 2;
/// Maximum contacts sharing a canonical public `/24` (IPv4) or `/48` (IPv6) subnet across the table.
pub const MAX_CONTACTS_PER_SUBNET_GLOBAL: usize = 8;
/// Maximum relay-only / non-public-IP contacts permitted inside a single k-bucket.
pub const MAX_UNVERIFIED_SUBNET_PER_BUCKET: usize = 10;
/// Maximum iterative `FIND_NODE` rounds per lookup.
pub const MAX_LOOKUP_ROUNDS: usize = 16;
/// Maximum total RPC queries issued during one iterative `FIND_NODE` lookup.
pub const MAX_LOOKUP_QUERIES: usize = 48;
/// Hard bound on read-only local server cache maintained by client-only nodes.
pub const MAX_CLIENT_DHT_CACHE: usize = 128;
/// Maximum unverified (relay-only / non-public observed IP) contacts in [`ClientDhtCache`].
pub const MAX_UNVERIFIED_CLIENT_DHT_CACHE: usize = MAX_CLIENT_DHT_CACHE / 2;

pub(crate) const SEALED_KEY_DHT_CARD_SIGNER: &[u8] = b"blind_dht_card_signer_v1";
pub(crate) const FABRIC_META_KEY_DHT_POW_NONCE: &[u8] = b"blind_dht_pow_nonce_v1";

const NUM_KBUCKETS: usize = 256;
/// Stale contact horizon for TOFU key rotation & eviction (24h monotonic).
const DHT_CONTACT_STALE_MS: u64 = 24 * 60 * 60 * 1000;
/// Minimum grace window before probing a healthy incumbent in a full bucket (60s monotonic).
const DHT_LIVENESS_GRACE_MS: u64 = 60_000;
/// Periodic bucket refresh interval (15 min monotonic).
const DHT_BUCKET_REFRESH_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Periodic local card refresh interval (3 min monotonic).
const DHT_CARD_REFRESH_INTERVAL_MS: u64 = 180_000;
/// Bounded wire frame cap for DHT RPC requests & responses (128 KiB).
const MAX_DHT_RPC_FRAME_BYTES: usize = 128 * 1024;
/// Bounded size for the TOFU `card_vk` pin table.
const MAX_PINNED_CARD_VKS: usize = 4_096;
/// Consecutive RPC failures before evicting an unreachable contact.
const MAX_CONSECUTIVE_FAILURES: u8 = 3;
/// Bounded per-mailbox subscription custodian lookup cache cap.
const MAX_MAILBOX_CUSTODIAN_CACHE_ENTRIES: usize = 512;
/// Maximum concurrent detached background ping-before-evict liveness probes.
const MAX_CONCURRENT_DHT_EVICT_PROBES: usize = 8;

fn is_valid_dht_card_addr(addr: &str) -> bool {
    !addr.is_empty()
        && addr.len() <= MAX_DHT_CARD_ADDR_BYTES
        && !addr.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

/// 256-bit Kademlia node/target identifier.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DhtNodeId([u8; 32]);

impl DhtNodeId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn from_bucket_id(bucket: DropBucketId) -> Self {
        Self(*bucket.as_bytes())
    }

    /// Computes the 256-bit Kademlia XOR distance between `self` and `other`.
    pub fn xor_distance(&self, other: &Self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for ((dst, &a), &b) in out.iter_mut().zip(self.0.iter()).zip(other.0.iter()) {
            *dst = a ^ b;
        }
        out
    }

    /// Returns the k-bucket index in `0..256` (`255 - leading_zeros(self ^ other)`), or `None`
    /// when `self == other`. Bucket `0` is closest (255 leading zeros); bucket `255` is farthest.
    pub fn bucket_index(&self, other: &Self) -> Option<usize> {
        let dist = self.xor_distance(other);
        let lz = usize::try_from(leading_zero_bits(&dist)).unwrap_or(256);
        if lz >= NUM_KBUCKETS {
            None
        } else {
            Some((NUM_KBUCKETS - 1) - lz)
        }
    }

    /// Deterministically constructs a target `DhtNodeId` falling strictly into `bucket_idx`
    /// relative to `self`, using `entropy` for the lower suffix bits.
    pub fn random_in_bucket(&self, bucket_idx: usize, entropy: [u8; 32]) -> Option<Self> {
        if bucket_idx >= NUM_KBUCKETS {
            return None;
        }
        let lz = (NUM_KBUCKETS - 1) - bucket_idx;
        let byte_idx = lz / 8;
        let bit_in_byte = 7 - (lz % 8);
        let mut dist = [0u8; 32];
        // Set the exact discriminating MSB bit to 1, randomize all less-significant bits.
        let lower_mask = (1u8 << bit_in_byte).wrapping_sub(1);
        dist[byte_idx] = (1u8 << bit_in_byte) | (entropy[byte_idx] & lower_mask);
        dist[(byte_idx + 1)..32].copy_from_slice(&entropy[(byte_idx + 1)..32]);
        let mut target = [0u8; 32];
        for ((dst, &a), &b) in target.iter_mut().zip(self.0.iter()).zip(dist.iter()) {
            *dst = a ^ b;
        }
        Some(Self(target))
    }
}

impl fmt::Debug for DhtNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DhtNodeId({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl WireValue for DhtNodeId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Computes the S/Kademlia static PoW hash strictly bound to `(endpoint, dht_pow_nonce)`.
pub fn compute_dht_id_pow_hash(endpoint: EndpointId, dht_pow_nonce: u64) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_BLIND_DHT_ID_POW,
        &[endpoint.as_bytes(), &dht_pow_nonce.to_be_bytes()],
    )
}

/// Verifies that `compute_dht_id_pow_hash(endpoint, dht_pow_nonce)` has at least `min_bits`
/// leading zero bits.
pub fn verify_dht_id_pow(endpoint: EndpointId, dht_pow_nonce: u64, min_bits: u8) -> bool {
    if min_bits == 0 {
        return true;
    }
    let hash = compute_dht_id_pow_hash(endpoint, dht_pow_nonce);
    has_leading_zero_bits(&hash, min_bits)
}

/// Solves a deterministic S/Kademlia static PoW nonce bound to `endpoint`.
pub fn solve_dht_id_pow(endpoint: EndpointId, min_bits: u8) -> u64 {
    if min_bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        if verify_dht_id_pow(endpoint, nonce, min_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Derives a node's Kademlia [`DhtNodeId`] deterministically from `(endpoint, dht_pow_nonce)`.
pub fn derive_dht_node_id(endpoint: EndpointId, dht_pow_nonce: u64) -> DhtNodeId {
    DhtNodeId::from_bytes(domain_separated_hash(
        PURPOSE_BLIND_DHT_NODE_ID,
        &[endpoint.as_bytes(), &dht_pow_nonce.to_be_bytes()],
    ))
}

/// Self-authenticated equal-peer Blind Kademlia DHT node card (zero Space or User identity).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindDhtNodeCardV1 {
    pub endpoint: EndpointId,
    pub storage_class: StorageClass,
    pub mode: BlindDropCustodianMode,
    pub seq: u64,
    pub addrs: Vec<String>,
    pub card_vk: Ed25519PublicKey,
    pub dht_pow_nonce: u64,
    pub sig: Ed25519Signature,
}

impl BlindDhtNodeCardV1 {
    fn signable_bytes(
        endpoint: EndpointId,
        storage_class: StorageClass,
        mode: BlindDropCustodianMode,
        seq: u64,
        addrs: &[String],
        card_vk: Ed25519PublicKey,
        dht_pow_nonce: u64,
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
        card_vk.encode(&mut enc);
        enc.unsigned(dht_pow_nonce);
        enc.into_bytes()
    }

    pub fn sign_with_pow_nonce(
        endpoint: EndpointId,
        storage_class: StorageClass,
        mode: BlindDropCustodianMode,
        seq: u64,
        addrs: Vec<String>,
        dht_pow_nonce: u64,
        signer: &SigningKeyPair,
    ) -> Self {
        let bounded_addrs: Vec<String> = addrs
            .into_iter()
            .filter(|a| is_valid_dht_card_addr(a))
            .take(MAX_DHT_CARD_ADDRS)
            .collect();
        let card_vk = signer.verifying_key();
        let msg = Self::signable_bytes(
            endpoint,
            storage_class,
            mode,
            seq,
            &bounded_addrs,
            card_vk,
            dht_pow_nonce,
        );
        let sig = signer.sign(PURPOSE_BLIND_DHT_CARD_SIG, &msg);
        Self {
            endpoint,
            storage_class,
            mode,
            seq,
            addrs: bounded_addrs,
            card_vk,
            dht_pow_nonce,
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
        let dht_pow_nonce = solve_dht_id_pow(endpoint, DEFAULT_DHT_ID_POW_BITS);
        Self::sign_with_pow_nonce(
            endpoint,
            storage_class,
            mode,
            seq,
            addrs,
            dht_pow_nonce,
            signer,
        )
    }

    pub fn dht_node_id(&self) -> DhtNodeId {
        derive_dht_node_id(self.endpoint, self.dht_pow_nonce)
    }

    /// Verifies non-zero keys, non-Ephemeral storage class, bounded non-empty addresses,
    /// canonical wire byte cap, 16-bit S/Kademlia static PoW, and Ed25519 signature.
    pub fn verify(&self) -> bool {
        if self.endpoint.as_bytes() == &[0u8; 32]
            || self.card_vk.as_bytes() == &[0u8; 32]
            || self.storage_class == StorageClass::Ephemeral
            || self.addrs.len() > MAX_DHT_CARD_ADDRS
            || !self.addrs.iter().all(|a| is_valid_dht_card_addr(a))
        {
            return false;
        }
        if !verify_dht_id_pow(self.endpoint, self.dht_pow_nonce, DEFAULT_DHT_ID_POW_BITS) {
            return false;
        }
        let msg = Self::signable_bytes(
            self.endpoint,
            self.storage_class,
            self.mode,
            self.seq,
            &self.addrs,
            self.card_vk,
            self.dht_pow_nonce,
        );
        if msg.len() + 66 > MAX_DHT_CARD_BYTES {
            return false;
        }
        verify_ed25519(&self.card_vk, PURPOSE_BLIND_DHT_CARD_SIG, &msg, &self.sig).is_ok()
    }
}

impl WireValue for BlindDhtNodeCardV1 {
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
        self.card_vk.encode(encoder);
        encoder.unsigned(self.dht_pow_nonce);
        self.sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let start_remaining = decoder.remaining_len();
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let mode = BlindDropCustodianMode::decode(decoder)?;
        let seq = decoder.unsigned()?;
        let n_addrs = decoder.bounded_array_len_max(MAX_DHT_CARD_ADDRS)?;
        let mut addrs = Vec::with_capacity(n_addrs);
        for _ in 0..n_addrs {
            let addr = decoder.text(MAX_DHT_CARD_ADDR_BYTES)?;
            if !is_valid_dht_card_addr(&addr) {
                return Err(DecodeError::InvalidValue);
            }
            addrs.push(addr);
        }
        let card_vk = Ed25519PublicKey::decode(decoder)?;
        let dht_pow_nonce = decoder.unsigned()?;
        let sig = Ed25519Signature::decode(decoder)?;
        let consumed = start_remaining.saturating_sub(decoder.remaining_len());
        if consumed > MAX_DHT_CARD_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self {
            endpoint,
            storage_class,
            mode,
            seq,
            addrs,
            card_vk,
            dht_pow_nonce,
            sig,
        })
    }
}

// ==================== DHT Wire RPC Frames ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtPingReq {
    pub sender_card: Option<BlindDhtNodeCardV1>,
}

impl WireValue for DhtPingReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.option(self.sender_card.as_ref());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let sender_card = decoder.option::<BlindDhtNodeCardV1>()?;
        Ok(Self { sender_card })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtPingResp {
    pub responder_card: Option<BlindDhtNodeCardV1>,
}

impl WireValue for DhtPingResp {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.option(self.responder_card.as_ref());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let responder_card = decoder.option::<BlindDhtNodeCardV1>()?;
        Ok(Self { responder_card })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtFindNodeReq {
    pub target: DhtNodeId,
    pub sender_card: Option<BlindDhtNodeCardV1>,
    pub max_results: u8,
}

impl WireValue for DhtFindNodeReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.target.encode(encoder);
        encoder.option(self.sender_card.as_ref());
        encoder.unsigned(u64::from(self.max_results));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let target = DhtNodeId::decode(decoder)?;
        let sender_card = decoder.option::<BlindDhtNodeCardV1>()?;
        let raw_max = decoder.unsigned()?;
        let max_results = u8::try_from(raw_max).map_err(|_| DecodeError::InvalidValue)?;
        if max_results == 0 || usize::from(max_results) > DHT_K {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            target,
            sender_card,
            max_results,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtFindNodeResp {
    pub responder_card: Option<BlindDhtNodeCardV1>,
    pub closest: Vec<BlindDhtNodeCardV1>,
}

impl WireValue for DhtFindNodeResp {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.option(self.responder_card.as_ref());
        encoder.array(self.closest.len() as u64);
        for card in &self.closest {
            card.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let responder_card = decoder.option::<BlindDhtNodeCardV1>()?;
        let len = decoder.bounded_array_len_max(DHT_K)?;
        let mut closest = Vec::with_capacity(len);
        for _ in 0..len {
            closest.push(BlindDhtNodeCardV1::decode(decoder)?);
        }
        Ok(Self {
            responder_card,
            closest,
        })
    }
}

// ==================== Persisted Local DHT Identity & PoW Nonce ====================

struct PersistedDhtCardSigner {
    seed: Zeroizing<[u8; 32]>,
    seq: u64,
}

impl WireValue for PersistedDhtCardSigner {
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

struct PersistedDhtPowNonce {
    endpoint: EndpointId,
    dht_pow_nonce: u64,
}

impl WireValue for PersistedDhtPowNonce {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.unsigned(self.dht_pow_nonce);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let dht_pow_nonce = decoder.unsigned()?;
        Ok(Self {
            endpoint,
            dht_pow_nonce,
        })
    }
}

struct CanonicalIpAddr(IpAddr);

impl WireValue for CanonicalIpAddr {
    fn encode(&self, encoder: &mut Encoder) {
        match normalize_ip(self.0) {
            IpAddr::V4(v4) => encoder.bytes(&v4.octets()),
            IpAddr::V6(v6) => encoder.bytes(&v6.octets()),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.bytes()?;
        match raw.len() {
            4 => {
                let arr: [u8; 4] = raw.try_into().map_err(|_| DecodeError::InvalidValue)?;
                Ok(Self(IpAddr::V4(std::net::Ipv4Addr::from(arr))))
            }
            16 => {
                let arr: [u8; 16] = raw.try_into().map_err(|_| DecodeError::InvalidValue)?;
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(arr));
                if normalize_ip(ip) != ip {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self(ip))
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Durable `FabricBucket::DhtRoutingTable` row (Schema v1) storing the self-authenticated card
/// together with its transport-observed socket IP and live-verification flag so reboot recovery
/// preserves verified subnet diversity without trusting spoofable `card.addrs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedDhtContactV1 {
    pub card: BlindDhtNodeCardV1,
    pub observed_ip: Option<IpAddr>,
    pub verified_live: bool,
}

impl WireValue for PersistedDhtContactV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.card.encode(encoder);
        let opt_ip = self.observed_ip.map(|ip| CanonicalIpAddr(normalize_ip(ip)));
        encoder.option(opt_ip.as_ref());
        encoder.boolean(self.verified_live);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let card = BlindDhtNodeCardV1::decode(decoder)?;
        let observed_ip = decoder.option::<CanonicalIpAddr>()?.map(|c| c.0);
        let verified_live = decoder.boolean()?;
        Ok(Self {
            card,
            observed_ip,
            verified_live,
        })
    }
}

// ==================== Kademlia Routing Table & Read-Only Client Cache ====================

/// Derives effective canonical subnet prefix: observed live socket IP is authoritative when
/// present (never falls back to spoofed `card.addrs`); otherwise falls back to public socket IP
/// in `card.addrs`.
pub fn effective_contact_subnet(
    observed_ip: Option<IpAddr>,
    addrs: &[String],
) -> Option<CanonicalSubnetPrefix> {
    if let Some(ip) = observed_ip {
        return CanonicalSubnetPrefix::from_ip(ip);
    }
    extract_public_ip_from_addrs(addrs).and_then(CanonicalSubnetPrefix::from_ip)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtContact {
    pub card: BlindDhtNodeCardV1,
    pub node_id: DhtNodeId,
    pub observed_ip: Option<IpAddr>,
    /// Authoritative public subnet derived strictly from transport-observed `RawConnection::remote_ip()`.
    /// `None` for relay-only, non-public-IP, or unprobed seed contacts.
    pub observed_subnet: Option<CanonicalSubnetPrefix>,
    /// Unverified public subnet extracted from self-advertised `card.addrs` (additive cap only;
    /// NEVER counts as subnet-verified or relaxes unverified caps).
    pub advertised_subnet: Option<CanonicalSubnetPrefix>,
    pub first_seen_mono_ms: u64,
    pub last_seen_mono_ms: u64,
    pub verified_live: bool,
    pub consecutive_failures: u8,
}

impl DhtContact {
    /// Returns `true` strictly when this contact's public subnet was verified from live socket IP.
    pub const fn is_subnet_verified(&self) -> bool {
        self.observed_subnet.is_some()
    }

    /// Returns the public subnet prefix used for additive `/24`/`/48` collision counting:
    /// observed live IP takes precedence over advertised `card.addrs`.
    pub const fn counted_public_subnet(&self) -> Option<CanonicalSubnetPrefix> {
        match self.observed_subnet {
            Some(p) => Some(p),
            None => self.advertised_subnet,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PinnedCardKey {
    pub card_vk: Ed25519PublicKey,
    pub seq: u64,
    pub last_seen_mono_ms: u64,
    pub active: bool,
    pub verified_live: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DhtIngestAction {
    Ignored,
    UpdatedInPlace,
    PersistActive {
        card: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        verified_live: bool,
        evicted: Option<EndpointId>,
    },
    RemoveInactive {
        endpoint: EndpointId,
    },
    ProbeBeforeEvict {
        incumbent: EndpointId,
        candidate: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MarkAliveOutcome {
    Alive {
        persist: Option<PersistedDhtContactV1>,
    },
    EvictedSubnetCap,
    NotFound,
}

fn trim_pinned_vks(pinned_vks: &mut BTreeMap<EndpointId, PinnedCardKey>) {
    while pinned_vks.len() > MAX_PINNED_CARD_VKS {
        let victim = pinned_vks
            .iter()
            .filter(|(_, p)| !p.active)
            .min_by_key(|(_, p)| p.last_seen_mono_ms)
            .or_else(|| pinned_vks.iter().min_by_key(|(_, p)| p.last_seen_mono_ms))
            .map(|(&ep, _)| ep);
        let Some(ep) = victim else {
            break;
        };
        pinned_vks.remove(&ep);
    }
}

fn check_pinned_card_vk(
    pinned_vks: &BTreeMap<EndpointId, PinnedCardKey>,
    card: &BlindDhtNodeCardV1,
    is_live_rpc: bool,
    now_mono_ms: u64,
) -> bool {
    if let Some(&pinned) = pinned_vks.get(&card.endpoint) {
        let stale = now_mono_ms.saturating_sub(pinned.last_seen_mono_ms) > DHT_CONTACT_STALE_MS;
        if pinned.card_vk != card.card_vk {
            // Unverified cards (e.g., bootstrap directory seeds) MUST NEVER override any pin.
            // A transport-authenticated live RPC (QUIC proved conn.peer() == card.endpoint)
            // supersedes an unverified seed pin; overriding a live-verified pin requires staleness.
            if !is_live_rpc || (pinned.verified_live && !stale) {
                return false;
            }
            return true;
        }
        if card.seq < pinned.seq {
            return false;
        }
        if card.seq == pinned.seq && !pinned.active && card.mode == BlindDropCustodianMode::Active {
            return false;
        }
    }
    true
}

fn next_pin_verified_live(
    pinned_vks: &BTreeMap<EndpointId, PinnedCardKey>,
    card: &BlindDhtNodeCardV1,
    is_live_rpc: bool,
) -> bool {
    is_live_rpc
        || pinned_vks
            .get(&card.endpoint)
            .is_some_and(|p| p.card_vk == card.card_vk && p.verified_live)
}

/// 256-bucket S/Kademlia routing table for active DHT servers (`is_dht_server() == true`).
#[derive(Clone, Debug)]
pub struct KademliaRoutingTable {
    local_id: DhtNodeId,
    buckets: Vec<Vec<DhtContact>>,
    bucket_last_refreshed: Vec<u64>,
    pinned_vks: BTreeMap<EndpointId, PinnedCardKey>,
}

impl KademliaRoutingTable {
    pub fn new(local_id: DhtNodeId) -> Self {
        Self {
            local_id,
            buckets: vec![Vec::new(); NUM_KBUCKETS],
            bucket_last_refreshed: vec![0; NUM_KBUCKETS],
            pinned_vks: BTreeMap::new(),
        }
    }

    pub fn local_id(&self) -> DhtNodeId {
        self.local_id
    }

    /// Updates `local_id` and re-buckets all contacts cleanly, returning any endpoints dropped
    /// or evicted due to tighter bucket/subnet caps under the new ID.
    pub fn set_local_id(
        &mut self,
        self_endpoint: EndpointId,
        new_local_id: DhtNodeId,
        now_mono_ms: u64,
    ) -> Vec<EndpointId> {
        if self.local_id == new_local_id {
            return Vec::new();
        }
        let existing: Vec<DhtContact> = self.buckets.iter_mut().flat_map(|b| b.drain(..)).collect();
        self.local_id = new_local_id;
        self.bucket_last_refreshed.fill(0);
        let mut dropped = Vec::new();
        for contact in existing {
            let ep = contact.card.endpoint;
            let action = self.ingest_card(
                self_endpoint,
                contact.card,
                contact.observed_ip,
                contact.verified_live,
                now_mono_ms,
            );
            match action {
                DhtIngestAction::PersistActive {
                    evicted: Some(ev), ..
                } => dropped.push(ev),
                DhtIngestAction::PersistActive { evicted: None, .. }
                | DhtIngestAction::UpdatedInPlace => {}
                DhtIngestAction::Ignored
                | DhtIngestAction::RemoveInactive { .. }
                | DhtIngestAction::ProbeBeforeEvict { .. } => dropped.push(ep),
            }
        }
        dropped
    }

    fn exceeds_public_subnet_caps(
        &self,
        bucket_idx: usize,
        prefix: CanonicalSubnetPrefix,
        verified_only: bool,
        exclude: Option<EndpointId>,
    ) -> bool {
        let matches_prefix = |c: &DhtContact| {
            exclude != Some(c.card.endpoint)
                && if verified_only {
                    c.observed_subnet == Some(prefix)
                } else {
                    c.counted_public_subnet() == Some(prefix)
                }
        };
        let in_bucket = self.buckets[bucket_idx]
            .iter()
            .filter(|c| matches_prefix(c))
            .count();
        let in_global = self
            .buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|c| matches_prefix(c))
            .count();
        if in_bucket >= MAX_CONTACTS_PER_SUBNET_PER_BUCKET
            || in_global >= MAX_CONTACTS_PER_SUBNET_GLOBAL
        {
            return true;
        }
        false
    }

    fn exceeds_unverified_bucket_cap(
        &self,
        bucket_idx: usize,
        exclude: Option<EndpointId>,
    ) -> bool {
        let unverified = self.buckets[bucket_idx]
            .iter()
            .filter(|c| exclude != Some(c.card.endpoint) && c.observed_subnet.is_none())
            .count();
        unverified >= MAX_UNVERIFIED_SUBNET_PER_BUCKET
    }

    fn exceeds_subnet_caps(
        &self,
        bucket_idx: usize,
        observed_subnet: Option<CanonicalSubnetPrefix>,
        advertised_subnet: Option<CanonicalSubnetPrefix>,
        exclude: Option<EndpointId>,
    ) -> bool {
        if observed_subnet.is_none() && self.exceeds_unverified_bucket_cap(bucket_idx, exclude) {
            return true;
        }
        // Asymmetric anti-eclipse subnet caps:
        // - Verified direct-IP contacts (`observed_subnet == Some(prefix)`) only count against
        //   other verified direct-IP contacts so relay-only spoofers cannot blacklist honest `/24`/`/48`s.
        // - Unverified contacts (`observed_subnet == None`) also count their self-advertised public
        //   subnet against all contacts additively (never relaxing the unverified bucket cap).
        if let Some(prefix) = observed_subnet {
            if self.exceeds_public_subnet_caps(bucket_idx, prefix, true, exclude) {
                return true;
            }
        } else if let Some(prefix) = advertised_subnet
            && self.exceeds_public_subnet_caps(bucket_idx, prefix, false, exclude)
        {
            return true;
        }
        false
    }

    fn find_contact_location(&self, endpoint: EndpointId) -> Option<(usize, usize)> {
        for (b_idx, bucket) in self.buckets.iter().enumerate() {
            if let Some(pos) = bucket.iter().position(|c| c.card.endpoint == endpoint) {
                return Some((b_idx, pos));
            }
        }
        None
    }

    fn remove_contact_by_endpoint(&mut self, endpoint: EndpointId) -> Option<DhtContact> {
        let (b_idx, pos) = self.find_contact_location(endpoint)?;
        Some(self.buckets[b_idx].remove(pos))
    }

    fn handle_inactive_card(
        &mut self,
        card: BlindDhtNodeCardV1,
        is_live_rpc: bool,
        now_mono_ms: u64,
    ) -> DhtIngestAction {
        let ep = card.endpoint;
        // Block third-party TOFU pre-squatting: never insert a pin for an unknown endpoint
        // from an inactive (`Off`/`Draining`) card (still allow removing an active bucket member
        // if its pin entry was trimmed from `pinned_vks`).
        if !self.pinned_vks.contains_key(&ep) && self.find_contact_location(ep).is_none() {
            return DhtIngestAction::Ignored;
        }
        let verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
        self.pinned_vks.insert(
            ep,
            PinnedCardKey {
                card_vk: card.card_vk,
                seq: card.seq,
                last_seen_mono_ms: now_mono_ms,
                active: false,
                verified_live,
            },
        );
        trim_pinned_vks(&mut self.pinned_vks);
        if self.remove_contact_by_endpoint(ep).is_some() {
            DhtIngestAction::RemoveInactive { endpoint: ep }
        } else {
            DhtIngestAction::Ignored
        }
    }

    /// Verifies and ingests a [`BlindDhtNodeCardV1`] into the k-bucket table under strict
    /// TOFU key pinning, role separation, and S/Kademlia `/24`/`/48` anti-eclipse caps.
    pub fn ingest_card(
        &mut self,
        self_endpoint: EndpointId,
        card: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        is_live_rpc: bool,
        now_mono_ms: u64,
    ) -> DhtIngestAction {
        if card.endpoint == self_endpoint || !card.verify() {
            return DhtIngestAction::Ignored;
        }
        let ep = card.endpoint;
        let normalized_observed_ip = observed_ip.map(normalize_ip);
        if !check_pinned_card_vk(&self.pinned_vks, &card, is_live_rpc, now_mono_ms) {
            return DhtIngestAction::Ignored;
        }

        if card.mode != BlindDropCustodianMode::Active
            || card.storage_class == StorageClass::Ephemeral
        {
            return self.handle_inactive_card(card, is_live_rpc, now_mono_ms);
        }

        let node_id = card.dht_node_id();
        let Some(bucket_idx) = self.local_id.bucket_index(&node_id) else {
            return DhtIngestAction::Ignored;
        };
        let advertised_subnet =
            extract_public_ip_from_addrs(&card.addrs).and_then(CanonicalSubnetPrefix::from_ip);

        // Update existing contact in place (handling bucket move if stale PoW rotated).
        if let Some((old_bucket, pos)) = self.find_contact_location(ep) {
            let existing = self.buckets[old_bucket][pos].clone();
            let merged_observed_ip = normalized_observed_ip.or(existing.observed_ip);
            let observed_subnet = merged_observed_ip.and_then(CanonicalSubnetPrefix::from_ip);
            if self.exceeds_subnet_caps(bucket_idx, observed_subnet, advertised_subnet, Some(ep)) {
                self.buckets[old_bucket].remove(pos);
                return DhtIngestAction::RemoveInactive { endpoint: ep };
            }
            let next_verified_live = existing.verified_live || is_live_rpc;
            let persisted_changed = existing.card != card
                || existing.observed_ip != merged_observed_ip
                || existing.verified_live != next_verified_live;
            let updated = DhtContact {
                card: card.clone(),
                node_id,
                observed_ip: merged_observed_ip,
                observed_subnet,
                advertised_subnet,
                first_seen_mono_ms: existing.first_seen_mono_ms,
                last_seen_mono_ms: now_mono_ms,
                verified_live: next_verified_live,
                consecutive_failures: if is_live_rpc {
                    0
                } else {
                    existing.consecutive_failures
                },
            };
            if old_bucket == bucket_idx {
                self.buckets[bucket_idx][pos] = updated;
            } else {
                self.buckets[old_bucket].remove(pos);
                if self.buckets[bucket_idx].len() >= DHT_K {
                    return DhtIngestAction::RemoveInactive { endpoint: ep };
                }
                self.buckets[bucket_idx].push(updated);
            }
            self.bucket_last_refreshed[bucket_idx] = now_mono_ms;
            let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
            self.pinned_vks.insert(
                ep,
                PinnedCardKey {
                    card_vk: card.card_vk,
                    seq: card.seq,
                    last_seen_mono_ms: now_mono_ms,
                    active: true,
                    verified_live: pin_verified_live,
                },
            );
            trim_pinned_vks(&mut self.pinned_vks);
            return if persisted_changed {
                DhtIngestAction::PersistActive {
                    card,
                    observed_ip: merged_observed_ip,
                    verified_live: next_verified_live,
                    evicted: None,
                }
            } else {
                DhtIngestAction::UpdatedInPlace
            };
        }

        let observed_subnet = normalized_observed_ip.and_then(CanonicalSubnetPrefix::from_ip);
        if self.exceeds_subnet_caps(bucket_idx, observed_subnet, advertised_subnet, None) {
            return DhtIngestAction::Ignored;
        }

        let new_contact = DhtContact {
            card: card.clone(),
            node_id,
            observed_ip: normalized_observed_ip,
            observed_subnet,
            advertised_subnet,
            first_seen_mono_ms: now_mono_ms,
            last_seen_mono_ms: now_mono_ms,
            verified_live: is_live_rpc,
            consecutive_failures: 0,
        };

        if self.buckets[bucket_idx].len() < DHT_K {
            self.buckets[bucket_idx].push(new_contact);
            self.bucket_last_refreshed[bucket_idx] = now_mono_ms;
            let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
            self.pinned_vks.insert(
                ep,
                PinnedCardKey {
                    card_vk: card.card_vk,
                    seq: card.seq,
                    last_seen_mono_ms: now_mono_ms,
                    active: true,
                    verified_live: pin_verified_live,
                },
            );
            trim_pinned_vks(&mut self.pinned_vks);
            return DhtIngestAction::PersistActive {
                card,
                observed_ip: normalized_observed_ip,
                verified_live: is_live_rpc,
                evicted: None,
            };
        }

        // Bucket is full: select eviction candidate while preserving healthy verified contacts.
        // 1. Prefer immediately evicting any failed or stale contact (protecting verified
        //    direct-IP incumbents against immediate displacement by unverified non-live seeds on
        //    sub-threshold transient failures).
        let immediate_victim_idx = self.buckets[bucket_idx]
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let eligible_verified_evict = c.observed_subnet.is_none()
                    || observed_subnet.is_some()
                    || is_live_rpc
                    || c.consecutive_failures >= MAX_CONSECUTIVE_FAILURES;
                eligible_verified_evict
                    && (c.consecutive_failures > 0
                        || now_mono_ms.saturating_sub(c.last_seen_mono_ms) > DHT_CONTACT_STALE_MS)
            })
            .max_by_key(|(_, c)| {
                (
                    c.consecutive_failures,
                    now_mono_ms.saturating_sub(c.last_seen_mono_ms),
                )
            })
            .map(|(i, _)| i);

        // 2. Strictly when incoming has a transport-verified public subnet (`observed_subnet.is_some()`),
        //    prefer verified public-IP contacts over unverified/relay-only contacts in a full bucket.
        let unverified_victim_idx = if immediate_victim_idx.is_none() && observed_subnet.is_some() {
            self.buckets[bucket_idx]
                .iter()
                .enumerate()
                .filter(|(_, c)| c.observed_subnet.is_none() && !c.verified_live)
                .min_by_key(|(_, c)| (c.last_seen_mono_ms, c.first_seen_mono_ms))
                .or_else(|| {
                    if is_live_rpc {
                        self.buckets[bucket_idx]
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| c.observed_subnet.is_none())
                            .min_by_key(|(_, c)| (c.last_seen_mono_ms, c.first_seen_mono_ms))
                    } else {
                        None
                    }
                })
                .map(|(i, _)| i)
        } else {
            None
        };

        if let Some(victim_pos) = immediate_victim_idx.or(unverified_victim_idx) {
            let evicted_ep = self.buckets[bucket_idx].remove(victim_pos).card.endpoint;
            self.buckets[bucket_idx].push(new_contact);
            self.bucket_last_refreshed[bucket_idx] = now_mono_ms;
            let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
            self.pinned_vks.insert(
                ep,
                PinnedCardKey {
                    card_vk: card.card_vk,
                    seq: card.seq,
                    last_seen_mono_ms: now_mono_ms,
                    active: true,
                    verified_live: pin_verified_live,
                },
            );
            trim_pinned_vks(&mut self.pinned_vks);
            return DhtIngestAction::PersistActive {
                card,
                observed_ip: normalized_observed_ip,
                verified_live: is_live_rpc,
                evicted: Some(evicted_ep),
            };
        }

        // 3. Bucket is full of healthy contacts: an unverified-subnet contact (even with spoofed
        //    `card.addrs`) MUST NEVER displace or probe-evict verified direct-IP incumbents, and
        //    healthy long-lived incumbents use ping-before-evict!
        if observed_subnet.is_none()
            && self.buckets[bucket_idx]
                .iter()
                .all(|c| c.observed_subnet.is_some())
        {
            return DhtIngestAction::Ignored;
        }
        let incumbent = self.buckets[bucket_idx]
            .iter()
            .filter(|c| observed_subnet.is_some() || c.observed_subnet.is_none())
            .min_by_key(|c| (c.last_seen_mono_ms, c.first_seen_mono_ms));
        let Some(incumbent) = incumbent else {
            return DhtIngestAction::Ignored;
        };
        if now_mono_ms.saturating_sub(incumbent.last_seen_mono_ms) < DHT_LIVENESS_GRACE_MS {
            return DhtIngestAction::Ignored;
        }
        DhtIngestAction::ProbeBeforeEvict {
            incumbent: incumbent.card.endpoint,
            candidate: card,
            observed_ip: normalized_observed_ip,
        }
    }

    /// Replaces `incumbent` with `candidate` after a failed ping-before-evict liveness probe.
    /// Strictly non-recursive: if `incumbent` was already replaced or `candidate` cannot fit
    /// without another eviction probe, drops `candidate`.
    #[expect(
        clippy::too_many_arguments,
        reason = "atomic replacement helper keeps lock-free probe outcome explicit"
    )]
    pub(crate) fn replace_failed_incumbent(
        &mut self,
        self_endpoint: EndpointId,
        incumbent: EndpointId,
        incumbent_already_removed: bool,
        candidate: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        is_live_rpc: bool,
        now_mono_ms: u64,
    ) -> DhtIngestAction {
        let removed_here = if incumbent_already_removed {
            false
        } else {
            let Some(_) = self.remove_contact_by_endpoint(incumbent) else {
                return DhtIngestAction::Ignored;
            };
            true
        };
        let action = self.ingest_card(
            self_endpoint,
            candidate,
            observed_ip,
            is_live_rpc,
            now_mono_ms,
        );
        match action {
            DhtIngestAction::PersistActive {
                card,
                observed_ip,
                verified_live,
                evicted,
            } => DhtIngestAction::PersistActive {
                card,
                observed_ip,
                verified_live,
                evicted: evicted.or(removed_here.then_some(incumbent)),
            },
            DhtIngestAction::ProbeBeforeEvict { .. }
            | DhtIngestAction::Ignored
            | DhtIngestAction::UpdatedInPlace
            | DhtIngestAction::RemoveInactive { .. } => {
                if removed_here {
                    DhtIngestAction::RemoveInactive {
                        endpoint: incumbent,
                    }
                } else {
                    DhtIngestAction::Ignored
                }
            }
        }
    }

    pub(crate) fn mark_contact_alive(
        &mut self,
        endpoint: EndpointId,
        fresh_card: &BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        now_mono_ms: u64,
    ) -> MarkAliveOutcome {
        let Some((b_idx, pos)) = self.find_contact_location(endpoint) else {
            return MarkAliveOutcome::NotFound;
        };
        let existing = &self.buckets[b_idx][pos];
        let merged_ip = observed_ip.map(normalize_ip).or(existing.observed_ip);
        let observed_subnet = merged_ip.and_then(CanonicalSubnetPrefix::from_ip);
        let next_card =
            if fresh_card.card_vk != existing.card.card_vk || fresh_card.seq >= existing.card.seq {
                fresh_card.clone()
            } else {
                existing.card.clone()
            };
        let next_node_id = next_card.dht_node_id();
        let Some(target_bucket) = self.local_id.bucket_index(&next_node_id) else {
            self.buckets[b_idx].remove(pos);
            return MarkAliveOutcome::EvictedSubnetCap;
        };
        let advertised_subnet =
            extract_public_ip_from_addrs(&next_card.addrs).and_then(CanonicalSubnetPrefix::from_ip);
        if self.exceeds_subnet_caps(
            target_bucket,
            observed_subnet,
            advertised_subnet,
            Some(endpoint),
        ) {
            self.buckets[b_idx].remove(pos);
            return MarkAliveOutcome::EvictedSubnetCap;
        }
        if target_bucket != b_idx && self.buckets[target_bucket].len() >= DHT_K {
            self.buckets[b_idx].remove(pos);
            return MarkAliveOutcome::EvictedSubnetCap;
        }
        let persisted_changed = existing.card != next_card
            || existing.observed_ip != merged_ip
            || !existing.verified_live;
        if target_bucket != b_idx {
            let mut contact = self.buckets[b_idx].remove(pos);
            contact.card = next_card.clone();
            contact.node_id = next_node_id;
            contact.observed_ip = merged_ip;
            contact.observed_subnet = observed_subnet;
            contact.advertised_subnet = advertised_subnet;
            contact.last_seen_mono_ms = now_mono_ms;
            contact.verified_live = true;
            contact.consecutive_failures = 0;
            self.buckets[target_bucket].push(contact);
        } else {
            let contact = &mut self.buckets[b_idx][pos];
            contact.card = next_card.clone();
            contact.node_id = next_node_id;
            contact.observed_ip = merged_ip;
            contact.observed_subnet = observed_subnet;
            contact.advertised_subnet = advertised_subnet;
            contact.last_seen_mono_ms = now_mono_ms;
            contact.verified_live = true;
            contact.consecutive_failures = 0;
        }
        self.bucket_last_refreshed[target_bucket] = now_mono_ms;
        self.pinned_vks.insert(
            endpoint,
            PinnedCardKey {
                card_vk: next_card.card_vk,
                seq: next_card.seq,
                last_seen_mono_ms: now_mono_ms,
                active: true,
                verified_live: true,
            },
        );
        trim_pinned_vks(&mut self.pinned_vks);
        let persist = persisted_changed.then_some(PersistedDhtContactV1 {
            card: next_card,
            observed_ip: merged_ip,
            verified_live: true,
        });
        MarkAliveOutcome::Alive { persist }
    }

    /// Increments failure counter for `endpoint`; evicts and returns `Some(endpoint)` once
    /// `MAX_CONSECUTIVE_FAILURES` is reached (preserving the final contact when
    /// `allow_evict_last == false` so local offline/airplane mode never wipes the table).
    pub fn mark_contact_failed(
        &mut self,
        endpoint: EndpointId,
        allow_evict_last: bool,
    ) -> Option<EndpointId> {
        let (b_idx, pos) = self.find_contact_location(endpoint)?;
        let count = {
            let contact = &mut self.buckets[b_idx][pos];
            contact.consecutive_failures = contact.consecutive_failures.saturating_add(1);
            contact.consecutive_failures
        };
        if count >= MAX_CONSECUTIVE_FAILURES && (allow_evict_last || self.contact_count() > 1) {
            self.buckets[b_idx].remove(pos);
            return Some(endpoint);
        }
        None
    }

    pub fn closest_contacts(
        &self,
        target: DhtNodeId,
        k: usize,
        exclude: Option<EndpointId>,
    ) -> Vec<DhtContact> {
        if k == 0 {
            return Vec::new();
        }
        let mut all: Vec<([u8; 32], EndpointId, &DhtContact)> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|c| {
                c.card.mode == BlindDropCustodianMode::Active && exclude != Some(c.card.endpoint)
            })
            .map(|c| (target.xor_distance(&c.node_id), c.card.endpoint, c))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        all.into_iter().take(k).map(|(_, _, c)| c.clone()).collect()
    }

    pub fn all_contacts(&self) -> Vec<DhtContact> {
        self.buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }

    pub fn bucket_contacts(&self, bucket_idx: usize) -> &[DhtContact] {
        self.buckets.get(bucket_idx).map_or(&[], Vec::as_slice)
    }

    pub fn get_contact(&self, endpoint: EndpointId) -> Option<&DhtContact> {
        let (b_idx, pos) = self.find_contact_location(endpoint)?;
        self.buckets.get(b_idx)?.get(pos)
    }

    pub fn contains(&self, endpoint: EndpointId) -> bool {
        self.find_contact_location(endpoint).is_some()
    }

    pub fn contact_count(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(Vec::is_empty)
    }

    pub fn stale_bucket_for_refresh(&self, now_mono_ms: u64) -> Option<usize> {
        // Pick the non-empty bucket (or nearest populated neighborhood) that hasn't refreshed recently.
        self.buckets
            .iter()
            .enumerate()
            .filter(|(idx, b)| {
                !b.is_empty()
                    && now_mono_ms.saturating_sub(self.bucket_last_refreshed[*idx])
                        >= DHT_BUCKET_REFRESH_INTERVAL_MS
            })
            .min_by_key(|(idx, _)| self.bucket_last_refreshed[*idx])
            .map(|(idx, _)| idx)
    }

    pub fn mark_bucket_refreshed(&mut self, bucket_idx: usize, now_mono_ms: u64) {
        if let Some(slot) = self.bucket_last_refreshed.get_mut(bucket_idx) {
            *slot = now_mono_ms;
        }
    }

    pub fn stale_contacts_to_probe(&self, now_mono_ms: u64, limit: usize) -> Vec<EndpointId> {
        let mut stale: Vec<(u64, EndpointId)> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|c| {
                !c.verified_live
                    || c.consecutive_failures > 0
                    || now_mono_ms.saturating_sub(c.last_seen_mono_ms)
                        >= DHT_BUCKET_REFRESH_INTERVAL_MS
            })
            .map(|c| (c.last_seen_mono_ms, c.card.endpoint))
            .collect();
        stale.sort_unstable();
        stale.into_iter().take(limit).map(|(_, ep)| ep).collect()
    }
}

/// Bounded read-only seed cache maintained by client-only nodes (Mobile, Web/WASM, `Ephemeral`,
/// `Off`, `Draining`). Never served to remote peers.
#[derive(Clone, Debug, Default)]
pub struct ClientDhtCache {
    contacts: BTreeMap<EndpointId, DhtContact>,
    pinned_vks: BTreeMap<EndpointId, PinnedCardKey>,
}

impl ClientDhtCache {
    fn exceeds_global_subnet_cap(
        &self,
        prefix: CanonicalSubnetPrefix,
        verified_only: bool,
        exclude: Option<EndpointId>,
    ) -> bool {
        let count = self
            .contacts
            .values()
            .filter(|c| {
                exclude != Some(c.card.endpoint)
                    && if verified_only {
                        c.observed_subnet == Some(prefix)
                    } else {
                        c.counted_public_subnet() == Some(prefix)
                    }
            })
            .count();
        count >= MAX_CONTACTS_PER_SUBNET_GLOBAL
    }

    fn exceeds_unverified_cap(&self, exclude: Option<EndpointId>) -> bool {
        let count = self
            .contacts
            .values()
            .filter(|c| exclude != Some(c.card.endpoint) && c.observed_subnet.is_none())
            .count();
        count >= MAX_UNVERIFIED_CLIENT_DHT_CACHE
    }

    fn exceeds_subnet_caps(
        &self,
        observed_subnet: Option<CanonicalSubnetPrefix>,
        advertised_subnet: Option<CanonicalSubnetPrefix>,
        exclude: Option<EndpointId>,
    ) -> bool {
        if observed_subnet.is_none() && self.exceeds_unverified_cap(exclude) {
            return true;
        }
        if let Some(prefix) = observed_subnet {
            if self.exceeds_global_subnet_cap(prefix, true, exclude) {
                return true;
            }
        } else if let Some(prefix) = advertised_subnet
            && self.exceeds_global_subnet_cap(prefix, false, exclude)
        {
            return true;
        }
        false
    }

    pub fn ingest_card(
        &mut self,
        self_endpoint: EndpointId,
        card: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        is_live_rpc: bool,
        now_mono_ms: u64,
    ) -> DhtIngestAction {
        if card.endpoint == self_endpoint || !card.verify() {
            return DhtIngestAction::Ignored;
        }
        let ep = card.endpoint;
        let normalized_observed_ip = observed_ip.map(normalize_ip);
        if !check_pinned_card_vk(&self.pinned_vks, &card, is_live_rpc, now_mono_ms) {
            return DhtIngestAction::Ignored;
        }

        if card.mode != BlindDropCustodianMode::Active
            || card.storage_class == StorageClass::Ephemeral
        {
            // Block third-party TOFU pre-squatting for unknown endpoints (still allow removing
            // an active cached contact whose pin was trimmed).
            if !self.pinned_vks.contains_key(&ep) && !self.contacts.contains_key(&ep) {
                return DhtIngestAction::Ignored;
            }
            let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
            self.pinned_vks.insert(
                ep,
                PinnedCardKey {
                    card_vk: card.card_vk,
                    seq: card.seq,
                    last_seen_mono_ms: now_mono_ms,
                    active: false,
                    verified_live: pin_verified_live,
                },
            );
            trim_pinned_vks(&mut self.pinned_vks);
            return if self.contacts.remove(&ep).is_some() {
                DhtIngestAction::RemoveInactive { endpoint: ep }
            } else {
                DhtIngestAction::Ignored
            };
        }

        let node_id = card.dht_node_id();
        let advertised_subnet =
            extract_public_ip_from_addrs(&card.addrs).and_then(CanonicalSubnetPrefix::from_ip);
        if let Some(existing) = self.contacts.get(&ep).cloned() {
            let merged_ip = normalized_observed_ip.or(existing.observed_ip);
            let observed_subnet = merged_ip.and_then(CanonicalSubnetPrefix::from_ip);
            if self.exceeds_subnet_caps(observed_subnet, advertised_subnet, Some(ep)) {
                self.contacts.remove(&ep);
                return DhtIngestAction::RemoveInactive { endpoint: ep };
            }
            let next_verified_live = existing.verified_live || is_live_rpc;
            let persisted_changed = existing.card != card
                || existing.observed_ip != merged_ip
                || existing.verified_live != next_verified_live;
            self.contacts.insert(
                ep,
                DhtContact {
                    card: card.clone(),
                    node_id,
                    observed_ip: merged_ip,
                    observed_subnet,
                    advertised_subnet,
                    first_seen_mono_ms: existing.first_seen_mono_ms,
                    last_seen_mono_ms: now_mono_ms,
                    verified_live: next_verified_live,
                    consecutive_failures: if is_live_rpc {
                        0
                    } else {
                        existing.consecutive_failures
                    },
                },
            );
            let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
            self.pinned_vks.insert(
                ep,
                PinnedCardKey {
                    card_vk: card.card_vk,
                    seq: card.seq,
                    last_seen_mono_ms: now_mono_ms,
                    active: true,
                    verified_live: pin_verified_live,
                },
            );
            trim_pinned_vks(&mut self.pinned_vks);
            return if persisted_changed {
                DhtIngestAction::PersistActive {
                    card,
                    observed_ip: merged_ip,
                    verified_live: next_verified_live,
                    evicted: None,
                }
            } else {
                DhtIngestAction::UpdatedInPlace
            };
        }

        let observed_subnet = normalized_observed_ip.and_then(CanonicalSubnetPrefix::from_ip);
        if self.exceeds_subnet_caps(observed_subnet, advertised_subnet, None) {
            return DhtIngestAction::Ignored;
        }

        let mut evicted = None;
        if self.contacts.len() >= MAX_CLIENT_DHT_CACHE {
            let victim = self
                .contacts
                .values()
                .filter(|c| {
                    let eligible_verified_evict = c.observed_subnet.is_none()
                        || observed_subnet.is_some()
                        || is_live_rpc
                        || c.consecutive_failures >= MAX_CONSECUTIVE_FAILURES;
                    eligible_verified_evict && c.consecutive_failures > 0
                })
                .max_by_key(|c| c.consecutive_failures)
                .or_else(|| {
                    if observed_subnet.is_some() {
                        self.contacts
                            .values()
                            .filter(|c| c.observed_subnet.is_none())
                            .min_by_key(|c| c.last_seen_mono_ms)
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    self.contacts
                        .values()
                        .filter(|c| {
                            (observed_subnet.is_some() || c.observed_subnet.is_none())
                                && now_mono_ms.saturating_sub(c.last_seen_mono_ms)
                                    >= DHT_LIVENESS_GRACE_MS
                        })
                        .min_by_key(|c| c.last_seen_mono_ms)
                })
                .map(|c| c.card.endpoint);
            let Some(victim_ep) = victim else {
                return DhtIngestAction::Ignored;
            };
            self.contacts.remove(&victim_ep);
            evicted = Some(victim_ep);
        }

        self.contacts.insert(
            ep,
            DhtContact {
                card: card.clone(),
                node_id,
                observed_ip: normalized_observed_ip,
                observed_subnet,
                advertised_subnet,
                first_seen_mono_ms: now_mono_ms,
                last_seen_mono_ms: now_mono_ms,
                verified_live: is_live_rpc,
                consecutive_failures: 0,
            },
        );
        let pin_verified_live = next_pin_verified_live(&self.pinned_vks, &card, is_live_rpc);
        self.pinned_vks.insert(
            ep,
            PinnedCardKey {
                card_vk: card.card_vk,
                seq: card.seq,
                last_seen_mono_ms: now_mono_ms,
                active: true,
                verified_live: pin_verified_live,
            },
        );
        trim_pinned_vks(&mut self.pinned_vks);
        DhtIngestAction::PersistActive {
            card,
            observed_ip: normalized_observed_ip,
            verified_live: is_live_rpc,
            evicted,
        }
    }

    pub fn mark_contact_failed(
        &mut self,
        endpoint: EndpointId,
        allow_evict_last: bool,
    ) -> Option<EndpointId> {
        let count = {
            let contact = self.contacts.get_mut(&endpoint)?;
            contact.consecutive_failures = contact.consecutive_failures.saturating_add(1);
            contact.consecutive_failures
        };
        if count >= MAX_CONSECUTIVE_FAILURES && (allow_evict_last || self.contacts.len() > 1) {
            self.contacts.remove(&endpoint);
            return Some(endpoint);
        }
        None
    }

    pub fn closest_contacts(
        &self,
        target: DhtNodeId,
        k: usize,
        exclude: Option<EndpointId>,
    ) -> Vec<DhtContact> {
        if k == 0 {
            return Vec::new();
        }
        let mut all: Vec<([u8; 32], EndpointId, &DhtContact)> = self
            .contacts
            .values()
            .filter(|c| {
                c.card.mode == BlindDropCustodianMode::Active && exclude != Some(c.card.endpoint)
            })
            .map(|c| (target.xor_distance(&c.node_id), c.card.endpoint, c))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        all.into_iter().take(k).map(|(_, _, c)| c.clone()).collect()
    }

    pub fn all_contacts(&self) -> Vec<DhtContact> {
        self.contacts.values().cloned().collect()
    }

    pub fn get_contact(&self, endpoint: EndpointId) -> Option<&DhtContact> {
        self.contacts.get(&endpoint)
    }

    pub fn contains(&self, endpoint: EndpointId) -> bool {
        self.contacts.contains_key(&endpoint)
    }

    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }

    pub fn stale_contacts_to_probe(&self, now_mono_ms: u64, limit: usize) -> Vec<EndpointId> {
        let mut stale: Vec<(u64, EndpointId)> = self
            .contacts
            .values()
            .filter(|c| {
                !c.verified_live
                    || c.consecutive_failures > 0
                    || now_mono_ms.saturating_sub(c.last_seen_mono_ms)
                        >= DHT_BUCKET_REFRESH_INTERVAL_MS
            })
            .map(|c| (c.last_seen_mono_ms, c.card.endpoint))
            .collect();
        stale.sort_unstable();
        stale.into_iter().take(limit).map(|(_, ep)| ep).collect()
    }
}

pub(crate) struct DhtSubsystemState {
    pub local_seed: Zeroizing<[u8; 32]>,
    pub local_seed_initialized: bool,
    pub local_seq: u64,
    pub local_pow_nonce: Option<u64>,
    pub last_announced_mono_ms: Option<u64>,
    pub last_announced_mode: Option<BlindDropCustodianMode>,
    pub last_announced_addrs: Vec<String>,
    pub local_card: Option<BlindDhtNodeCardV1>,
    pub last_self_lookup_mono_ms: Option<u64>,
    pub routing_table: KademliaRoutingTable,
    pub client_cache: ClientDhtCache,
    pub mailbox_custodians_cache: BTreeMap<DropBucketId, (u64, Vec<EndpointId>)>,
    pub in_flight_evict_probes: BTreeSet<EndpointId>,
}

impl Default for DhtSubsystemState {
    fn default() -> Self {
        Self {
            local_seed: Zeroizing::new([0u8; 32]),
            local_seed_initialized: false,
            local_seq: 0,
            local_pow_nonce: None,
            last_announced_mono_ms: None,
            last_announced_mode: None,
            last_announced_addrs: Vec::new(),
            local_card: None,
            last_self_lookup_mono_ms: None,
            routing_table: KademliaRoutingTable::new(DhtNodeId::from_bytes([0u8; 32])),
            client_cache: ClientDhtCache::default(),
            mailbox_custodians_cache: BTreeMap::new(),
            in_flight_evict_probes: BTreeSet::new(),
        }
    }
}

impl DhtSubsystemState {
    pub fn ingest_card(
        &mut self,
        is_server: bool,
        self_endpoint: EndpointId,
        card: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        is_live_rpc: bool,
        now_mono_ms: u64,
    ) -> DhtIngestAction {
        if is_server {
            self.routing_table.ingest_card(
                self_endpoint,
                card,
                observed_ip,
                is_live_rpc,
                now_mono_ms,
            )
        } else {
            self.client_cache.ingest_card(
                self_endpoint,
                card,
                observed_ip,
                is_live_rpc,
                now_mono_ms,
            )
        }
    }

    pub fn closest_contacts(
        &self,
        is_server: bool,
        target: DhtNodeId,
        k: usize,
        exclude: Option<EndpointId>,
    ) -> Vec<DhtContact> {
        if is_server {
            self.routing_table.closest_contacts(target, k, exclude)
        } else {
            self.client_cache.closest_contacts(target, k, exclude)
        }
    }

    pub fn has_contacts(&self, is_server: bool) -> bool {
        if is_server {
            !self.routing_table.is_empty()
        } else {
            !self.client_cache.is_empty()
        }
    }

    pub fn contact_addrs(&self, is_server: bool, endpoint: EndpointId) -> Vec<String> {
        let contact = if is_server {
            self.routing_table.get_contact(endpoint)
        } else {
            self.client_cache.get_contact(endpoint)
        };
        contact.map(|c| c.card.addrs.clone()).unwrap_or_default()
    }

    pub fn transition_role(
        &mut self,
        to_server: bool,
        self_endpoint: EndpointId,
        now_mono_ms: u64,
    ) -> Vec<EndpointId> {
        let mut evicted = Vec::new();
        if to_server {
            let pinned = std::mem::take(&mut self.client_cache.pinned_vks);
            for (ep, pin) in pinned {
                self.routing_table.pinned_vks.entry(ep).or_insert(pin);
            }
            let cached = std::mem::take(&mut self.client_cache.contacts);
            for (ep, contact) in cached {
                let action = self.routing_table.ingest_card(
                    self_endpoint,
                    contact.card,
                    contact.observed_ip,
                    contact.verified_live,
                    now_mono_ms,
                );
                match action {
                    DhtIngestAction::PersistActive {
                        evicted: Some(ev), ..
                    } => evicted.push(ev),
                    DhtIngestAction::PersistActive { evicted: None, .. }
                    | DhtIngestAction::UpdatedInPlace => {}
                    DhtIngestAction::Ignored
                    | DhtIngestAction::RemoveInactive { .. }
                    | DhtIngestAction::ProbeBeforeEvict { .. } => evicted.push(ep),
                }
            }
        } else {
            let pinned = std::mem::take(&mut self.routing_table.pinned_vks);
            for (ep, pin) in pinned {
                self.client_cache.pinned_vks.entry(ep).or_insert(pin);
            }
            let contacts = self.routing_table.all_contacts();
            for b in &mut self.routing_table.buckets {
                b.clear();
            }
            for contact in contacts {
                let ep = contact.card.endpoint;
                let action = self.client_cache.ingest_card(
                    self_endpoint,
                    contact.card,
                    contact.observed_ip,
                    contact.verified_live,
                    now_mono_ms,
                );
                match action {
                    DhtIngestAction::PersistActive {
                        evicted: Some(ev), ..
                    } => evicted.push(ev),
                    DhtIngestAction::PersistActive { evicted: None, .. }
                    | DhtIngestAction::UpdatedInPlace => {}
                    DhtIngestAction::Ignored
                    | DhtIngestAction::RemoveInactive { .. }
                    | DhtIngestAction::ProbeBeforeEvict { .. } => evicted.push(ep),
                }
            }
        }
        evicted
    }
}

struct FindNodeRpcOutcome {
    responder_card: Option<BlindDhtNodeCardV1>,
    closest: Vec<BlindDhtNodeCardV1>,
}

enum ProbeLivenessOutcome {
    Alive,
    RemovedAlready,
    Unreachable,
    NotFound,
}

struct InFlightProbeGuard {
    fabric: std::sync::Arc<crate::engine::FabricNode>,
    incumbent: EndpointId,
}

impl Drop for InFlightProbeGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.drop.lock() {
            st.dht.in_flight_evict_probes.remove(&self.incumbent);
        }
    }
}

// ==================== FabricNode Blind Kademlia DHT Runtime ====================

impl crate::engine::FabricNode {
    /// Returns `true` when this node is configured to operate as a PUBLIC Blind Kademlia DHT
    /// server regardless of current lock state (`Active` + `Public` access policy).
    /// `WhitelistOnly` custodians MUST NEVER join the public Kademlia DHT.
    fn is_configured_dht_server(&self) -> bool {
        self.caps.storage_class != StorageClass::Ephemeral
            && self
                .drop
                .lock()
                .ok()
                .and_then(|st| st.custodian.as_ref().map(|c| c.is_public_dht_active()))
                .unwrap_or(false)
    }

    /// Returns `true` strictly when this node actively participates as a public Blind Kademlia
    /// DHT routing server (unlocked/active local device, `storage_class != Ephemeral`,
    /// `BlindDropCustodianMode::Active`, AND `BlindCustodianAccessPolicy::Public`).
    pub fn is_dht_server(&self) -> bool {
        self.is_local_device_unlocked_and_active() && self.is_configured_dht_server()
    }

    /// Returns `true` when client outbound blind routing is restricted strictly to configured
    /// dedicated nodes (public Kademlia DHT queries and dials are forbidden).
    pub fn is_dedicated_only(&self) -> bool {
        self.drop
            .lock()
            .is_ok_and(|st| st.client_routing.dedicated_only)
    }

    /// Returns configured dedicated blind node endpoints (excluding self) in priority order and
    /// ensures their sanitized address hints are registered with the transport driver.
    pub(crate) fn dedicated_blind_endpoints_snapshot(&self) -> Vec<EndpointId> {
        let self_ep = self.endpoint_id();
        let nodes = self
            .drop
            .lock()
            .map(|st| st.client_routing.dedicated_nodes.clone())
            .unwrap_or_default();
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            if node.endpoint == self_ep || out.contains(&node.endpoint) {
                continue;
            }
            if !node.addrs.is_empty() {
                self.node
                    .raw_net()
                    .add_peer_addrs(node.endpoint, node.addrs);
            }
            out.push(node.endpoint);
        }
        out
    }

    /// Returns this node's current [`DhtNodeId`].
    pub fn local_dht_node_id(&self) -> DhtNodeId {
        self.drop
            .lock()
            .map(|st| st.dht.routing_table.local_id())
            .unwrap_or_else(|_| derive_dht_node_id(self.endpoint_id(), 0))
    }

    /// Returns all active DHT contacts currently in this node's routing table (server) or
    /// read-only client cache (client-only).
    pub fn dht_contacts_snapshot(&self) -> Vec<DhtContact> {
        let is_server = self.is_configured_dht_server();
        self.drop
            .lock()
            .map(|st| {
                if is_server {
                    st.dht.routing_table.all_contacts()
                } else {
                    st.dht.client_cache.all_contacts()
                }
            })
            .unwrap_or_default()
    }

    /// Returns the number of contacts strictly in this node's server k-bucket routing table
    /// (always `0` for client-only nodes).
    pub fn dht_routing_table_len(&self) -> usize {
        self.drop
            .lock()
            .map(|st| st.dht.routing_table.contact_count())
            .unwrap_or(0)
    }

    /// Returns the number of contacts strictly in this node's client-only read cache.
    pub fn dht_client_cache_len(&self) -> usize {
        self.drop
            .lock()
            .map(|st| st.dht.client_cache.contact_count())
            .unwrap_or(0)
    }

    /// Returns whether `endpoint` is currently present in this node's server k-bucket routing table.
    pub fn dht_routing_table_contains(&self, endpoint: EndpointId) -> bool {
        self.drop
            .lock()
            .is_ok_and(|st| st.dht.routing_table.contains(endpoint))
    }

    /// Returns known sanitized address hints for a dedicated blind node or DHT contact endpoint.
    pub(crate) fn dht_contact_addrs(&self, endpoint: EndpointId) -> Vec<String> {
        let is_server = self.is_dht_server();
        self.drop
            .lock()
            .map(|st| {
                if let Some(node) = st
                    .client_routing
                    .dedicated_nodes
                    .iter()
                    .find(|n| n.endpoint == endpoint && !n.addrs.is_empty())
                {
                    return node.addrs.clone();
                }
                st.dht.contact_addrs(is_server, endpoint)
            })
            .unwrap_or_default()
    }

    /// Returns `true` when this node has dedicated blind nodes or (when not `dedicated_only`)
    /// explicit blind anchors or verified DHT contacts available for BlindDrop replication.
    pub fn has_blind_drop_targets(&self) -> bool {
        let self_ep = self.endpoint_id();
        let is_server = self.is_dht_server();
        self.drop
            .lock()
            .map(|st| {
                let has_dedicated = st
                    .client_routing
                    .dedicated_nodes
                    .iter()
                    .any(|n| n.endpoint != self_ep);
                if st.client_routing.dedicated_only {
                    has_dedicated
                } else {
                    has_dedicated || !st.blind_anchors.is_empty() || st.dht.has_contacts(is_server)
                }
            })
            .unwrap_or(false)
    }

    /// Hydrates or initializes the local DHT card Ed25519 signer seed inside AEAD-sealed
    /// local KV (`NS_SEALED_LOCAL_KV`). No-op while locked/uninitialized.
    pub(crate) async fn ensure_dht_signer_hydrated(
        &self,
    ) -> Result<(), crate::engine::FabricError> {
        if self
            .drop
            .lock()
            .is_ok_and(|st| st.dht.local_seed_initialized)
        {
            return Ok(());
        }
        let persisted_signer = match self
            .node
            .get_sealed_local_kv(SEALED_KEY_DHT_CARD_SIGNER)
            .await
        {
            Ok(Some(raw)) => Some(PersistedDhtCardSigner::from_canonical_bytes(&raw).map_err(
                |e| {
                    crate::engine::FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt sealed DHT card signer: {e:?}"
                    ))))
                },
            )?),
            Ok(None) => None,
            Err(NodeError::Locked) => return Ok(()),
            Err(err) => return Err(err.into()),
        };

        let (seed, seq, need_persist) = match persisted_signer {
            Some(s) => (s.seed, s.seq, false),
            None => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                self.node.env().fill_random(&mut *fresh);
                (fresh, 0, true)
            }
        };
        if need_persist {
            let doc = PersistedDhtCardSigner {
                seed: seed.clone(),
                seq,
            };
            let encoded = Zeroizing::new(doc.to_canonical_bytes());
            match self
                .node
                .put_sealed_local_kv(SEALED_KEY_DHT_CARD_SIGNER, &encoded)
                .await
            {
                Ok(()) => {}
                Err(NodeError::Locked) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
        if let Ok(mut st) = self.drop.lock()
            && !st.dht.local_seed_initialized
        {
            st.dht.local_seed = seed;
            st.dht.local_seed_initialized = true;
            st.dht.local_seq = seq;
        }
        Ok(())
    }

    /// Loads or solves once (and persists in `FabricBucket::Meta`) this node's static S/Kademlia
    /// 16-bit PoW nonce bound to `self.endpoint_id()`.
    pub(crate) async fn ensure_local_dht_pow_nonce(
        &self,
    ) -> Result<u64, crate::engine::FabricError> {
        if let Ok(st) = self.drop.lock()
            && let Some(nonce) = st.dht.local_pow_nonce
        {
            return Ok(nonce);
        }
        let self_ep = self.endpoint_id();
        let kv = self.node.fabric_kv();
        if let Some(raw) = kv
            .get(FabricBucket::Meta as u8, FABRIC_META_KEY_DHT_POW_NONCE)
            .await?
        {
            let persisted = PersistedDhtPowNonce::from_canonical_bytes(&raw).map_err(|e| {
                crate::engine::FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                    "corrupt persisted DHT PoW nonce: {e:?}"
                ))))
            })?;
            if persisted.endpoint == self_ep {
                if !verify_dht_id_pow(self_ep, persisted.dht_pow_nonce, DEFAULT_DHT_ID_POW_BITS) {
                    return Err(crate::engine::FabricError::Node(NodeError::Hal(
                        HalError::Corrupt(
                            "corrupt persisted DHT PoW nonce failed difficulty verification".into(),
                        ),
                    )));
                }
                self.apply_local_dht_pow_nonce(persisted.dht_pow_nonce)
                    .await;
                return Ok(persisted.dht_pow_nonce);
            }
        }

        let solved = solve_dht_id_pow(self_ep, DEFAULT_DHT_ID_POW_BITS);
        let doc = PersistedDhtPowNonce {
            endpoint: self_ep,
            dht_pow_nonce: solved,
        };
        kv.commit(vec![FabricKvOp::Put {
            bucket: FabricBucket::Meta as u8,
            key: FABRIC_META_KEY_DHT_POW_NONCE.to_vec(),
            value: Bytes::from(doc.to_canonical_bytes()),
        }])
        .await?;
        self.apply_local_dht_pow_nonce(solved).await;
        Ok(solved)
    }

    async fn apply_local_dht_pow_nonce(&self, nonce: u64) {
        let self_ep = self.endpoint_id();
        let new_id = derive_dht_node_id(self_ep, nonce);
        let now_mono = self.node.env().monotonic_ms();
        let dropped = self
            .drop
            .lock()
            .map(|mut st| {
                st.dht.local_pow_nonce = Some(nonce);
                st.dht.routing_table.set_local_id(self_ep, new_id, now_mono)
            })
            .unwrap_or_default();
        if !dropped.is_empty() {
            let ops: Vec<FabricKvOp> = dropped
                .into_iter()
                .map(|ep| FabricKvOp::Delete {
                    bucket: FabricBucket::DhtRoutingTable as u8,
                    key: ep.as_bytes().to_vec(),
                })
                .collect();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort purge of re-bucketed overflow contacts"
            )]
            let _ = self.node.fabric_kv().commit(ops).await;
        }
    }

    /// Hydrates persisted static DHT PoW nonce, card signer, and routing table from `FabricKv`
    /// on boot. Fails closed with `HalError::Corrupt` on malformed rows.
    pub(crate) async fn boot_dht_subsystem(&self) -> Result<(), crate::engine::FabricError> {
        let kv = self.node.fabric_kv();
        let self_ep = self.endpoint_id();
        let now_mono = self.node.env().monotonic_ms();
        let is_server = self.is_configured_dht_server();

        self.ensure_dht_signer_hydrated().await?;

        // 1. Recover persisted static PoW nonce if present (fail closed on corruption or bad PoW).
        let persisted_nonce = match kv
            .get(FabricBucket::Meta as u8, FABRIC_META_KEY_DHT_POW_NONCE)
            .await?
        {
            Some(raw) => {
                let doc = PersistedDhtPowNonce::from_canonical_bytes(&raw).map_err(|e| {
                    crate::engine::FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt DHT PoW nonce row during boot: {e:?}"
                    ))))
                })?;
                if doc.endpoint == self_ep {
                    if !verify_dht_id_pow(self_ep, doc.dht_pow_nonce, DEFAULT_DHT_ID_POW_BITS) {
                        return Err(crate::engine::FabricError::Node(NodeError::Hal(
                            HalError::Corrupt(
                                "corrupt DHT PoW nonce failed difficulty verification during boot"
                                    .into(),
                            ),
                        )));
                    }
                    Some(doc.dht_pow_nonce)
                } else {
                    None
                }
            }
            None => None,
        };

        let local_id = match persisted_nonce {
            Some(nonce) => derive_dht_node_id(self_ep, nonce),
            None => derive_dht_node_id(self_ep, 0),
        };

        // 2. Scan persisted `FabricBucket::DhtRoutingTable` rows (fail closed on corrupt rows).
        let mut loaded_contacts: Vec<PersistedDhtContactV1> = Vec::new();
        let mut cursor = None;
        loop {
            let (entries, next) = kv
                .scan_prefix(
                    FabricBucket::DhtRoutingTable as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() != 32 {
                    return Err(crate::engine::FabricError::Node(NodeError::Hal(
                        HalError::Corrupt(format!(
                            "corrupt DhtRoutingTable key length {} during boot",
                            k.len()
                        )),
                    )));
                }
                let row = PersistedDhtContactV1::from_canonical_bytes(&val).map_err(|e| {
                    crate::engine::FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt DhtRoutingTable contact during boot: {e:?}"
                    ))))
                })?;
                if row.card.endpoint.as_bytes() != k.as_slice() || !row.card.verify() {
                    return Err(crate::engine::FabricError::Node(NodeError::Hal(
                        HalError::Corrupt(
                            "corrupt or unverified DhtRoutingTable contact during boot".into(),
                        ),
                    )));
                }
                if row.card.endpoint != self_ep && row.card.mode == BlindDropCustodianMode::Active {
                    if !row.card.addrs.is_empty() {
                        self.node
                            .raw_net()
                            .add_peer_addrs(row.card.endpoint, row.card.addrs.clone());
                    }
                    loaded_contacts.push(row);
                }
            }
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }

        let mut prune_ops = Vec::new();
        {
            let mut st = self.lock_drop()?;
            st.dht.local_pow_nonce = persisted_nonce;
            st.dht.routing_table = KademliaRoutingTable::new(local_id);
            st.dht.client_cache = ClientDhtCache::default();
            for row in loaded_contacts {
                let ep = row.card.endpoint;
                match st.dht.ingest_card(
                    is_server,
                    self_ep,
                    row.card,
                    row.observed_ip,
                    row.verified_live,
                    now_mono,
                ) {
                    DhtIngestAction::PersistActive { evicted, .. } => {
                        if let Some(ev) = evicted {
                            prune_ops.push(FabricKvOp::Delete {
                                bucket: FabricBucket::DhtRoutingTable as u8,
                                key: ev.as_bytes().to_vec(),
                            });
                        }
                    }
                    DhtIngestAction::UpdatedInPlace => {}
                    DhtIngestAction::Ignored
                    | DhtIngestAction::RemoveInactive { .. }
                    | DhtIngestAction::ProbeBeforeEvict { .. } => {
                        prune_ops.push(FabricKvOp::Delete {
                            bucket: FabricBucket::DhtRoutingTable as u8,
                            key: ep.as_bytes().to_vec(),
                        });
                    }
                }
            }
        }
        if !prune_ops.is_empty() {
            kv.commit(prune_ops).await?;
        }
        Ok(())
    }

    /// Synchronizes DHT server vs client-only local storage after a custodian mode or access
    /// policy change.
    pub(crate) fn on_dht_mode_changed(&self, _new_mode: BlindDropCustodianMode) {
        let to_server = self.is_configured_dht_server();
        let self_ep = self.endpoint_id();
        let now_mono = self.node.env().monotonic_ms();
        let evicted = self
            .drop
            .lock()
            .map(|mut st| {
                st.dht.mailbox_custodians_cache.clear();
                st.dht.transition_role(to_server, self_ep, now_mono)
            })
            .unwrap_or_default();
        if let Some(fabric) = self.weak_self().upgrade() {
            drop(n0_future::task::spawn(async move {
                if !evicted.is_empty() {
                    let ops: Vec<FabricKvOp> = evicted
                        .into_iter()
                        .map(|ep| FabricKvOp::Delete {
                            bucket: FabricBucket::DhtRoutingTable as u8,
                            key: ep.as_bytes().to_vec(),
                        })
                        .collect();
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of DHT contacts evicted during role transition"
                    )]
                    let _ = fabric.node.fabric_kv().commit(ops).await;
                }
                let _ = fabric.build_local_dht_card(true).await;
                if to_server {
                    fabric.run_dht_self_lookup().await;
                }
            }));
        }
    }

    /// Builds (or refreshes) this node's signed [`BlindDhtNodeCardV1`] for DHT RPC announcements
    /// or optional directory heartbeats. Serialized via `dht_card_build_gate` so concurrent
    /// callers never emit duplicate `seq` numbers or overwrite `local_card`/`last_announced_mode`
    /// out of order.
    /// Returns `None` on `Ephemeral` nodes, locked nodes, or nodes that were never `Active`.
    pub async fn build_local_dht_card(&self, force: bool) -> Option<BlindDhtNodeCardV1> {
        let _card_gate = self.dht_card_build_gate.lock().await;
        if !self.is_local_device_unlocked_and_active()
            || self.caps.storage_class == StorageClass::Ephemeral
        {
            return None;
        }
        if self.ensure_dht_signer_hydrated().await.is_err() {
            return None;
        }
        let now_mono = self.node.env().monotonic_ms();
        let current_mode = if self.is_configured_dht_server() {
            BlindDropCustodianMode::Active
        } else {
            match self.blind_drop_custodian_mode() {
                BlindDropCustodianMode::Active => BlindDropCustodianMode::Off,
                other => other,
            }
        };
        let current_addrs =
            crate::ceremonies::sanitize_ceremony_addrs(self.node.raw_net().local_addrs());

        let (need_new, seed, next_seq, cached_card) = {
            let Ok(st) = self.drop.lock() else {
                return None;
            };
            if !st.dht.local_seed_initialized {
                return None;
            }
            let should_build = if current_mode == BlindDropCustodianMode::Active {
                force
                    || st.dht.local_card.is_none()
                    || st.dht.last_announced_mode != Some(BlindDropCustodianMode::Active)
                    || st.dht.last_announced_addrs != current_addrs
                    || st
                        .dht
                        .last_announced_mono_ms
                        .is_none_or(|t| now_mono.saturating_sub(t) >= DHT_CARD_REFRESH_INTERVAL_MS)
            } else {
                st.dht.last_announced_mode == Some(BlindDropCustodianMode::Active)
            };
            if should_build {
                (
                    true,
                    st.dht.local_seed.clone(),
                    st.dht.local_seq.saturating_add(1),
                    None,
                )
            } else if current_mode == BlindDropCustodianMode::Active {
                (
                    false,
                    Zeroizing::new([0u8; 32]),
                    0,
                    st.dht.local_card.clone(),
                )
            } else {
                (false, Zeroizing::new([0u8; 32]), 0, None)
            }
        };
        if !need_new {
            return cached_card;
        }

        let Ok(dht_pow_nonce) = self.ensure_local_dht_pow_nonce().await else {
            return None;
        };
        let signer = SigningKeyPair::from_seed(*seed);
        let card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            self.endpoint_id(),
            self.caps.storage_class,
            current_mode,
            next_seq,
            current_addrs.clone(),
            dht_pow_nonce,
            &signer,
        );
        let doc = PersistedDhtCardSigner {
            seed,
            seq: next_seq,
        };
        let encoded = Zeroizing::new(doc.to_canonical_bytes());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort sealed persistence of monotonic DHT card sequence"
        )]
        let _ = self
            .node
            .put_sealed_local_kv(SEALED_KEY_DHT_CARD_SIGNER, &encoded)
            .await;
        if let Ok(mut st) = self.drop.lock() {
            st.dht.local_seq = next_seq;
            st.dht.last_announced_mono_ms = Some(now_mono);
            st.dht.last_announced_mode = Some(current_mode);
            st.dht.last_announced_addrs = current_addrs;
            st.dht.local_card = Some(card.clone());
        }
        Some(card)
    }

    /// Card sent as `sender_card` on outbound DHT RPCs: strictly `None` for all client-only nodes
    /// (`Ephemeral`, `Off`, `Draining`, Mobile, Web/WASM).
    async fn outbound_dht_sender_card(&self) -> Option<BlindDhtNodeCardV1> {
        if !self.is_dht_server() {
            return None;
        }
        self.build_local_dht_card(false).await
    }

    /// Card returned as `responder_card` on inbound DHT RPCs:
    /// - Active DHT servers return their current active card.
    /// - Nodes that previously announced `Active` and transitioned to `Draining`/`Off` return
    ///   their signed `Draining`/`Off` card so querying peers evict them cleanly.
    /// - Pure client-only nodes that were never `Active` return `None`.
    async fn inbound_dht_responder_card(&self) -> Option<BlindDhtNodeCardV1> {
        if !self.is_local_device_unlocked_and_active() {
            return None;
        }
        if self.is_dht_server() {
            return self.build_local_dht_card(false).await;
        }
        if let Some(transition_card) = self.build_local_dht_card(false).await {
            return Some(transition_card);
        }
        if !self.is_local_device_unlocked_and_active() {
            return None;
        }
        self.drop.lock().ok().and_then(|st| {
            st.dht
                .local_card
                .as_ref()
                .filter(|c| c.mode != BlindDropCustodianMode::Active)
                .cloned()
        })
    }

    /// Ingests a single card with optional observed IP and live-RPC provenance, persisting active
    /// updates and executing ping-before-evict when a k-bucket is full.
    pub(crate) async fn ingest_dht_card(
        &self,
        card: BlindDhtNodeCardV1,
        observed_ip: Option<IpAddr>,
        is_live_rpc: bool,
    ) -> bool {
        if !self.is_local_device_unlocked_and_active() {
            return false;
        }
        let self_ep = self.endpoint_id();
        let now_mono = self.node.env().monotonic_ms();
        let action = match self.drop.lock() {
            Ok(mut st) => {
                if !self.is_local_device_unlocked_and_active() {
                    return false;
                }
                let is_server = self.caps.storage_class != StorageClass::Ephemeral
                    && st
                        .custodian
                        .as_ref()
                        .is_some_and(super::custodian::CustodianState::is_public_dht_active);
                st.dht
                    .ingest_card(is_server, self_ep, card, observed_ip, is_live_rpc, now_mono)
            }
            Err(_) => return false,
        };
        if !self.is_local_device_unlocked_and_active() {
            return false;
        }
        self.apply_dht_ingest_action(action, is_live_rpc).await
    }

    /// Persists/deletes non-probe DHT ingest outcomes in `FabricBucket::DhtRoutingTable`.
    async fn apply_non_probe_dht_action(&self, action: DhtIngestAction) -> bool {
        match action {
            DhtIngestAction::Ignored
            | DhtIngestAction::UpdatedInPlace
            | DhtIngestAction::ProbeBeforeEvict { .. } => false,
            DhtIngestAction::PersistActive {
                card,
                observed_ip,
                verified_live,
                evicted,
            } => {
                if !card.addrs.is_empty() {
                    self.node
                        .raw_net()
                        .add_peer_addrs(card.endpoint, card.addrs.clone());
                }
                let row = PersistedDhtContactV1 {
                    card,
                    observed_ip,
                    verified_live,
                };
                let mut ops = Vec::with_capacity(2);
                if let Some(ev) = evicted {
                    ops.push(FabricKvOp::Delete {
                        bucket: FabricBucket::DhtRoutingTable as u8,
                        key: ev.as_bytes().to_vec(),
                    });
                }
                ops.push(FabricKvOp::Put {
                    bucket: FabricBucket::DhtRoutingTable as u8,
                    key: row.card.endpoint.as_bytes().to_vec(),
                    value: Bytes::from(row.to_canonical_bytes()),
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort persistence of verified DHT routing contact"
                )]
                let _ = self.node.fabric_kv().commit(ops).await;
                true
            }
            DhtIngestAction::RemoveInactive { endpoint } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort deletion of inactive DHT contact"
                )]
                let _ = self
                    .node
                    .fabric_kv()
                    .commit(vec![FabricKvOp::Delete {
                        bucket: FabricBucket::DhtRoutingTable as u8,
                        key: endpoint.as_bytes().to_vec(),
                    }])
                    .await;
                true
            }
        }
    }

    async fn apply_dht_ingest_action(&self, action: DhtIngestAction, is_live_rpc: bool) -> bool {
        match action {
            DhtIngestAction::ProbeBeforeEvict {
                incumbent,
                candidate,
                observed_ip,
            } => {
                if self.is_dedicated_only() {
                    return false;
                }
                // Decouple ping-before-evict from inbound ControlRpc reply paths into a bounded,
                // deduplicated, strictly non-recursive background task.
                let Some(fabric) = self.weak_self().upgrade() else {
                    return false;
                };
                let admitted = self.drop.lock().is_ok_and(|mut st| {
                    st.dht.in_flight_evict_probes.len() < MAX_CONCURRENT_DHT_EVICT_PROBES
                        && st.dht.in_flight_evict_probes.insert(incumbent)
                });
                if !admitted {
                    return false;
                }
                drop(n0_future::task::spawn(async move {
                    let _guard = InFlightProbeGuard {
                        fabric: std::sync::Arc::clone(&fabric),
                        incumbent,
                    };
                    let outcome = fabric.probe_dht_liveness(incumbent).await;
                    let incumbent_already_removed = match outcome {
                        ProbeLivenessOutcome::Alive | ProbeLivenessOutcome::NotFound => return,
                        ProbeLivenessOutcome::RemovedAlready => true,
                        ProbeLivenessOutcome::Unreachable => false,
                    };
                    if !fabric.is_dht_server() {
                        return;
                    }
                    let self_ep = fabric.endpoint_id();
                    let now_mono = fabric.node.env().monotonic_ms();
                    let next_action = match fabric.drop.lock() {
                        Ok(mut st) => {
                            let still_server = fabric.is_local_device_unlocked_and_active()
                                && fabric.caps.storage_class != StorageClass::Ephemeral
                                && st.custodian.as_ref().is_some_and(
                                    super::custodian::CustodianState::is_public_dht_active,
                                );
                            if !still_server {
                                return;
                            }
                            st.dht.routing_table.replace_failed_incumbent(
                                self_ep,
                                incumbent,
                                incumbent_already_removed,
                                candidate,
                                observed_ip,
                                is_live_rpc,
                                now_mono,
                            )
                        }
                        Err(_) => return,
                    };
                    let _ = fabric.apply_non_probe_dht_action(next_action).await;
                }));
                false
            }
            other => self.apply_non_probe_dht_action(other).await,
        }
    }

    /// Low-level liveness probe that validates TOFU key pinning, properly handles `Draining`/`Off`
    /// responses, persists newly observed IPs, cleans KV on subnet-cap evictions, and never
    /// recurses into `ProbeBeforeEvict`.
    async fn probe_dht_liveness(&self, peer: EndpointId) -> ProbeLivenessOutcome {
        if self.is_dedicated_only() {
            return ProbeLivenessOutcome::NotFound;
        }
        let sender_card = self.outbound_dht_sender_card().await;
        let Ok((conn, stream)) = self
            .open_blind_drop_stream(peer, BlindDropStreamKind::DhtPing)
            .await
        else {
            return ProbeLivenessOutcome::Unreachable;
        };
        let req = DhtPingReq { sender_card };
        if self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
            .is_err()
        {
            stream.close().await;
            conn.close().await;
            return ProbeLivenessOutcome::Unreachable;
        }
        let resp_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) if bytes.len() <= MAX_DHT_RPC_FRAME_BYTES => bytes,
            _ => {
                stream.close().await;
                conn.close().await;
                return ProbeLivenessOutcome::Unreachable;
            }
        };
        let observed_ip = conn.remote_ip();
        stream.close().await;
        conn.close().await;

        let Ok(resp) = DhtPingResp::from_canonical_bytes(&resp_bytes) else {
            return ProbeLivenessOutcome::Unreachable;
        };
        let Some(card) = resp.responder_card else {
            return ProbeLivenessOutcome::Unreachable;
        };
        if card.endpoint != peer || !card.verify() {
            return ProbeLivenessOutcome::Unreachable;
        }
        let now_mono = self.node.env().monotonic_ms();
        let (outcome, kv_op) = {
            let Ok(mut st) = self.drop.lock() else {
                return ProbeLivenessOutcome::Unreachable;
            };
            let still_server = self.is_local_device_unlocked_and_active()
                && self.caps.storage_class != StorageClass::Ephemeral
                && st
                    .custodian
                    .as_ref()
                    .is_some_and(super::custodian::CustodianState::is_public_dht_active);
            if !still_server {
                return ProbeLivenessOutcome::NotFound;
            }
            if !check_pinned_card_vk(&st.dht.routing_table.pinned_vks, &card, true, now_mono) {
                return ProbeLivenessOutcome::Unreachable;
            }
            if card.mode != BlindDropCustodianMode::Active
                || card.storage_class == StorageClass::Ephemeral
            {
                let act = st
                    .dht
                    .routing_table
                    .handle_inactive_card(card, true, now_mono);
                if matches!(act, DhtIngestAction::RemoveInactive { .. }) {
                    let delete_op = Some(FabricKvOp::Delete {
                        bucket: FabricBucket::DhtRoutingTable as u8,
                        key: peer.as_bytes().to_vec(),
                    });
                    (ProbeLivenessOutcome::RemovedAlready, delete_op)
                } else {
                    (ProbeLivenessOutcome::Unreachable, None)
                }
            } else {
                match st
                    .dht
                    .routing_table
                    .mark_contact_alive(peer, &card, observed_ip, now_mono)
                {
                    MarkAliveOutcome::Alive { persist } => {
                        let put_op = persist.map(|row| FabricKvOp::Put {
                            bucket: FabricBucket::DhtRoutingTable as u8,
                            key: peer.as_bytes().to_vec(),
                            value: Bytes::from(row.to_canonical_bytes()),
                        });
                        (ProbeLivenessOutcome::Alive, put_op)
                    }
                    MarkAliveOutcome::EvictedSubnetCap => (
                        ProbeLivenessOutcome::RemovedAlready,
                        Some(FabricKvOp::Delete {
                            bucket: FabricBucket::DhtRoutingTable as u8,
                            key: peer.as_bytes().to_vec(),
                        }),
                    ),
                    MarkAliveOutcome::NotFound => (ProbeLivenessOutcome::NotFound, None),
                }
            }
        };
        if let Some(op) = kv_op {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort KV update after background DHT liveness probe"
            )]
            let _ = self.node.fabric_kv().commit(vec![op]).await;
        }
        outcome
    }

    async fn mark_dht_contact_failed(&self, endpoint: EndpointId, allow_evict_last: bool) {
        let is_server = self.is_configured_dht_server();
        let evicted = self.drop.lock().ok().and_then(|mut st| {
            if is_server {
                st.dht
                    .routing_table
                    .mark_contact_failed(endpoint, allow_evict_last)
            } else {
                st.dht
                    .client_cache
                    .mark_contact_failed(endpoint, allow_evict_last)
            }
        });
        if let Some(ev) = evicted {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort deletion of unreachable DHT contact"
            )]
            let _ = self
                .node
                .fabric_kv()
                .commit(vec![FabricKvOp::Delete {
                    bucket: FabricBucket::DhtRoutingTable as u8,
                    key: ev.as_bytes().to_vec(),
                }])
                .await;
        }
    }

    /// Verifies and ingests a batch of externally fetched [`BlindDhtNodeCardV1`] records
    /// (e.g., from a cold-start directory snapshot or bootstrap seed bundle), persists verified
    /// entries, and triggers background self-lookup for active DHT servers.
    pub async fn ingest_external_dht_cards(&self, cards: Vec<BlindDhtNodeCardV1>) -> usize {
        if !self.is_local_device_unlocked_and_active() || cards.is_empty() {
            return 0;
        }
        let mut changed = 0usize;
        for card in cards {
            if self.ingest_dht_card(card, None, false).await {
                changed += 1;
            }
        }
        if changed > 0 {
            if let Ok(mut st) = self.drop.lock() {
                st.dht.mailbox_custodians_cache.clear();
            }
            if let Some(fabric) = self.weak_self().upgrade() {
                let is_server = self.is_dht_server();
                let dedicated_only = self.is_dedicated_only();
                drop(n0_future::task::spawn(async move {
                    if is_server && !dedicated_only {
                        fabric.run_dht_self_lookup().await;
                    }
                    fabric.reconcile_drop_subscriptions().await;
                }));
            }
        }
        changed
    }

    /// Inbound `ConnectionPreambleV1::BlindDrop(DhtPing)` handler (under `ControlRpc` pool).
    pub(crate) async fn handle_dht_ping_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), crate::engine::FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        if frame.len() > MAX_DHT_RPC_FRAME_BYTES || !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Ok(req) = DhtPingReq::from_canonical_bytes(&frame) else {
            stream.close().await;
            return Ok(());
        };
        if let Some(card) = req.sender_card
            && card.endpoint == peer_endpoint
            && card.verify()
        {
            let _ = self.ingest_dht_card(card, remote_ip, true).await;
        }
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let responder_card = self.inbound_dht_responder_card().await;
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let resp = DhtPingResp { responder_card };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply frame before closing DhtPing stream"
        )]
        let _ = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(resp.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    /// Inbound `ConnectionPreambleV1::BlindDrop(DhtFindNode)` handler (under `ControlRpc` pool).
    pub(crate) async fn handle_dht_find_node_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), crate::engine::FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        if frame.len() > MAX_DHT_RPC_FRAME_BYTES || !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let Ok(req) = DhtFindNodeReq::from_canonical_bytes(&frame) else {
            stream.close().await;
            return Ok(());
        };
        if let Some(card) = req.sender_card
            && card.endpoint == peer_endpoint
            && card.verify()
        {
            let _ = self.ingest_dht_card(card, remote_ip, true).await;
        }
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let responder_card = self.inbound_dht_responder_card().await;
        if !self.is_local_device_unlocked_and_active() {
            stream.close().await;
            return Ok(());
        }
        let closest = if self.is_dht_server() {
            let max_results = usize::from(req.max_results).min(DHT_K);
            self.drop
                .lock()
                .map(|st| {
                    st.dht
                        .routing_table
                        .closest_contacts(req.target, max_results, Some(peer_endpoint))
                        .into_iter()
                        .map(|c| c.card)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let resp = DhtFindNodeResp {
            responder_card,
            closest,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply frame before closing DhtFindNode stream"
        )]
        let _ = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(resp.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    /// Sends a single `DhtPing` RPC to `peer`, verifies any returned `responder_card`, and
    /// ingests it with observed connection IP.
    pub async fn dht_ping_peer(
        &self,
        peer: EndpointId,
    ) -> Result<Option<BlindDhtNodeCardV1>, crate::engine::FabricError> {
        if peer == self.endpoint_id() {
            return Ok(None);
        }
        let sender_card = self.outbound_dht_sender_card().await;
        let (conn, stream) = self
            .open_blind_drop_stream(peer, BlindDropStreamKind::DhtPing)
            .await?;
        let req = DhtPingReq { sender_card };
        if let Err(err) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) if bytes.len() <= MAX_DHT_RPC_FRAME_BYTES => bytes,
            Ok(Some(_)) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "DhtPing response exceeds frame cap".into(),
                ));
            }
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "DhtPing stream closed before response".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        let observed_ip = conn.remote_ip();
        stream.close().await;
        conn.close().await;

        let resp = DhtPingResp::from_canonical_bytes(&resp_bytes)
            .map_err(node_substrate::KernelError::from)?;
        if let Some(card) = resp.responder_card
            && card.endpoint == peer
            && card.verify()
        {
            let _ = self.ingest_dht_card(card.clone(), observed_ip, true).await;
            return Ok(Some(card));
        }
        Ok(None)
    }

    async fn dht_find_node_peer(
        &self,
        peer: EndpointId,
        target: DhtNodeId,
        sender_card: Option<BlindDhtNodeCardV1>,
        max_results: u8,
    ) -> Result<FindNodeRpcOutcome, crate::engine::FabricError> {
        let (conn, stream) = self
            .open_blind_drop_stream(peer, BlindDropStreamKind::DhtFindNode)
            .await?;
        let req = DhtFindNodeReq {
            target,
            sender_card,
            max_results: max_results.clamp(1, u8::try_from(DHT_K).unwrap_or(20)),
        };
        if let Err(err) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) if bytes.len() <= MAX_DHT_RPC_FRAME_BYTES => bytes,
            Ok(Some(_)) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "DhtFindNode response exceeds frame cap".into(),
                ));
            }
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "DhtFindNode stream closed before response".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        let observed_ip = conn.remote_ip();
        stream.close().await;
        conn.close().await;

        let resp = DhtFindNodeResp::from_canonical_bytes(&resp_bytes)
            .map_err(node_substrate::KernelError::from)?;
        let self_ep = self.endpoint_id();

        let verified_responder = match resp.responder_card {
            Some(card) if card.endpoint == peer && card.verify() => {
                let _ = self.ingest_dht_card(card.clone(), observed_ip, true).await;
                Some(card)
            }
            _ => None,
        };

        let mut verified_closest = Vec::with_capacity(resp.closest.len());
        let mut seen = BTreeSet::new();
        for card in resp.closest {
            if card.endpoint == self_ep
                || card.mode != BlindDropCustodianMode::Active
                || !seen.insert(card.endpoint)
                || !card.verify()
            {
                continue;
            }
            // Keep unprobed `FIND_NODE` referrals strictly in the temporary lookup candidate
            // shortlist; ingest ONLY after a transport-authenticated live RPC response with
            // observed `conn.remote_ip()`.
            verified_closest.push(card);
        }
        Ok(FindNodeRpcOutcome {
            responder_card: verified_responder,
            closest: verified_closest,
        })
    }

    /// Runs a concurrent (`alpha = 3`) Kademlia iterative `FIND_NODE` lookup for `target`,
    /// returning up to `k` (capped at `DHT_K`) verified active DHT node cards sorted ascending
    /// by XOR distance to `target`.
    pub async fn find_closest_dht_nodes(
        &self,
        target: DhtNodeId,
        k: usize,
    ) -> Vec<BlindDhtNodeCardV1> {
        if k == 0 || self.is_dedicated_only() {
            return Vec::new();
        }
        let is_server = self.is_dht_server();
        let target_k = k.min(DHT_K);
        let convergence_k = target_k.clamp(DHT_ALPHA * 2, DHT_K);
        let self_ep = self.endpoint_id();
        let sender_card = self.outbound_dht_sender_card().await;

        let mut known: BTreeMap<EndpointId, BlindDhtNodeCardV1> = BTreeMap::new();
        if let Ok(st) = self.drop.lock() {
            for contact in st
                .dht
                .closest_contacts(is_server, target, DHT_K, Some(self_ep))
            {
                known.insert(contact.card.endpoint, contact.card);
            }
        }
        let mut unprobed_seeds: Vec<EndpointId> = self
            .blind_anchors_snapshot()
            .into_iter()
            .filter(|ep| *ep != self_ep && !known.contains_key(ep))
            .collect();

        let mut queried: BTreeSet<EndpointId> = BTreeSet::new();
        let mut responded_active: BTreeSet<EndpointId> = BTreeSet::new();
        let mut failed_or_inactive: BTreeSet<EndpointId> = BTreeSet::new();
        let mut transport_failed: Vec<EndpointId> = Vec::new();
        let mut total_queries = 0usize;
        let max_results = u8::try_from(DHT_K).unwrap_or(20);

        for _round in 0..MAX_LOOKUP_ROUNDS {
            if total_queries >= MAX_LOOKUP_QUERIES {
                break;
            }
            let mut batch: Vec<EndpointId> = Vec::with_capacity(DHT_ALPHA);
            while batch.len() < DHT_ALPHA {
                let Some(seed_ep) = unprobed_seeds.pop() else {
                    break;
                };
                if !queried.contains(&seed_ep) && !failed_or_inactive.contains(&seed_ep) {
                    batch.push(seed_ep);
                }
            }

            if batch.len() < DHT_ALPHA {
                let mut ranked: Vec<([u8; 32], EndpointId)> = known
                    .values()
                    .filter(|c| !failed_or_inactive.contains(&c.endpoint))
                    .map(|c| (target.xor_distance(&c.dht_node_id()), c.endpoint))
                    .collect();
                ranked.sort_unstable();

                if batch.is_empty() {
                    let top_converged = !ranked.is_empty()
                        && ranked
                            .iter()
                            .take(convergence_k)
                            .all(|(_, ep)| responded_active.contains(ep));
                    if top_converged {
                        break;
                    }
                }
                for (_, ep) in ranked {
                    if batch.len() >= DHT_ALPHA {
                        break;
                    }
                    if !queried.contains(&ep) && !batch.contains(&ep) {
                        batch.push(ep);
                    }
                }
            }

            let remaining = MAX_LOOKUP_QUERIES.saturating_sub(total_queries);
            batch.truncate(remaining);
            if batch.is_empty() {
                break;
            }
            for &ep in &batch {
                queried.insert(ep);
                if let Some(card) = known.get(&ep)
                    && !card.addrs.is_empty()
                {
                    self.node.raw_net().add_peer_addrs(ep, card.addrs.clone());
                }
            }
            total_queries = total_queries.saturating_add(batch.len());

            let futs = batch.into_iter().map(|ep| {
                let card = sender_card.clone();
                async move {
                    let res =
                        Box::pin(self.dht_find_node_peer(ep, target, card, max_results)).await;
                    (ep, res)
                }
            });
            let results = join_all(futs).await;

            for (ep, res) in results {
                match res {
                    Ok(outcome) => {
                        if let Some(rcard) = outcome.responder_card {
                            if rcard.mode == BlindDropCustodianMode::Active {
                                known.insert(ep, rcard);
                                responded_active.insert(ep);
                            } else {
                                known.remove(&ep);
                                failed_or_inactive.insert(ep);
                            }
                        } else {
                            // Live RPC succeeded, but peer returned no active card (e.g. rebooted
                            // into client-only Off mode) — penalize immediately.
                            self.mark_dht_contact_failed(ep, true).await;
                            known.remove(&ep);
                            failed_or_inactive.insert(ep);
                        }
                        for returned in outcome.closest {
                            if returned.endpoint == self_ep
                                || failed_or_inactive.contains(&returned.endpoint)
                            {
                                continue;
                            }
                            let should_insert = match known.get(&returned.endpoint) {
                                None => true,
                                Some(prev) => {
                                    prev.card_vk == returned.card_vk && returned.seq > prev.seq
                                }
                            };
                            if should_insert {
                                known.insert(returned.endpoint, returned);
                            }
                        }
                    }
                    Err(_) => {
                        transport_failed.push(ep);
                        known.remove(&ep);
                        failed_or_inactive.insert(ep);
                    }
                }
            }
        }

        // Only penalize/evict unreachable contacts when we observed at least one live response
        // during this lookup; an all-failed lookup indicates local offline/airplane-mode state
        // and must never wipe the node's routing table or client cache.
        if !responded_active.is_empty() {
            for ep in transport_failed {
                self.mark_dht_contact_failed(ep, false).await;
            }
        }

        let mut responsive: Vec<([u8; 32], EndpointId, BlindDhtNodeCardV1)> = known
            .iter()
            .filter(|(ep, _)| responded_active.contains(*ep))
            .map(|(&ep, card)| (target.xor_distance(&card.dht_node_id()), ep, card.clone()))
            .collect();
        responsive.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut out: Vec<BlindDhtNodeCardV1> = responsive
            .into_iter()
            .take(target_k)
            .map(|(_, _, card)| card)
            .collect();
        if out.len() < target_k {
            let mut remaining_known: Vec<([u8; 32], EndpointId, BlindDhtNodeCardV1)> = known
                .into_iter()
                .filter(|(ep, _)| !responded_active.contains(ep))
                .map(|(ep, card)| (target.xor_distance(&card.dht_node_id()), ep, card))
                .collect();
            remaining_known.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, _, card) in remaining_known {
                if out.len() >= target_k {
                    break;
                }
                out.push(card);
            }
        }
        out
    }

    /// Synchronous cached fallback returning up to `k` blind custodian endpoints:
    /// configured `dedicated_nodes` first, then (unless `dedicated_only == true`) explicit
    /// `blind_anchors` and XOR-closest cached active DHT contacts.
    pub fn discover_blind_drop_custodians_cached(
        &self,
        target_bucket: DropBucketId,
        k: usize,
    ) -> Vec<EndpointId> {
        self.discover_blind_targets_cached_for_id(DhtNodeId::from_bucket_id(target_bucket), k)
    }

    fn discover_blind_targets_cached_for_id(&self, target: DhtNodeId, k: usize) -> Vec<EndpointId> {
        if k == 0 {
            return Vec::new();
        }
        let self_ep = self.endpoint_id();
        let mut out = Vec::with_capacity(k.min(DHT_K));
        for ep in self.dedicated_blind_endpoints_snapshot() {
            if ep != self_ep && !out.contains(&ep) {
                out.push(ep);
                if out.len() >= k {
                    return out;
                }
            }
        }
        if self.is_dedicated_only() {
            return out;
        }
        for ep in self.blind_anchors_snapshot() {
            if ep != self_ep && !out.contains(&ep) {
                out.push(ep);
                if out.len() >= k {
                    return out;
                }
            }
        }
        let is_server = self.is_dht_server();
        if let Ok(st) = self.drop.lock() {
            for contact in st.dht.closest_contacts(is_server, target, k, Some(self_ep)) {
                if !out.contains(&contact.card.endpoint) {
                    out.push(contact.card.endpoint);
                    if out.len() >= k {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Discovers up to `k` write targets for an arbitrary 256-bit `DhtNodeId` (mailbox or chunk):
    /// configured `dedicated_nodes` first; if `dedicated_only == true`, NEVER queries or dials
    /// the public Kademlia DHT; otherwise fills remaining slots via `blind_anchors`, iterative
    /// Kademlia `FIND_NODE`, and cached XOR-closest fallback.
    pub(crate) async fn discover_blind_targets_for_id(
        &self,
        target: DhtNodeId,
        k: usize,
    ) -> Vec<EndpointId> {
        if k == 0 {
            return Vec::new();
        }
        let self_ep = self.endpoint_id();
        let mut out = Vec::with_capacity(k.min(DHT_K));
        for ep in self.dedicated_blind_endpoints_snapshot() {
            if ep != self_ep && !out.contains(&ep) {
                out.push(ep);
                if out.len() >= k {
                    return out;
                }
            }
        }
        if self.is_dedicated_only() {
            return out;
        }
        for ep in self.blind_anchors_snapshot() {
            if ep != self_ep && !out.contains(&ep) {
                out.push(ep);
                if out.len() >= k {
                    return out;
                }
            }
        }

        let found = self.find_closest_dht_nodes(target, k).await;
        for card in found {
            if card.endpoint != self_ep && !out.contains(&card.endpoint) {
                out.push(card.endpoint);
                if out.len() >= k {
                    return out;
                }
            }
        }

        if out.len() < k {
            for ep in self.discover_blind_targets_cached_for_id(target, k) {
                if !out.contains(&ep) {
                    out.push(ep);
                    if out.len() >= k {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Discovers read targets for a 256-bit `DhtNodeId`: tries ALL configured `dedicated_nodes`
    /// first, then (unless `dedicated_only == true`) falls back to `blind_anchors`, iterative
    /// Kademlia `FIND_NODE(target, k)`, and cached XOR-closest contacts.
    pub(crate) async fn discover_blind_read_targets_for_id(
        &self,
        target: DhtNodeId,
        k: usize,
    ) -> Vec<EndpointId> {
        let self_ep = self.endpoint_id();
        let mut out = self.dedicated_blind_endpoints_snapshot();
        if self.is_dedicated_only() || k == 0 {
            return out;
        }
        for ep in self.blind_anchors_snapshot() {
            if ep != self_ep && !out.contains(&ep) {
                out.push(ep);
            }
        }
        let found = self.find_closest_dht_nodes(target, k).await;
        for card in found {
            if card.endpoint != self_ep && !out.contains(&card.endpoint) {
                out.push(card.endpoint);
            }
        }
        for ep in self.discover_blind_targets_cached_for_id(target, k) {
            if !out.contains(&ep) {
                out.push(ep);
            }
        }
        out
    }

    /// Discovers up to `k` BlindDrop custodian endpoints for `target_bucket`:
    /// prioritizes configured `dedicated_nodes`, respects `dedicated_only` strictly (zero public
    /// DHT dials), and otherwise fills via `blind_anchors` and concurrent Kademlia `FIND_NODE`.
    pub async fn discover_blind_drop_custodians_async(
        &self,
        target_bucket: DropBucketId,
        k: usize,
    ) -> Vec<EndpointId> {
        self.discover_blind_targets_for_id(DhtNodeId::from_bucket_id(target_bucket), k)
            .await
    }

    /// Cached subscription custodian lookup avoiding redundant per-tick `FIND_NODE` RPC storms
    /// while live multiplexed subscriptions remain healthy. Re-runs full iterative `FIND_NODE`
    /// whenever a mailbox is new, a cached custodian's subscription died, or the refresh TTL expires.
    pub(crate) async fn discover_blind_drop_custodians_for_subscription(
        &self,
        target_bucket: DropBucketId,
        k: usize,
        live_subs: &BTreeMap<EndpointId, bool>,
    ) -> Vec<EndpointId> {
        if self.is_dedicated_only() {
            return self
                .dedicated_blind_endpoints_snapshot()
                .into_iter()
                .take(k)
                .collect();
        }
        let now_mono = self.node.env().monotonic_ms();
        let cached = self.drop.lock().ok().and_then(|st| {
            if st.client_routing.dedicated_only {
                return None;
            }
            let (ts, eps) = st.dht.mailbox_custodians_cache.get(&target_bucket)?;
            if eps.is_empty()
                || now_mono.saturating_sub(*ts) >= DHT_BUCKET_REFRESH_INTERVAL_MS
                || eps.iter().any(|ep| live_subs.get(ep) != Some(&true))
            {
                return None;
            }
            Some(eps.clone())
        });
        if let Some(eps) = cached {
            return eps;
        }
        let fresh = self
            .discover_blind_drop_custodians_async(target_bucket, k)
            .await;
        if !fresh.is_empty()
            && let Ok(mut st) = self.drop.lock()
            && !st.client_routing.dedicated_only
        {
            if st.dht.mailbox_custodians_cache.len() >= MAX_MAILBOX_CUSTODIAN_CACHE_ENTRIES
                && let Some(oldest_key) = st
                    .dht
                    .mailbox_custodians_cache
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(&bk, _)| bk)
            {
                st.dht.mailbox_custodians_cache.remove(&oldest_key);
            }
            st.dht
                .mailbox_custodians_cache
                .insert(target_bucket, (now_mono, fresh.clone()));
        }
        fresh
    }

    /// Returns a snapshot of `(custodian_endpoint, subscribed_bucket_count)` for all currently
    /// alive multiplexed `BlindDrop::Subscribe` streams.
    pub async fn active_drop_subscription_snapshot(&self) -> Vec<(EndpointId, usize)> {
        let subs = self.drop_subscriptions.lock().await;
        subs.iter()
            .filter(|(_, sub)| sub.alive.load(std::sync::atomic::Ordering::Acquire))
            .map(|(&ep, sub)| (ep, sub.buckets.len()))
            .collect()
    }

    /// Runs a Kademlia self-lookup (`FIND_NODE(self_dht_id)`) on active DHT servers to populate
    /// local k-buckets and announce self to XOR neighbors.
    pub async fn run_dht_self_lookup(&self) {
        if !self.is_local_device_unlocked_and_active()
            || !self.is_dht_server()
            || self.is_dedicated_only()
        {
            return;
        }
        if !self.has_blind_drop_targets() {
            return;
        }
        if self.ensure_local_dht_pow_nonce().await.is_err() {
            return;
        }
        let self_id = self.local_dht_node_id();
        let now_mono = self.node.env().monotonic_ms();
        if let Ok(mut st) = self.drop.lock() {
            st.dht.last_self_lookup_mono_ms = Some(now_mono);
        }
        let _ = self.find_closest_dht_nodes(self_id, DHT_K).await;
    }

    /// Periodic Blind Kademlia DHT maintenance:
    /// - For active DHT servers: runs initial boot self-lookup, refreshes stale k-buckets with a
    ///   random in-bucket target, and probes stale contacts via `DhtPing`.
    /// - For client-only nodes: probes stale cached servers via `DhtPing` (`sender_card: None`)
    ///   without ever joining remote routing tables.
    pub async fn run_dht_maintenance_tick(&self) {
        if !self.is_local_device_unlocked_and_active() || self.is_dedicated_only() {
            return;
        }
        let now_mono = self.node.env().monotonic_ms();
        let is_server = self.is_dht_server();

        if is_server {
            let _ = self.build_local_dht_card(false).await;
            let need_initial_self_lookup = self
                .drop
                .lock()
                .is_ok_and(|st| st.dht.last_self_lookup_mono_ms.is_none());
            if need_initial_self_lookup && self.has_blind_drop_targets() {
                self.run_dht_self_lookup().await;
            }

            let refresh_bucket = self
                .drop
                .lock()
                .ok()
                .and_then(|st| st.dht.routing_table.stale_bucket_for_refresh(now_mono));
            if let Some(bucket_idx) = refresh_bucket {
                let mut entropy = [0u8; 32];
                self.node.env().fill_random(&mut entropy);
                let target = self
                    .local_dht_node_id()
                    .random_in_bucket(bucket_idx, entropy);
                if let Some(target_id) = target {
                    let _ = self.find_closest_dht_nodes(target_id, DHT_K).await;
                    if let Ok(mut st) = self.drop.lock() {
                        st.dht
                            .routing_table
                            .mark_bucket_refreshed(bucket_idx, now_mono);
                    }
                }
            }

            let to_probe = self
                .drop
                .lock()
                .map(|st| st.dht.routing_table.stale_contacts_to_probe(now_mono, 3))
                .unwrap_or_default();
            self.probe_stale_dht_contacts(to_probe).await;
        } else if !self.is_dedicated_only() {
            let to_probe = self
                .drop
                .lock()
                .map(|st| st.dht.client_cache.stale_contacts_to_probe(now_mono, 2))
                .unwrap_or_default();
            self.probe_stale_dht_contacts(to_probe).await;
        }
    }

    async fn probe_stale_dht_contacts(&self, to_probe: Vec<EndpointId>) {
        let probe_count = to_probe.len();
        let mut any_probe_ok = false;
        let mut failed_online_probes = Vec::new();
        let mut failed_transport_probes = Vec::new();
        for ep in to_probe {
            match self.dht_ping_peer(ep).await {
                Ok(Some(card)) if card.mode == BlindDropCustodianMode::Active => {
                    any_probe_ok = true;
                }
                Ok(Some(_)) => {
                    // Valid Draining/Off card was already processed by `ingest_dht_card`.
                    any_probe_ok = true;
                }
                Ok(None) => {
                    // Transport succeeded (node is online) but peer returned no active card
                    // (e.g., rebooted into client-only Off mode): count as failure & allow
                    // evicting even the sole contact.
                    any_probe_ok = true;
                    failed_online_probes.push(ep);
                }
                Err(_) => {
                    failed_transport_probes.push(ep);
                }
            }
        }
        for ep in failed_online_probes {
            self.mark_dht_contact_failed(ep, true).await;
        }
        if any_probe_ok || probe_count == 1 {
            for ep in failed_transport_probes {
                self.mark_dht_contact_failed(ep, false).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn from_hex(hex_str: &str) -> Vec<u8> {
        assert_eq!(hex_str.len() % 2, 0);
        let bytes = hex_str.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let (chunks, rem) = bytes.as_chunks::<2>();
        assert!(rem.is_empty());
        for chunk in chunks {
            let s = std::str::from_utf8(chunk).expect("utf8");
            out.push(u8::from_str_radix(s, 16).expect("hex"));
        }
        out
    }

    fn make_card_with_ip(
        ep_byte: u8,
        signer_seed: u8,
        mode: BlindDropCustodianMode,
        seq: u64,
        addr: Option<&str>,
    ) -> BlindDhtNodeCardV1 {
        let ep = EndpointId::from_bytes([ep_byte; 32]);
        let signer = SigningKeyPair::from_seed([signer_seed; 32]);
        let addrs = addr.map_or_else(Vec::new, |s| vec![s.to_owned()]);
        BlindDhtNodeCardV1::sign(ep, StorageClass::AlwaysOn, mode, seq, addrs, &signer)
    }

    #[test]
    fn blind_dht_node_card_deterministic_cbor_vector_verifies() {
        let ep = EndpointId::from_bytes([0x11; 32]);
        let signer = SigningKeyPair::from_seed([0x22; 32]);
        let card = BlindDhtNodeCardV1::sign(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            1,
            vec!["198.51.100.7:4433".to_owned()],
            &signer,
        );
        assert!(card.verify());
        assert!(verify_dht_id_pow(
            ep,
            card.dht_pow_nonce,
            DEFAULT_DHT_ID_POW_BITS
        ));
        let raw = card.to_canonical_bytes();
        assert!(raw.len() <= MAX_DHT_CARD_BYTES);
        let decoded = BlindDhtNodeCardV1::from_canonical_bytes(&raw).expect("roundtrip");
        assert_eq!(decoded, card);

        // Verify deterministic expected values (reproducible byte-for-byte across Rust & TS).
        let expected_nonce = solve_dht_id_pow(ep, DEFAULT_DHT_ID_POW_BITS);
        assert_eq!(card.dht_pow_nonce, expected_nonce);
        assert_eq!(card.dht_node_id(), derive_dht_node_id(ep, expected_nonce));
        const EXPECTED_POW_NONCE: u64 = 12_224;
        const EXPECTED_DHT_NODE_ID_HEX: &str =
            "cbc5ebf39e4b8f798bfdbb28657afc9275e3bc1cdc838509b3d9204902a9cd32";
        const EXPECTED_CARD_VK_HEX: &str =
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
        const EXPECTED_CBOR_HEX: &str = "89015820111111111111111111111111111111111111111111111111111111111111111103010181713139382e35312e3130302e373a343433335820a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0192fc05840be0db6efb9358237b4d816be7716cf2ad3f4e41272cc7a816eba1caa72eb1d567cd508f42e100a2bddc394dbafaf151d99a962dba0354916678d9d7c12379803";

        assert_eq!(card.dht_pow_nonce, EXPECTED_POW_NONCE);
        assert_eq!(
            to_hex(card.dht_node_id().as_bytes()),
            EXPECTED_DHT_NODE_ID_HEX
        );
        assert_eq!(to_hex(card.card_vk.as_bytes()), EXPECTED_CARD_VK_HEX);
        let hex_cbor = to_hex(&raw);
        assert_eq!(hex_cbor, EXPECTED_CBOR_HEX);
        assert_eq!(
            BlindDhtNodeCardV1::from_canonical_bytes(&from_hex(EXPECTED_CBOR_HEX)).expect("decode"),
            card
        );

        // Verify invalid PoW is rejected even with valid Ed25519 signature.
        let mut bad_nonce = 0u64;
        while verify_dht_id_pow(ep, bad_nonce, DEFAULT_DHT_ID_POW_BITS) {
            bad_nonce = bad_nonce.wrapping_add(1);
        }
        let bad_pow_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            1,
            vec!["198.51.100.7:4433".to_owned()],
            bad_nonce,
            &signer,
        );
        assert!(!bad_pow_card.verify());

        // Verify Ephemeral storage class and empty/control-char addrs are rejected.
        let eph_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            ep,
            StorageClass::Ephemeral,
            BlindDropCustodianMode::Active,
            1,
            vec!["198.51.100.7:4433".to_owned()],
            expected_nonce,
            &signer,
        );
        assert!(!eph_card.verify());
        let mut empty_addr_card = card.clone();
        empty_addr_card.addrs = vec![String::new()];
        assert!(!empty_addr_card.verify());
    }

    #[test]
    fn dht_node_id_xor_distance_and_bucket_index_are_consistent() {
        let a = DhtNodeId::from_bytes([0x00; 32]);
        assert_eq!(a.bucket_index(&a), None);

        let mut b_bytes = [0x00; 32];
        b_bytes[31] = 0x01;
        assert_eq!(a.bucket_index(&DhtNodeId::from_bytes(b_bytes)), Some(0));

        let mut c_bytes = [0x00; 32];
        c_bytes[0] = 0x80;
        assert_eq!(a.bucket_index(&DhtNodeId::from_bytes(c_bytes)), Some(255));

        for bucket_idx in [0usize, 1, 7, 8, 127, 254, 255] {
            let target = a
                .random_in_bucket(bucket_idx, [0x5A; 32])
                .expect("in bucket");
            assert_eq!(a.bucket_index(&target), Some(bucket_idx));
        }
    }

    #[test]
    fn routing_table_enforces_subnet_eclipse_caps_tofu_pinning_and_client_exclusion() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let self_id =
            derive_dht_node_id(self_ep, solve_dht_id_pow(self_ep, DEFAULT_DHT_ID_POW_BITS));
        let mut rt = KademliaRoutingTable::new(self_id);

        // 1. Client-only / non-Active / Ephemeral cards MUST NEVER enter routing table.
        let off_card = make_card_with_ip(
            0x02,
            0x02,
            BlindDropCustodianMode::Off,
            1,
            Some("1.1.1.1:4433"),
        );
        assert_eq!(
            rt.ingest_card(self_ep, off_card, None, true, 1_000),
            DhtIngestAction::Ignored
        );
        let draining_card = make_card_with_ip(
            0x03,
            0x03,
            BlindDropCustodianMode::Draining,
            1,
            Some("1.1.1.2:4433"),
        );
        assert_eq!(
            rt.ingest_card(self_ep, draining_card, None, true, 1_000),
            DhtIngestAction::Ignored
        );
        assert_eq!(rt.contact_count(), 0);

        // 2. Per-bucket /24 cap (max 2) AND global /24 cap (max 8) on observed IPv4 & IPv6.
        //    Generate cards landing in the same bucket (bucket 255 has ~50% probability, so
        //    collect enough distinct endpoints sharing the same bucket and same /24).
        let mut same_bucket_cards = Vec::new();
        for tag in 10u8..250u8 {
            let ep = EndpointId::from_bytes([tag; 32]);
            let signer = SigningKeyPair::from_seed([tag; 32]);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("45.33.12.{}:4433", (tag % 200) + 1)],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                same_bucket_cards.push(card);
                if same_bucket_cards.len() == 4 {
                    break;
                }
            }
        }
        assert_eq!(same_bucket_cards.len(), 4);
        let ip_base: IpAddr = "45.33.12.10".parse().expect("v4");
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                same_bucket_cards[0].clone(),
                Some(ip_base),
                true,
                1_000
            ),
            DhtIngestAction::PersistActive { .. }
        ));
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                same_bucket_cards[1].clone(),
                Some("45.33.12.11".parse().expect("v4")),
                true,
                1_000
            ),
            DhtIngestAction::PersistActive { .. }
        ));
        // 3rd contact in same bucket & same /24 (including IPv4-mapped IPv6!) MUST be rejected.
        assert_eq!(
            rt.ingest_card(
                self_ep,
                same_bucket_cards[2].clone(),
                Some("::ffff:45.33.12.12".parse().expect("mapped v4")),
                true,
                1_000
            ),
            DhtIngestAction::Ignored
        );

        // 3. IPv6 /48 cap (max 2 per bucket).
        let mut v6_cards = Vec::new();
        for tag in 100u8..250u8 {
            let mut raw = [0u8; 32];
            raw[0] = tag;
            raw[1] = 0x66;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec!["[2606:4700:4700::1]:4433".to_owned()],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                v6_cards.push(card);
                if v6_cards.len() == 3 {
                    break;
                }
            }
        }
        assert_eq!(v6_cards.len(), 3);
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                v6_cards[0].clone(),
                Some("2606:4700:4700:0001::1".parse().expect("v6")),
                true,
                1_000
            ),
            DhtIngestAction::PersistActive { .. }
        ));
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                v6_cards[1].clone(),
                Some("2606:4700:4700:0002::1".parse().expect("v6")),
                true,
                1_000
            ),
            DhtIngestAction::PersistActive { .. }
        ));
        assert_eq!(
            rt.ingest_card(
                self_ep,
                v6_cards[2].clone(),
                Some("2606:4700:4700:0003::1".parse().expect("v6")),
                true,
                1_000
            ),
            DhtIngestAction::Ignored
        );

        // 4. TOFU `card_vk` pinning blocks third-party forged `Draining` griefing cards, while
        //    a genuine `Draining` card signed by the pinned key removes the contact.
        let target_card = same_bucket_cards[0].clone();
        let attacker = SigningKeyPair::from_seed([0xEE; 32]);
        let forged_drain = BlindDhtNodeCardV1::sign_with_pow_nonce(
            target_card.endpoint,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Draining,
            999,
            Vec::new(),
            target_card.dht_pow_nonce,
            &attacker,
        );
        assert!(forged_drain.verify());
        assert_eq!(
            rt.ingest_card(self_ep, forged_drain, Some(ip_base), true, 2_000),
            DhtIngestAction::Ignored
        );
        assert!(rt.contains(target_card.endpoint));

        let real_signer = SigningKeyPair::from_seed([target_card.endpoint.as_bytes()[0]; 32]);
        let real_drain = BlindDhtNodeCardV1::sign_with_pow_nonce(
            target_card.endpoint,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Draining,
            2,
            Vec::new(),
            target_card.dht_pow_nonce,
            &real_signer,
        );
        assert_eq!(
            rt.ingest_card(self_ep, real_drain, Some(ip_base), true, 2_000),
            DhtIngestAction::RemoveInactive {
                endpoint: target_card.endpoint
            }
        );
        assert!(!rt.contains(target_card.endpoint));
    }

    #[test]
    fn routing_table_enforces_global_subnet_cap_unverified_cap_and_churn_resistance() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let self_id =
            derive_dht_node_id(self_ep, solve_dht_id_pow(self_ep, DEFAULT_DHT_ID_POW_BITS));
        let mut rt = KademliaRoutingTable::new(self_id);

        // Global /24 cap = 8 across all buckets.
        let mut accepted_same_slash24 = 0usize;
        for i in 0u16..200u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[1] = 0x77;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let ip: IpAddr = format!("8.8.8.{}", (i % 250) + 1).parse().expect("v4");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("{ip}:4433")],
                &signer,
            );
            if matches!(
                rt.ingest_card(self_ep, card, Some(ip), true, 1_000),
                DhtIngestAction::PersistActive { .. }
            ) {
                accepted_same_slash24 += 1;
            }
        }
        assert_eq!(
            accepted_same_slash24, MAX_CONTACTS_PER_SUBNET_GLOBAL,
            "Global /24 cap must strictly bound total entries from one subnet to 8"
        );

        // Unverified / relay-only cap = 10 in one k-bucket, and verified public-IP contacts
        // displace unverified contacts when bucket is full while healthy verified contacts resist churn.
        let mut rt2 = KademliaRoutingTable::new(self_id);
        let mut relay_accepted = 0usize;
        for i in 0u16..300u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[1] = u8::try_from((i >> 8) & 0xff).expect("u8");
            raw[2] = 0x88;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec!["https://relay.example.com/".to_owned()],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255)
                && matches!(
                    rt2.ingest_card(self_ep, card, None, true, 1_000),
                    DhtIngestAction::PersistActive { .. }
                )
            {
                relay_accepted += 1;
            }
        }
        assert_eq!(
            relay_accepted, MAX_UNVERIFIED_SUBNET_PER_BUCKET,
            "Relay-only/unverified peers must be capped at 10 per k-bucket"
        );

        // Fill remaining 10 slots in bucket 255 with distinct public /24 peers.
        let mut pub_added = 0usize;
        for i in 0u16..400u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[1] = u8::try_from((i >> 8) & 0xff).expect("u8");
            raw[2] = 0x99;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let oct2 = u8::try_from((i % 200) + 1).expect("u8");
            let oct3 = u8::try_from(((i / 200) % 200) + 1).expect("u8");
            let ip: IpAddr = format!("93.{oct2}.{oct3}.1").parse().expect("v4");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("{ip}:4433")],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                let res = rt2.ingest_card(self_ep, card, Some(ip), true, 1_000);
                if matches!(res, DhtIngestAction::PersistActive { .. }) {
                    pub_added += 1;
                    if pub_added == DHT_K {
                        break;
                    }
                }
            }
        }
        // All 10 relay-only contacts should have been displaced by the 20 verified public-IP contacts!
        assert_eq!(rt2.bucket_contacts(255).len(), DHT_K);
        assert!(
            rt2.bucket_contacts(255)
                .iter()
                .all(|c| c.observed_subnet.is_some()),
            "Verified public-IP contacts must displace unverified relay-only contacts when full"
        );

        // Now bucket 255 is full of 20 healthy verified public-IP contacts at t=1_000.
        // A churn flood at t=2_000 (< 60s grace) MUST NOT overwrite ANY incumbent!
        let snapshot_before: Vec<EndpointId> = rt2
            .bucket_contacts(255)
            .iter()
            .map(|c| c.card.endpoint)
            .collect();
        for i in 1u16..100u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[2] = 0xAA;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let ip: IpAddr = format!("104.16.{}.1", (i % 200) + 1).parse().expect("v4");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("{ip}:4433")],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                assert_eq!(
                    rt2.ingest_card(self_ep, card, Some(ip), true, 2_000),
                    DhtIngestAction::Ignored,
                    "Healthy recently-verified contacts must resist churn floods"
                );
            }
        }
        let snapshot_after: Vec<EndpointId> = rt2
            .bucket_contacts(255)
            .iter()
            .map(|c| c.card.endpoint)
            .collect();
        assert_eq!(snapshot_before, snapshot_after);

        // After grace window elapses (t = 100_000), incoming contact triggers ProbeBeforeEvict
        // rather than blindly overwriting the oldest incumbent!
        let mut saw_probe = false;
        for i in 1u16..100u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[2] = 0xBB;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let ip: IpAddr = format!("104.17.{}.1", (i % 200) + 1).parse().expect("v4");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("{ip}:4433")],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                let act = rt2.ingest_card(self_ep, card, Some(ip), true, 100_000);
                assert!(matches!(act, DhtIngestAction::ProbeBeforeEvict { .. }));
                saw_probe = true;
                break;
            }
        }
        assert!(saw_probe);
    }

    #[test]
    fn relay_only_spoofed_card_addrs_cannot_bypass_unverified_cap_or_evict_verified_incumbents() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let self_id =
            derive_dht_node_id(self_ep, solve_dht_id_pow(self_ep, DEFAULT_DHT_ID_POW_BITS));
        let mut rt = KademliaRoutingTable::new(self_id);

        // 1. Relay-only attacker (`observed_ip == None`) spoofing 20+ distinct public /24s in
        //    `card.addrs` MUST still be capped at MAX_UNVERIFIED_SUBNET_PER_BUCKET (10).
        let mut spoofed_accepted = 0usize;
        let mut spoofed_attempts = 0usize;
        for i in 0u16..500u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[1] = u8::try_from((i >> 8) & 0xff).expect("u8");
            raw[2] = 0xC1;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let oct2 = u8::try_from((i % 200) + 1).expect("u8");
            let oct3 = u8::try_from(((i / 200) % 200) + 1).expect("u8");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("45.{oct2}.{oct3}.7:4433")],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                spoofed_attempts += 1;
                if matches!(
                    rt.ingest_card(self_ep, card, None, true, 1_000),
                    DhtIngestAction::PersistActive { .. }
                ) {
                    spoofed_accepted += 1;
                }
                if spoofed_attempts >= 20 {
                    break;
                }
            }
        }
        assert!(spoofed_attempts >= 20);
        assert_eq!(
            spoofed_accepted, MAX_UNVERIFIED_SUBNET_PER_BUCKET,
            "Relay-only peers spoofing distinct public /24s in card.addrs MUST be bounded by MAX_UNVERIFIED_SUBNET_PER_BUCKET"
        );
        assert!(
            rt.bucket_contacts(255)
                .iter()
                .all(|c| c.observed_subnet.is_none() && c.advertised_subnet.is_some()),
            "Spoofed card.addrs MUST remain unverified (observed_subnet == None)"
        );

        // 2. Additive defense: 3 relay-only peers advertising the SAME /24 in `card.addrs` are
        //    capped at MAX_CONTACTS_PER_SUBNET_PER_BUCKET (2).
        let mut rt_same_adv = KademliaRoutingTable::new(self_id);
        let mut same_adv_accepted = 0usize;
        let mut same_adv_attempts = 0usize;
        for i in 0u16..100u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[2] = 0xC2;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("45.88.77.{}:4433", (i % 200) + 1)],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                same_adv_attempts += 1;
                if matches!(
                    rt_same_adv.ingest_card(self_ep, card, None, true, 1_000),
                    DhtIngestAction::PersistActive { .. }
                ) {
                    same_adv_accepted += 1;
                }
                if same_adv_attempts >= 5 {
                    break;
                }
            }
        }
        assert_eq!(
            same_adv_accepted, MAX_CONTACTS_PER_SUBNET_PER_BUCKET,
            "Advertised public /24 cap must remain enforced additively on unverified peers"
        );

        // 3. Fill bucket 255 with 20 verified direct-IP contacts (`observed_ip = Some(...)`).
        //    Relay-only attackers spoofing fresh /24s in `card.addrs` MUST NOT evict OR trigger
        //    ProbeBeforeEvict on ANY verified direct-IP incumbent, even past grace window!
        let mut verified_added = 0usize;
        for i in 0u16..400u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[1] = u8::try_from((i >> 8) & 0xff).expect("u8");
            raw[2] = 0xC3;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let oct2 = u8::try_from((i % 200) + 1).expect("u8");
            let oct3 = u8::try_from(((i / 200) % 200) + 1).expect("u8");
            let ip: IpAddr = format!("91.{oct2}.{oct3}.1").parse().expect("v4");
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("{ip}:4433")],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255)
                && matches!(
                    rt.ingest_card(self_ep, card, Some(ip), true, 1_000),
                    DhtIngestAction::PersistActive { .. }
                )
            {
                verified_added += 1;
                if verified_added == DHT_K {
                    break;
                }
            }
        }
        assert_eq!(rt.bucket_contacts(255).len(), DHT_K);
        assert!(
            rt.bucket_contacts(255)
                .iter()
                .all(|c| c.is_subnet_verified())
        );
        for i in 0u16..50u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[2] = 0xC4;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("198.51.{}.9:4433", (i % 200) + 1)],
                &signer,
            );
            if self_id.bucket_index(&card.dht_node_id()) == Some(255) {
                assert_eq!(
                    rt.ingest_card(self_ep, card, None, true, 500_000),
                    DhtIngestAction::Ignored,
                    "Relay-only contact with spoofed card.addrs MUST NEVER evict or probe verified direct-IP incumbents"
                );
            }
        }

        // 4. ClientDhtCache enforces MAX_UNVERIFIED_CLIENT_DHT_CACHE (64) against relay-only
        //    spoofed-addr floods.
        let mut cache = ClientDhtCache::default();
        let mut cache_accepted = 0usize;
        for i in 0u16..90u16 {
            let mut raw = [0u8; 32];
            raw[0] = u8::try_from(i & 0xff).expect("u8");
            raw[2] = 0xC5;
            let ep = EndpointId::from_bytes(raw);
            let signer = SigningKeyPair::from_seed(raw);
            let card = BlindDhtNodeCardV1::sign(
                ep,
                StorageClass::AlwaysOn,
                BlindDropCustodianMode::Active,
                1,
                vec![format!("203.0.{}.1:4433", (i % 200) + 1)],
                &signer,
            );
            if matches!(
                cache.ingest_card(self_ep, card, None, true, 1_000),
                DhtIngestAction::PersistActive { .. }
            ) {
                cache_accepted += 1;
            }
        }
        assert_eq!(
            cache_accepted, MAX_UNVERIFIED_CLIENT_DHT_CACHE,
            "ClientDhtCache MUST cap unverified contacts even with spoofed distinct public card.addrs"
        );
    }

    #[test]
    fn tofu_pinning_blocks_unknown_inactive_presquatting_and_live_rpc_supersedes_unverified_seed() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let self_id =
            derive_dht_node_id(self_ep, solve_dht_id_pow(self_ep, DEFAULT_DHT_ID_POW_BITS));
        let mut rt = KademliaRoutingTable::new(self_id);
        let mut cache = ClientDhtCache::default();

        let victim_ep = EndpointId::from_bytes([0xD1; 32]);
        let attacker_signer = SigningKeyPair::from_seed([0xE1; 32]);
        let real_signer = SigningKeyPair::from_seed([0xD1; 32]);
        let pow_nonce = solve_dht_id_pow(victim_ep, DEFAULT_DHT_ID_POW_BITS);

        // 1. Third-party Off/Draining card for an UNKNOWN endpoint MUST be ignored without
        //    inserting any pin into `pinned_vks` (blocks pre-squatting).
        let presquat_drain = BlindDhtNodeCardV1::sign_with_pow_nonce(
            victim_ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Draining,
            999,
            Vec::new(),
            pow_nonce,
            &attacker_signer,
        );
        assert_eq!(
            rt.ingest_card(self_ep, presquat_drain.clone(), None, false, 1_000),
            DhtIngestAction::Ignored
        );
        assert_eq!(
            cache.ingest_card(self_ep, presquat_drain, None, false, 1_000),
            DhtIngestAction::Ignored
        );

        // 2. Malicious unverified bootstrap seed (`is_live_rpc == false`) injects a forged Active
        //    card for `victim_ep` with high seq under `attacker_signer`.
        let seed_forged_active = BlindDhtNodeCardV1::sign_with_pow_nonce(
            victim_ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            500,
            vec!["198.51.100.5:4433".to_owned()],
            pow_nonce,
            &attacker_signer,
        );
        assert!(matches!(
            rt.ingest_card(self_ep, seed_forged_active.clone(), None, false, 1_000),
            DhtIngestAction::PersistActive { .. }
        ));
        assert!(matches!(
            cache.ingest_card(self_ep, seed_forged_active, None, false, 1_000),
            DhtIngestAction::PersistActive { .. }
        ));

        // 3. Another unverified seed with a different key MUST NEVER override an existing pin.
        let second_seed = BlindDhtNodeCardV1::sign_with_pow_nonce(
            victim_ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            600,
            vec!["198.51.100.6:4433".to_owned()],
            pow_nonce,
            &real_signer,
        );
        assert_eq!(
            rt.ingest_card(self_ep, second_seed.clone(), None, false, 1_000),
            DhtIngestAction::Ignored
        );
        assert_eq!(
            cache.ingest_card(self_ep, second_seed, None, false, 1_000),
            DhtIngestAction::Ignored
        );

        // 4. Transport-authenticated live RPC (`is_live_rpc == true`, QUIC proved peer == victim_ep)
        //    with `real_signer` and lower seq=1 MUST supersede the unverified seed pin!
        let real_live_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            victim_ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            1,
            vec!["198.51.100.9:4433".to_owned()],
            pow_nonce,
            &real_signer,
        );
        let live_ip: IpAddr = "198.51.100.9".parse().expect("ip");
        assert!(matches!(
            rt.ingest_card(self_ep, real_live_card.clone(), Some(live_ip), true, 2_000),
            DhtIngestAction::PersistActive {
                verified_live: true,
                ..
            }
        ));
        assert!(matches!(
            cache.ingest_card(self_ep, real_live_card.clone(), Some(live_ip), true, 2_000),
            DhtIngestAction::PersistActive {
                verified_live: true,
                ..
            }
        ));
        assert_eq!(
            rt.get_contact(victim_ep).expect("present").card.card_vk,
            real_signer.verifying_key()
        );
        assert_eq!(
            cache.get_contact(victim_ep).expect("present").card.card_vk,
            real_signer.verifying_key()
        );

        // 5. Once live-verified, neither an unverified seed NOR a live RPC with another key can
        //    override the live pin within the staleness window!
        let post_live_forged = BlindDhtNodeCardV1::sign_with_pow_nonce(
            victim_ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Draining,
            999,
            Vec::new(),
            pow_nonce,
            &attacker_signer,
        );
        assert_eq!(
            rt.ingest_card(
                self_ep,
                post_live_forged.clone(),
                Some(live_ip),
                true,
                3_000
            ),
            DhtIngestAction::Ignored
        );
        assert_eq!(
            cache.ingest_card(self_ep, post_live_forged, Some(live_ip), true, 3_000),
            DhtIngestAction::Ignored
        );
    }

    #[test]
    fn persisted_dht_contact_roundtrip_normalizes_ipv4_mapped_ipv6() {
        let card = make_card_with_ip(
            0x44,
            0x44,
            BlindDropCustodianMode::Active,
            3,
            Some("198.51.100.7:4433"),
        );
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().expect("mapped");
        let row = PersistedDhtContactV1 {
            card: card.clone(),
            observed_ip: Some(mapped),
            verified_live: true,
        };
        let encoded = row.to_canonical_bytes();
        let decoded = PersistedDhtContactV1::from_canonical_bytes(&encoded).expect("decode");
        assert_eq!(decoded.card, card);
        assert_eq!(
            decoded.observed_ip,
            Some("198.51.100.7".parse().expect("v4"))
        );
        assert!(decoded.verified_live);
    }

    #[test]
    fn spoofed_advertised_subnet_cannot_blacklist_verified_direct_ip_servers() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let local_id = DhtNodeId::from_bytes([0x00; 32]);
        let mut rt = KademliaRoutingTable::new(local_id);
        let mut cache = ClientDhtCache::default();

        // Find contacts landing in bucket 255 (MSB = 1) to test per-bucket cap directly.
        let mut bucket_255_cards = Vec::new();
        let mut seed = 1u8;
        while bucket_255_cards.len() < 4 {
            let card = make_card_with_ip(
                seed,
                seed.wrapping_add(100),
                BlindDropCustodianMode::Active,
                1,
                Some("8.8.100.10:4433"),
            );
            if local_id.bucket_index(&card.dht_node_id()) == Some(255) {
                bucket_255_cards.push(card);
            }
            seed = seed.wrapping_add(1);
        }

        // 1. Two relay-only attackers (observed_ip == None) spoof 8.8.100.0/24 in card.addrs.
        assert!(matches!(
            rt.ingest_card(self_ep, bucket_255_cards[0].clone(), None, true, 100),
            DhtIngestAction::PersistActive { .. }
        ));
        assert!(matches!(
            rt.ingest_card(self_ep, bucket_255_cards[1].clone(), None, true, 200),
            DhtIngestAction::PersistActive { .. }
        ));
        // A 3rd unverified attacker spoofing the same /24 is still blocked additively.
        let extra_spoofer = {
            let mut s = seed;
            loop {
                let c = make_card_with_ip(
                    s,
                    s.wrapping_add(100),
                    BlindDropCustodianMode::Active,
                    1,
                    Some("8.8.100.20:4433"),
                );
                if local_id.bucket_index(&c.dht_node_id()) == Some(255) {
                    break c;
                }
                s = s.wrapping_add(1);
            }
        };
        assert_eq!(
            rt.ingest_card(self_ep, extra_spoofer, None, true, 250),
            DhtIngestAction::Ignored
        );

        // 2. Two genuine direct-IP servers on 8.8.100.0/24 MUST NOT be blocked by the spoofers!
        let honest_ip_1: IpAddr = "8.8.100.51".parse().expect("ip1");
        let honest_ip_2: IpAddr = "8.8.100.52".parse().expect("ip2");
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                bucket_255_cards[2].clone(),
                Some(honest_ip_1),
                true,
                300,
            ),
            DhtIngestAction::PersistActive { .. }
        ));
        assert!(matches!(
            rt.ingest_card(
                self_ep,
                bucket_255_cards[3].clone(),
                Some(honest_ip_2),
                true,
                400,
            ),
            DhtIngestAction::PersistActive { .. }
        ));

        // 3. Same asymmetric protection in ClientDhtCache: 8 spoofed relay-only peers on a /24
        //    MUST NOT block verified direct-IP servers from entering the cache.
        for i in 0..MAX_CONTACTS_PER_SUBNET_GLOBAL {
            let i_u8 = u8::try_from(i).expect("subnet cap fits u8");
            let c = make_card_with_ip(
                0x60u8.wrapping_add(i_u8),
                0x90u8.wrapping_add(i_u8),
                BlindDropCustodianMode::Active,
                1,
                Some("9.9.113.10:4433"),
            );
            assert!(matches!(
                cache.ingest_card(self_ep, c, None, true, 100 + i as u64),
                DhtIngestAction::PersistActive { .. }
            ));
        }
        let honest_cache_card = make_card_with_ip(
            0xfe,
            0xfe,
            BlindDropCustodianMode::Active,
            1,
            Some("9.9.113.99:4433"),
        );
        let honest_cache_ip: IpAddr = "9.9.113.99".parse().expect("ip");
        assert!(matches!(
            cache.ingest_card(self_ep, honest_cache_card, Some(honest_cache_ip), true, 500,),
            DhtIngestAction::PersistActive { .. }
        ));
    }

    #[test]
    fn mark_contact_alive_rebuckets_when_dht_node_id_changes_and_evicts_if_target_full() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let local_id = DhtNodeId::from_bytes([0x00; 32]);
        let mut rt = KademliaRoutingTable::new(local_id);

        let ep = EndpointId::from_bytes([0x77; 32]);
        let seed_signer = SigningKeyPair::from_seed([0x71; 32]);
        let live_signer = SigningKeyPair::from_seed([0x72; 32]);

        // Find two distinct valid PoW nonces for the same endpoint landing in DIFFERENT buckets.
        let nonce_a = solve_dht_id_pow(ep, DEFAULT_DHT_ID_POW_BITS);
        let bucket_a = local_id
            .bucket_index(&derive_dht_node_id(ep, nonce_a))
            .expect("bucket_a");
        let mut nonce_b = nonce_a.wrapping_add(1);
        let bucket_b = loop {
            if verify_dht_id_pow(ep, nonce_b, DEFAULT_DHT_ID_POW_BITS) {
                let b = local_id
                    .bucket_index(&derive_dht_node_id(ep, nonce_b))
                    .expect("bucket_b");
                if b != bucket_a {
                    break b;
                }
            }
            nonce_b = nonce_b.wrapping_add(1);
        };

        let seed_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            1,
            vec!["8.8.51.7:4433".to_owned()],
            nonce_a,
            &seed_signer,
        );
        assert!(matches!(
            rt.ingest_card(self_ep, seed_card, None, false, 100),
            DhtIngestAction::PersistActive { .. }
        ));
        assert_eq!(rt.find_contact_location(ep).map(|(b, _)| b), Some(bucket_a));

        // Live probe responds with a different PoW nonce landing in `bucket_b`.
        let live_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            2,
            vec!["8.8.51.7:4433".to_owned()],
            nonce_b,
            &live_signer,
        );
        let ip: IpAddr = "8.8.51.7".parse().expect("ip");
        assert!(matches!(
            rt.mark_contact_alive(ep, &live_card, Some(ip), 200),
            MarkAliveOutcome::Alive { persist: Some(_) }
        ));
        assert_eq!(rt.find_contact_location(ep).map(|(b, _)| b), Some(bucket_b));
        assert_eq!(
            rt.get_contact(ep).expect("present").node_id,
            live_card.dht_node_id()
        );

        // Now fill `bucket_a` to DHT_K with verified contacts from distinct /24s, then move `ep` back
        // to `bucket_a` via `mark_contact_alive` -> MUST evict (`EvictedSubnetCap`) instead of exceeding DHT_K!
        let mut s = 1u16;
        let mut filled = 0usize;
        while filled < DHT_K {
            let mut ep_bytes = [0u8; 32];
            let [hi, lo] = s.to_be_bytes();
            ep_bytes[0] = hi;
            ep_bytes[1] = lo;
            ep_bytes[2] = 0x55;
            let fill_ep = EndpointId::from_bytes(ep_bytes);
            let n = solve_dht_id_pow(fill_ep, DEFAULT_DHT_ID_POW_BITS);
            if local_id.bucket_index(&derive_dht_node_id(fill_ep, n)) == Some(bucket_a) {
                let signer = SigningKeyPair::from_seed(ep_bytes);
                let addr = format!("44.{}.{}.1:4433", 10 + (filled / 100), 1 + (filled % 100));
                let ip_str = format!("44.{}.{}.1", 10 + (filled / 100), 1 + (filled % 100));
                let card = BlindDhtNodeCardV1::sign_with_pow_nonce(
                    fill_ep,
                    StorageClass::AlwaysOn,
                    BlindDropCustodianMode::Active,
                    1,
                    vec![addr],
                    n,
                    &signer,
                );
                let parsed: IpAddr = ip_str.parse().expect("public ip");
                if matches!(
                    rt.ingest_card(self_ep, card, Some(parsed), true, 300 + filled as u64),
                    DhtIngestAction::PersistActive { .. }
                ) {
                    filled += 1;
                }
            }
            s = s.wrapping_add(1);
        }
        let move_back_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            3,
            vec!["8.8.51.7:4433".to_owned()],
            nonce_a,
            &live_signer,
        );
        assert_eq!(
            rt.mark_contact_alive(ep, &move_back_card, Some(ip), 500),
            MarkAliveOutcome::EvictedSubnetCap
        );
        assert!(rt.get_contact(ep).is_none());
        assert_eq!(rt.buckets[bucket_a].len(), DHT_K);
    }
}
