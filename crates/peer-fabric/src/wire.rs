//! Wire Protocol Frames:
//! - Plane A: E2EE Gossip topic frames (`RecordPush`, `StateDigest`, `Ephemeral`, `PeerQuery`, `PeerOffer`).
//! - Plane B: Unified `spacekernel/1` connection preamble, stream-open headers (`ControlRpc`,
//!   `BulkTransfer`, `DropSubscribe`, `Direct`), and RPC payloads (`Sync` + `Fetch` + `DropPut` + `DurableAckV1`).

use std::num::{NonZeroU32, NonZeroU64};

use node_substrate::{
    AccessDomainId, BlobChunkId, CanonicalSet, ContentHash, DecodeError, Decoder,
    DeviceEndpointBeaconV1, DeviceIdentity, DeviceRef, DomainControlId, DomainControlRecordV1,
    Ed25519Signature, Encoder, HandshakeAuth, HpkeBox, KeyShardInclusionProofV1, KeyShardV1,
    ObjectId, ReconcileMessageV1, RecordId, SchemaVersion, SignedRecordV1, UserControlRecordV1,
    UserId, WireValue, verify_ed25519,
};

use crate::drop::{BlindDropStreamKind, DEFAULT_DROP_TTL_MS, DropBucketId, MAX_DROP_TTL_MS};

/// Single unified point-to-point QUIC ALPN for all ceremonies, control RPCs, bulk blob transfers,
/// multiplexed Drop subscriptions, and generic non-persisted direct streams.
pub const SPACEKERNEL_ALPN: &[u8] = b"spacekernel/1";
const PURPOSE_EPHEMERAL: &[u8] = b"spacekernel/ephemeral/v1";
const PURPOSE_DURABLE_ACK: &[u8] = b"spacekernel/durable-ack/v1";

/// Hard payload cap for `GossipFrameV1::Ephemeral`.
pub const MAX_EPHEMERAL_PAYLOAD_BYTES: usize = 16 * 1024;
/// Hard UTF-8 byte cap for ephemeral and direct-stream channel names.
pub const MAX_EPHEMERAL_CHANNEL_BYTES: usize = 128;
/// Hard ASCII byte cap for single-ALPN pluggable service channel names.
pub const MAX_SERVICE_CHANNEL_NAME_BYTES: usize = 64;
/// Hard target count cap for `GossipFrameV1::PeerQuery` / `PeerOffer`.
pub const MAX_GOSSIP_PEER_QUERY_TARGETS: usize = 16;
/// Hard frame payload cap for generic non-persisted `Direct` streams (1 MiB).
pub const MAX_DIRECT_STREAM_FRAME_BYTES: usize = 1024 * 1024;
/// Maximum total mailboxes multiplexed on one custodian `BlindDrop::Subscribe` stream.
pub const MAX_DROP_BUCKETS_PER_STREAM: usize = 512;

const DEFAULT_MAX_FRAME_BYTES: NonZeroU32 = match NonZeroU32::new(48 * 1024) {
    Some(v) => v,
    None => unreachable!(),
};

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum StorageClass {
    Ephemeral = 0,
    Intermittent = 1,
    #[default]
    Durable = 2,
    AlwaysOn = 3,
}

impl WireValue for StorageClass {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Ephemeral),
            1 => Ok(Self::Intermittent),
            2 => Ok(Self::Durable),
            3 => Ok(Self::AlwaysOn),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Structured handshake rejection payload when peer protocol requirements cannot be satisfied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolMismatch {
    pub local_supported: u32,
    pub local_required: u32,
    pub peer_supported: u32,
    pub peer_required: u32,
}

impl WireValue for ProtocolMismatch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.local_supported));
        encoder.unsigned(u64::from(self.local_required));
        encoder.unsigned(u64::from(self.peer_supported));
        encoder.unsigned(u64::from(self.peer_required));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let local_supported =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let local_required =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let peer_supported =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let peer_required =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self {
            local_supported,
            local_required,
            peer_supported,
            peer_required,
        })
    }
}

/// Validated peer protocol capability bitmasks splitting optional (`supported`) vs mandatory
/// (`required`) features:
/// - Invariant: `supported != 0` and `(required & !supported) == 0`.
/// - Forward compatibility: unknown bits in a peer's `supported` mask are safely ignored during
///   negotiation (`local.supported & peer.supported`), while any unknown bit in `required` fails
///   closed with a structured [`ProtocolMismatch`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolFlags {
    supported: u32,
    required: u32,
}

impl ProtocolFlags {
    pub const V1_BIT: u32 = 1 << 0;
    pub const LOCAL_SUPPORTED_MASK: u32 = Self::V1_BIT;
    pub const V1: Self = Self {
        supported: Self::V1_BIT,
        required: Self::V1_BIT,
    };

    pub const fn from_masks(supported: u32, required: u32) -> Option<Self> {
        if supported != 0 && (required & !supported) == 0 {
            Some(Self {
                supported,
                required,
            })
        } else {
            None
        }
    }

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits != 0 && (bits & !Self::LOCAL_SUPPORTED_MASK) == 0 {
            Some(Self {
                supported: bits,
                required: bits,
            })
        } else {
            None
        }
    }

    pub const fn supported_bits(self) -> u32 {
        self.supported
    }

    pub const fn required_bits(self) -> u32 {
        self.required
    }

    pub const fn bits(self) -> u32 {
        self.supported
    }

    /// Negotiates effective shared protocol flags between `self` (local) and `peer` (remote).
    /// Succeeds iff every required feature on each side is supported by the other and the shared
    /// feature intersection is non-empty.
    pub const fn negotiate(self, peer: Self) -> Result<u32, ProtocolMismatch> {
        let missing_local = peer.required & !self.supported;
        let missing_peer = self.required & !peer.supported;
        let shared = self.supported & peer.supported;
        if missing_local == 0 && missing_peer == 0 && shared != 0 {
            Ok(shared)
        } else {
            Err(ProtocolMismatch {
                local_supported: self.supported,
                local_required: self.required,
                peer_supported: peer.supported,
                peer_required: peer.required,
            })
        }
    }
}

impl Default for ProtocolFlags {
    fn default() -> Self {
        Self::V1
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCaps {
    pub storage_class: StorageClass,
    pub max_frame_bytes: NonZeroU32,
    pub protocol_flags: ProtocolFlags,
}

impl PeerCaps {
    pub const fn new(
        storage_class: StorageClass,
        max_frame_bytes: NonZeroU32,
        protocol_flags: ProtocolFlags,
    ) -> Self {
        Self {
            storage_class,
            max_frame_bytes,
            protocol_flags,
        }
    }
}

impl Default for PeerCaps {
    fn default() -> Self {
        Self {
            storage_class: StorageClass::Durable,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            protocol_flags: ProtocolFlags::V1,
        }
    }
}

impl WireValue for PeerCaps {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.storage_class.encode(encoder);
        encoder.unsigned(u64::from(self.max_frame_bytes.get()));
        encoder.unsigned(u64::from(self.protocol_flags.supported_bits()));
        encoder.unsigned(u64::from(self.protocol_flags.required_bits()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let raw_max_frame =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let max_frame_bytes = NonZeroU32::new(raw_max_frame).ok_or(DecodeError::InvalidValue)?;
        let raw_supported =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let raw_required =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let protocol_flags = ProtocolFlags::from_masks(raw_supported, raw_required)
            .ok_or(DecodeError::InvalidValue)?;
        Ok(Self {
            storage_class,
            max_frame_bytes,
            protocol_flags,
        })
    }
}

/// Tagged responder handshake frame on `SPACEKERNEL_ALPN` allowing structured `VersionMismatch`
/// rejections for known active peers before closing incompatible connections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkServerHandshake {
    Auth(Box<HandshakeAuth>),
    VersionMismatch(ProtocolMismatch),
}

impl WireValue for PeerLinkServerHandshake {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Auth(auth) => {
                encoder.unsigned(0);
                auth.encode(encoder);
            }
            Self::VersionMismatch(mismatch) => {
                encoder.unsigned(1);
                mismatch.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Auth(Box::new(HandshakeAuth::decode(decoder)?))),
            1 => Ok(Self::VersionMismatch(ProtocolMismatch::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Unauthenticated ceremony type dispatched on Stream #0 of a `SPACEKERNEL_ALPN` connection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum CeremonyKindV1 {
    Pairing = 0,
    Invitation = 1,
    Recovery = 2,
}

impl WireValue for CeremonyKindV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Pairing),
            1 => Ok(Self::Invitation),
            2 => Ok(Self::Recovery),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Validated single-ALPN pluggable service channel name (`1..=64` ASCII bytes in `[a-z0-9._/-]`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ServiceChannelName(String);

impl ServiceChannelName {
    pub fn new(raw: impl Into<String>) -> Result<Self, DecodeError> {
        let s = raw.into();
        if s.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        if s.len() > MAX_SERVICE_CHANNEL_NAME_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        if !s
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for ServiceChannelName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl WireValue for ServiceChannelName {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.text(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.text(MAX_SERVICE_CHANNEL_NAME_BYTES)?;
        Self::new(raw)
    }
}

/// First frame sent by the initiator on Stream #0 of every `SPACEKERNEL_ALPN` connection,
/// separating unauthenticated bootstrap ceremonies, connection-level mutual Ed25519 sessions,
/// Space-agnostic self-certifying `BlindDrop` streams, and pluggable node service channels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionPreambleV1 {
    Ceremony(CeremonyKindV1),
    Session(Box<HandshakeAuth>),
    BlindDrop(BlindDropStreamKind),
    Service(ServiceChannelName),
}

impl WireValue for ConnectionPreambleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Ceremony(kind) => {
                encoder.unsigned(0);
                kind.encode(encoder);
            }
            Self::Session(auth) => {
                encoder.unsigned(1);
                auth.encode(encoder);
            }
            Self::BlindDrop(kind) => {
                encoder.unsigned(2);
                kind.encode(encoder);
            }
            Self::Service(name) => {
                encoder.unsigned(3);
                name.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Ceremony(CeremonyKindV1::decode(decoder)?)),
            1 => Ok(Self::Session(Box::new(HandshakeAuth::decode(decoder)?))),
            2 => Ok(Self::BlindDrop(BlindDropStreamKind::decode(decoder)?)),
            3 => Ok(Self::Service(ServiceChannelName::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Final acknowledgment frame sent by the responder on Stream #0 once `finish_responder_handshake`
/// succeeds, signaling that the connection is mutually authenticated and ready for multiplexed streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionHandshakeAckV1;

impl WireValue for SessionHandshakeAckV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        if decoder.unsigned()? != 0 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self)
    }
}

/// Authorization mode for a generic non-persisted direct stream anchored on a domain/object.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum DirectStreamMode {
    /// Any active domain member (including read-only `Viewer`).
    Read = 0,
    /// Requires write capability (`can_user_edit_object` when bound to an object, else `role.can_edit()`).
    Write = 1,
}

impl WireValue for DirectStreamMode {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Read),
            1 => Ok(Self::Write),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Parameters opening a generic non-persisted direct bidirectional stream on an authenticated session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectStreamOpenV1 {
    pub domain: AccessDomainId,
    pub object: Option<ObjectId>,
    pub channel: EphemeralChannel,
    pub mode: DirectStreamMode,
}

impl WireValue for DirectStreamOpenV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.object.as_ref());
        encoder.text(self.channel.as_str());
        self.mode.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let object = decoder.option()?;
        let channel = EphemeralChannel::new(decoder.text(MAX_EPHEMERAL_CHANNEL_BYTES)?)?;
        let mode = DirectStreamMode::decode(decoder)?;
        Ok(Self {
            domain,
            object,
            channel,
            mode,
        })
    }
}

/// Responder decision frame sent on a newly opened `Direct` stream before payload frames flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DirectStreamAcceptV1 {
    Accepted = 0,
    Unauthorized = 1,
    NoListener = 2,
    Busy = 3,
}

impl WireValue for DirectStreamAcceptV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::NoListener),
            3 => Ok(Self::Busy),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// First frame sent on every post-handshake bidirectional stream multiplexed over an authenticated
/// `SPACEKERNEL_ALPN` connection, classifying its traffic pool strictly before request dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StreamOpenHeaderV1 {
    /// Short-lived control/sync RPC stream (`TrafficClass::ControlRpc`).
    ControlRpc,
    /// Pipelined bulk blob chunk transfer stream (`TrafficClass::BulkTransfer`).
    BulkTransfer,
    /// Long-lived non-persisted direct bidirectional stream (`TrafficClass::LongStream`).
    Direct(DirectStreamOpenV1),
}

impl WireValue for StreamOpenHeaderV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::ControlRpc => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::BulkTransfer => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::Direct(open) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                open.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::ControlRpc),
            (1, 2) => Ok(Self::BulkTransfer),
            (3, 3) => Ok(Self::Direct(DirectStreamOpenV1::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Cryptographically authenticated PeerLink identity & negotiated capabilities witness.
/// Private fields prevent forging an unverified peer link outside the handshake completion path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedFabricPeerLink {
    peer: DeviceRef,
    caps: PeerCaps,
    negotiated_flags: u32,
    effective_max_frame_bytes: NonZeroU32,
}

impl VerifiedFabricPeerLink {
    pub(crate) const fn new(
        peer: DeviceRef,
        caps: PeerCaps,
        negotiated_flags: u32,
        effective_max_frame_bytes: NonZeroU32,
    ) -> Self {
        Self {
            peer,
            caps,
            negotiated_flags,
            effective_max_frame_bytes,
        }
    }

    pub const fn peer(&self) -> DeviceRef {
        self.peer
    }

    pub const fn caps(&self) -> PeerCaps {
        self.caps
    }

    pub const fn negotiated_flags(&self) -> u32 {
        self.negotiated_flags
    }

    pub const fn effective_max_frame_bytes(&self) -> NonZeroU32 {
        self.effective_max_frame_bytes
    }
}

/// Explicit object scope for AOI sync & shared intersection (replaces ambiguous `Option<CanonicalSet>`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ObjectScope {
    #[default]
    All,
    Subset(CanonicalSet<ObjectId>),
}

impl ObjectScope {
    pub fn as_subset(&self) -> Option<&CanonicalSet<ObjectId>> {
        match self {
            Self::All => None,
            Self::Subset(set) => Some(set),
        }
    }

    pub fn contains(&self, object: &ObjectId) -> bool {
        match self {
            Self::All => true,
            Self::Subset(set) => set.contains(object),
        }
    }

    pub fn is_subset_of(&self, outer: &Self) -> bool {
        match (outer, self) {
            (Self::All, _) => true,
            (Self::Subset(outer_set), Self::Subset(inner_set)) => {
                inner_set.iter().all(|obj| outer_set.contains(obj))
            }
            (Self::Subset(_), Self::All) => false,
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::All, Self::All) => Self::All,
            (Self::Subset(a), Self::All) => Self::Subset(a.clone()),
            (Self::All, Self::Subset(b)) => Self::Subset(b.clone()),
            (Self::Subset(a), Self::Subset(b)) => Self::Subset(a.intersect(b)),
        }
    }
}

impl WireValue for ObjectScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.option(self.as_subset());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.option::<CanonicalSet<ObjectId>>()? {
            None => Ok(Self::All),
            Some(set) => Ok(Self::Subset(set)),
        }
    }
}

/// Validated Drop retention TTL strictly in `1..=MAX_DROP_TTL_MS`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DropTtlMs(NonZeroU64);

impl DropTtlMs {
    pub const fn new(ms: u64) -> Option<Self> {
        if ms == 0 || ms > MAX_DROP_TTL_MS {
            return None;
        }
        match NonZeroU64::new(ms) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    pub const fn from_non_zero(ms: NonZeroU64) -> Option<Self> {
        if ms.get() > MAX_DROP_TTL_MS {
            None
        } else {
            Some(Self(ms))
        }
    }

    pub const fn clamped(ms: u64) -> Option<Self> {
        if ms == 0 {
            return None;
        }
        let capped = if ms > MAX_DROP_TTL_MS {
            MAX_DROP_TTL_MS
        } else {
            ms
        };
        match NonZeroU64::new(capped) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    pub const fn clamped_non_zero(ms: NonZeroU64) -> Self {
        let capped = if ms.get() > MAX_DROP_TTL_MS {
            MAX_DROP_TTL_MS
        } else {
            ms.get()
        };
        match NonZeroU64::new(capped) {
            Some(nz) => Self(nz),
            None => unreachable!(),
        }
    }

    pub const fn default_ttl() -> Self {
        match Self::new(DEFAULT_DROP_TTL_MS) {
            Some(v) => v,
            None => unreachable!(),
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    pub const fn as_non_zero(self) -> NonZeroU64 {
        self.0
    }
}

impl Default for DropTtlMs {
    fn default() -> Self {
        Self::default_ttl()
    }
}

impl WireValue for DropTtlMs {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(self.0.get());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EphemeralClass {
    /// Presence / typing / read watermark — permitted for all active members including `Viewer`.
    Presence = 0,
    /// Sub-frame collaborative edit preview — strictly requires write permission (rejects `Viewer`).
    EditDelta = 1,
}

impl WireValue for EphemeralClass {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Presence),
            1 => Ok(Self::EditDelta),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Ephemeral frame classification & target binding: makes an `EditDelta` without an `ObjectId`
/// structurally unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EphemeralTarget {
    /// Presence / typing / read watermark — optional object scope.
    Presence { object: Option<ObjectId> },
    /// Sub-frame collaborative edit preview — ALWAYS bound to a specific `ObjectId`.
    EditDelta { object: ObjectId },
}

impl EphemeralTarget {
    pub const fn class(self) -> EphemeralClass {
        match self {
            Self::Presence { .. } => EphemeralClass::Presence,
            Self::EditDelta { .. } => EphemeralClass::EditDelta,
        }
    }

    pub const fn object(self) -> Option<ObjectId> {
        match self {
            Self::Presence { object } => object,
            Self::EditDelta { object } => Some(object),
        }
    }
}

/// Validated non-empty ephemeral channel name (`1..=MAX_EPHEMERAL_CHANNEL_BYTES` UTF-8 bytes).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EphemeralChannel(String);

impl EphemeralChannel {
    pub fn new(raw: impl Into<String>) -> Result<Self, DecodeError> {
        let s = raw.into();
        if s.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        if s.len() > MAX_EPHEMERAL_CHANNEL_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

/// Validated bounded ephemeral payload (`<= MAX_EPHEMERAL_PAYLOAD_BYTES`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralPayload(Vec<u8>);

impl EphemeralPayload {
    pub fn new(bytes: Vec<u8>) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_EPHEMERAL_PAYLOAD_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Domain-scoped sparse resource target for unified `PeerQuery` / `PeerOffer` discovery.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PeerQueryTargetV1 {
    /// Encrypted content-addressed blob chunk owned by `domain`.
    BlobChunk(BlobChunkId),
    /// Active per-object ephemeral gossip sub-topic (`TopicScope::Object(object)`).
    ObjectSubtopic(ObjectId),
    /// Active direct bidirectional stream listener anchored to `(domain, object, channel)`.
    DirectListener {
        object: Option<ObjectId>,
        channel: EphemeralChannel,
    },
}

impl WireValue for PeerQueryTargetV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::BlobChunk(cid) => {
                encoder.array(2);
                encoder.unsigned(0);
                cid.encode(encoder);
            }
            Self::ObjectSubtopic(oid) => {
                encoder.array(2);
                encoder.unsigned(1);
                oid.encode(encoder);
            }
            Self::DirectListener { object, channel } => {
                encoder.array(3);
                encoder.unsigned(2);
                encoder.option(object.as_ref());
                encoder.text(channel.as_str());
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::BlobChunk(BlobChunkId::decode(decoder)?)),
            (1, 2) => Ok(Self::ObjectSubtopic(ObjectId::decode(decoder)?)),
            (2, 3) => {
                let object: Option<ObjectId> = decoder.option()?;
                let channel = EphemeralChannel::new(decoder.text(MAX_EPHEMERAL_CHANNEL_BYTES)?)?;
                Ok(Self::DirectListener { object, channel })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GossipFrameV1 {
    RecordPushFull(SignedRecordV1),
    RecordPushAnnounce {
        object: ObjectId,
        record_id: RecordId,
        policy_phase: DomainControlId,
    },
    StateDigest {
        domain: AccessDomainId,
        control_head: DomainControlId,
        aoi_version: u64,
        aoi_scope_hash: ContentHash,
        scoped_sync_root: ContentHash,
    },
    Ephemeral {
        target: EphemeralTarget,
        channel: EphemeralChannel,
        author: DeviceRef,
        payload: EphemeralPayload,
        signature: Ed25519Signature,
    },
    /// Domain-E2EE sparse discovery query asking peers in `domain` whether they hold or host
    /// specific sparse resources (blob chunks, active object sub-topics, or direct listeners).
    PeerQuery {
        domain: AccessDomainId,
        targets: Vec<PeerQueryTargetV1>,
    },
    /// Domain-E2EE untrusted routing hint advertising local possession or active hosting of
    /// sparse resources scoped strictly to `domain`.
    PeerOffer {
        domain: AccessDomainId,
        targets: Vec<PeerQueryTargetV1>,
    },
}

impl GossipFrameV1 {
    pub fn sign_ephemeral(
        domain: AccessDomainId,
        target: EphemeralTarget,
        channel: EphemeralChannel,
        payload: EphemeralPayload,
        signer: &DeviceIdentity,
    ) -> Self {
        let author = signer.device_ref();
        let msg = Self::ephemeral_signable(domain, target, &channel, author, &payload);
        let signature = signer.sign(PURPOSE_EPHEMERAL, &msg);
        Self::Ephemeral {
            target,
            channel,
            author,
            payload,
            signature,
        }
    }

    pub fn ephemeral_signable(
        domain: AccessDomainId,
        target: EphemeralTarget,
        channel: &EphemeralChannel,
        author: DeviceRef,
        payload: &EphemeralPayload,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(7);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        target.class().encode(&mut enc);
        enc.text(channel.as_str());
        let obj = target.object();
        enc.option(obj.as_ref());
        author.encode(&mut enc);
        enc.bytes(payload.as_slice());
        enc.into_bytes()
    }

    pub fn verify_ephemeral_sig(
        domain: AccessDomainId,
        target: EphemeralTarget,
        channel: &EphemeralChannel,
        author: DeviceRef,
        payload: &EphemeralPayload,
        signature: &Ed25519Signature,
    ) -> bool {
        let msg = Self::ephemeral_signable(domain, target, channel, author, payload);
        verify_ed25519(&author.device, PURPOSE_EPHEMERAL, &msg, signature).is_ok()
    }
}

impl WireValue for GossipFrameV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::RecordPushFull(rec) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                rec.encode(encoder);
            }
            Self::RecordPushAnnounce {
                object,
                record_id,
                policy_phase,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                object.encode(encoder);
                record_id.encode(encoder);
                policy_phase.encode(encoder);
            }
            Self::StateDigest {
                domain,
                control_head,
                aoi_version,
                aoi_scope_hash,
                scoped_sync_root,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                domain.encode(encoder);
                control_head.encode(encoder);
                encoder.unsigned(*aoi_version);
                aoi_scope_hash.encode(encoder);
                scoped_sync_root.encode(encoder);
            }
            Self::Ephemeral {
                target,
                channel,
                author,
                payload,
                signature,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                target.class().encode(encoder);
                encoder.text(channel.as_str());
                let obj = target.object();
                encoder.option(obj.as_ref());
                author.encode(encoder);
                encoder.bytes(payload.as_slice());
                signature.encode(encoder);
            }
            Self::PeerQuery { domain, targets } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                domain.encode(encoder);
                encoder.array(targets.len() as u64);
                for target in targets {
                    target.encode(encoder);
                }
            }
            Self::PeerOffer { domain, targets } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                domain.encode(encoder);
                encoder.array(targets.len() as u64);
                for target in targets {
                    target.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(8)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::RecordPushFull(SignedRecordV1::decode(decoder)?)),
            (1, 5) => Ok(Self::RecordPushAnnounce {
                object: ObjectId::decode(decoder)?,
                record_id: RecordId::decode(decoder)?,
                policy_phase: DomainControlId::decode(decoder)?,
            }),
            (2, 7) => Ok(Self::StateDigest {
                domain: AccessDomainId::decode(decoder)?,
                control_head: DomainControlId::decode(decoder)?,
                aoi_version: decoder.unsigned()?,
                aoi_scope_hash: ContentHash::decode(decoder)?,
                scoped_sync_root: ContentHash::decode(decoder)?,
            }),
            (3, 8) => {
                let class = EphemeralClass::decode(decoder)?;
                let channel = EphemeralChannel::new(decoder.text(MAX_EPHEMERAL_CHANNEL_BYTES)?)?;
                let object: Option<ObjectId> = decoder.option()?;
                let target = match (class, object) {
                    (EphemeralClass::Presence, object) => EphemeralTarget::Presence { object },
                    (EphemeralClass::EditDelta, Some(object)) => {
                        EphemeralTarget::EditDelta { object }
                    }
                    (EphemeralClass::EditDelta, None) => return Err(DecodeError::InvalidValue),
                };
                let author = DeviceRef::decode(decoder)?;
                let payload =
                    EphemeralPayload::new(decoder.bounded_bytes(MAX_EPHEMERAL_PAYLOAD_BYTES)?)?;
                let signature = Ed25519Signature::decode(decoder)?;
                Ok(Self::Ephemeral {
                    target,
                    channel,
                    author,
                    payload,
                    signature,
                })
            }
            (4, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_GOSSIP_PEER_QUERY_TARGETS)?;
                if n == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut targets = Vec::with_capacity(n);
                for _ in 0..n {
                    targets.push(PeerQueryTargetV1::decode(decoder)?);
                }
                Ok(Self::PeerQuery { domain, targets })
            }
            (5, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_GOSSIP_PEER_QUERY_TARGETS)?;
                if n == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut targets = Vec::with_capacity(n);
                for _ in 0..n {
                    targets.push(PeerQueryTargetV1::decode(decoder)?);
                }
                Ok(Self::PeerOffer { domain, targets })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AckCoverageKind {
    RecordsOnly = 0,
    FullClosureWithBlobs = 1,
}

impl WireValue for AckCoverageKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::RecordsOnly),
            1 => Ok(Self::FullClosureWithBlobs),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Typed scope of a [`DurableAckV1`]: separates domain Sync acks from blind Drop custodian acks
/// (eliminates `DropBucketId -> AccessDomainId` type-punning and forbids `(DropBucket, FullClosureWithBlobs)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckScope {
    Domain {
        domain: AccessDomainId,
        coverage: AckCoverageKind,
    },
    DropBucket(DropBucketId),
}

impl WireValue for AckScope {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Domain { domain, coverage } => {
                encoder.array(3);
                encoder.unsigned(0);
                domain.encode(encoder);
                coverage.encode(encoder);
            }
            Self::DropBucket(bucket) => {
                encoder.array(2);
                encoder.unsigned(1);
                bucket.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Domain {
                domain: AccessDomainId::decode(decoder)?,
                coverage: AckCoverageKind::decode(decoder)?,
            }),
            (1, 2) => Ok(Self::DropBucket(DropBucketId::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Signed durability receipt backed by L2 `RetentionPinReceipt` (`ttl_ms > 0` by construction).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableAckV1 {
    ack_node: DeviceRef,
    scope: AckScope,
    frontier_root: ContentHash,
    ttl_ms: NonZeroU64,
    signature: Ed25519Signature,
}

impl DurableAckV1 {
    fn signable(
        ack_node: DeviceRef,
        scope: AckScope,
        frontier_root: ContentHash,
        ttl_ms: NonZeroU64,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        ack_node.encode(&mut enc);
        scope.encode(&mut enc);
        frontier_root.encode(&mut enc);
        enc.unsigned(ttl_ms.get());
        enc.into_bytes()
    }

    pub fn sign(
        signer: &DeviceIdentity,
        scope: AckScope,
        frontier_root: ContentHash,
        ttl_ms: NonZeroU64,
    ) -> Self {
        let ack_node = signer.device_ref();
        let bytes = Self::signable(ack_node, scope, frontier_root, ttl_ms);
        let signature = signer.sign(PURPOSE_DURABLE_ACK, &bytes);
        Self {
            ack_node,
            scope,
            frontier_root,
            ttl_ms,
            signature,
        }
    }

    pub const fn ack_node(&self) -> DeviceRef {
        self.ack_node
    }

    pub const fn scope(&self) -> AckScope {
        self.scope
    }

    pub const fn frontier_root(&self) -> ContentHash {
        self.frontier_root
    }

    pub const fn ttl_ms(&self) -> NonZeroU64 {
        self.ttl_ms
    }

    pub const fn signature(&self) -> &Ed25519Signature {
        &self.signature
    }

    pub fn verify(&self) -> bool {
        let bytes = Self::signable(self.ack_node, self.scope, self.frontier_root, self.ttl_ms);
        verify_ed25519(
            &self.ack_node.device,
            PURPOSE_DURABLE_ACK,
            &bytes,
            &self.signature,
        )
        .is_ok()
    }

    pub fn into_verified(self) -> Option<VerifiedDurableAck> {
        self.verify().then_some(VerifiedDurableAck(self))
    }
}

impl WireValue for DurableAckV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.ack_node.encode(encoder);
        self.scope.encode(encoder);
        self.frontier_root.encode(encoder);
        encoder.unsigned(self.ttl_ms.get());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let ack_node = DeviceRef::decode(decoder)?;
        let scope = AckScope::decode(decoder)?;
        let frontier_root = ContentHash::decode(decoder)?;
        let ttl_ms = NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
        let signature = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            ack_node,
            scope,
            frontier_root,
            ttl_ms,
            signature,
        })
    }
}

/// Cryptographically verified [`DurableAckV1`] witness.
/// Cannot be constructed without passing Ed25519 signature verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDurableAck(DurableAckV1);

impl VerifiedDurableAck {
    pub const fn ack(&self) -> &DurableAckV1 {
        &self.0
    }

    pub fn into_inner(self) -> DurableAckV1 {
        self.0
    }

    pub const fn ack_node(&self) -> DeviceRef {
        self.0.ack_node
    }

    pub const fn scope(&self) -> AckScope {
        self.0.scope
    }

    pub const fn frontier_root(&self) -> ContentHash {
        self.0.frontier_root
    }

    pub const fn ttl_ms(&self) -> NonZeroU64 {
        self.0.ttl_ms
    }
}

impl WireValue for VerifiedDurableAck {
    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        DurableAckV1::decode(decoder)?
            .into_verified()
            .ok_or(DecodeError::InvalidValue)
    }
}

/// Maximum control records carried in a single paginated `SyncControls` frame.
pub const MAX_SYNC_CONTROL_PAGE_ITEMS: usize = 256;

/// Maximum HPKE phase-secret envelopes carried in a single `PeerLinkResp` frame.
pub const MAX_SYNC_PHASE_SECRET_ENVELOPES: usize = 512;

/// Maximum records carried in a single `PushRecords` / `FetchRecords` frame.
pub const MAX_SYNC_RECORD_BATCH_ITEMS: usize = 512;

/// Maximum record IDs returned in `PeerLinkResp::Reconcile` (`request_ids` / `offer_ids`).
pub const MAX_RECONCILE_RESP_IDS: usize = 2_048;

use zeroize::Zeroizing;

/// Zeroizing wrapper for 32-byte sovereign root entropy transferred over an authenticated
/// same-user peer link during crash-safe management host handover.
#[derive(Clone, Eq, PartialEq)]
pub struct HandoverRootSecret(Zeroizing<[u8; 32]>);

impl HandoverRootSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for HandoverRootSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HandoverRootSecret(<redacted>)")
    }
}

impl WireValue for HandoverRootSecret {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(self.0.as_slice());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self::from_bytes(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkReq {
    /// Paginated domain/parent/member control chain exchange + AOI negotiation (no 2,048 cap).
    SyncControls {
        domain: AccessDomainId,
        aoi: ObjectScope,
        known_domain_head: Option<DomainControlId>,
        known_parent_head: Option<DomainControlId>,
        domain_control_offset: u64,
        user_control_offset: u64,
        /// When true, responder only ingests offered controls and returns an empty ack without
        /// disclosing any local state (allows multi-page control push before membership check).
        push_only: bool,
        offered_domain_controls: Vec<DomainControlRecordV1>,
        offered_user_controls: Vec<UserControlRecordV1>,
        offered_endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
    },
    FetchChunks {
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    },
    /// One Negentropy / RBSR range-reconciliation round over `domain` within `aoi`.
    Reconcile {
        domain: AccessDomainId,
        aoi: ObjectScope,
        message: ReconcileMessageV1,
    },
    /// Pushes a bounded batch of missing records identified by RBSR to the responder.
    PushRecords {
        domain: AccessDomainId,
        records: Vec<SignedRecordV1>,
    },
    /// Fetches a bounded batch of missing records identified by RBSR from the responder.
    FetchRecords {
        domain: AccessDomainId,
        aoi: ObjectScope,
        record_ids: Vec<RecordId>,
    },
    /// Finalizes sync after RBSR + record transfer + blob closure, returning exact scoped root
    /// and honest `RetentionPin`-backed `DurableAckV1`.
    FinalizeSync {
        domain: AccessDomainId,
        aoi: ObjectScope,
    },
    /// On-demand O(1) fetch of the single 64-recipient `KeyShardV1` + 16-ary Merkle inclusion
    /// proof covering `user` for `(domain, phase)` (peer may only request its own `UserId`).
    FetchKeyShard {
        domain: AccessDomainId,
        phase: DomainControlId,
        user: UserId,
    },
    /// On-demand pull of missing historical non-preempted `PhaseSecret` HPKE envelopes for an
    /// active member (e.g. after re-admission, child-domain join, or directional control push).
    FetchPhaseSecrets {
        domain: AccessDomainId,
        phases: Vec<DomainControlId>,
    },
    /// Phase 1 of crash-safe management host handover: authenticated same-user active device
    /// requests the sealed sovereign root entropy and missing user-control tail from current host.
    RequestManagementHandover { known_user_control_seq: u64 },
    /// Phase 3 of crash-safe management host handover: after durably sealing the root locally,
    /// target device asks current management host to sign `SetManagementHost { device: target }`
    /// and atomically scrub its own `META_KEY_SEALED_ROOT`.
    CommitManagementHandover,
}

impl PeerLinkReq {
    /// Exhaustive compile-time classification of which `PeerLinkReq` variants require active
    /// membership in a target domain BEFORE any handler logic executes.
    pub const fn member_gated_domain(&self) -> Option<AccessDomainId> {
        match self {
            Self::Reconcile { domain, .. }
            | Self::PushRecords { domain, .. }
            | Self::FetchRecords { domain, .. }
            | Self::FinalizeSync { domain, .. }
            | Self::FetchChunks { domain, .. }
            | Self::FetchKeyShard { domain, .. }
            | Self::FetchPhaseSecrets { domain, .. } => Some(*domain),
            Self::SyncControls { .. }
            | Self::RequestManagementHandover { .. }
            | Self::CommitManagementHandover => None,
        }
    }
}

impl WireValue for PeerLinkReq {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::SyncControls {
                domain,
                aoi,
                known_domain_head,
                known_parent_head,
                domain_control_offset,
                user_control_offset,
                push_only,
                offered_domain_controls,
                offered_user_controls,
                offered_endpoint_beacons,
            } => {
                encoder.array(12);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                aoi.encode(encoder);
                encoder.option(known_domain_head.as_ref());
                encoder.option(known_parent_head.as_ref());
                encoder.unsigned(*domain_control_offset);
                encoder.unsigned(*user_control_offset);
                encoder.boolean(*push_only);
                encoder.array(offered_domain_controls.len() as u64);
                for c in offered_domain_controls {
                    c.encode(encoder);
                }
                encoder.array(offered_user_controls.len() as u64);
                for u in offered_user_controls {
                    u.encode(encoder);
                }
                encoder.array(offered_endpoint_beacons.len() as u64);
                for b in offered_endpoint_beacons {
                    b.encode(encoder);
                }
            }
            Self::FetchChunks { domain, chunk_ids } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                encoder.array(chunk_ids.len() as u64);
                for id in chunk_ids {
                    id.encode(encoder);
                }
            }
            Self::Reconcile {
                domain,
                aoi,
                message,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                domain.encode(encoder);
                aoi.encode(encoder);
                message.encode(encoder);
            }
            Self::PushRecords { domain, records } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                domain.encode(encoder);
                encoder.array(records.len() as u64);
                for r in records {
                    r.encode(encoder);
                }
            }
            Self::FetchRecords {
                domain,
                aoi,
                record_ids,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                domain.encode(encoder);
                aoi.encode(encoder);
                encoder.array(record_ids.len() as u64);
                for id in record_ids {
                    id.encode(encoder);
                }
            }
            Self::FinalizeSync { domain, aoi } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(7);
                domain.encode(encoder);
                aoi.encode(encoder);
            }
            Self::FetchKeyShard {
                domain,
                phase,
                user,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(8);
                domain.encode(encoder);
                phase.encode(encoder);
                user.encode(encoder);
            }
            Self::FetchPhaseSecrets { domain, phases } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(9);
                domain.encode(encoder);
                encoder.array(phases.len() as u64);
                for p in phases {
                    p.encode(encoder);
                }
            }
            Self::RequestManagementHandover {
                known_user_control_seq,
            } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(10);
                encoder.unsigned(*known_user_control_seq);
            }
            Self::CommitManagementHandover => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(11);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(12)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 12) => {
                let domain = AccessDomainId::decode(decoder)?;
                let aoi = ObjectScope::decode(decoder)?;
                let known_domain_head = decoder.option()?;
                let known_parent_head = decoder.option()?;
                let domain_control_offset = decoder.unsigned()?;
                let user_control_offset = decoder.unsigned()?;
                let push_only = decoder.boolean()?;
                let nc = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut offered_domain_controls = Vec::new();
                for _ in 0..nc {
                    offered_domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let nu = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut offered_user_controls = Vec::new();
                for _ in 0..nu {
                    offered_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let nb = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut offered_endpoint_beacons = Vec::new();
                for _ in 0..nb {
                    offered_endpoint_beacons.push(DeviceEndpointBeaconV1::decode(decoder)?);
                }
                Ok(Self::SyncControls {
                    domain,
                    aoi,
                    known_domain_head,
                    known_parent_head,
                    domain_control_offset,
                    user_control_offset,
                    push_only,
                    offered_domain_controls,
                    offered_user_controls,
                    offered_endpoint_beacons,
                })
            }
            (1, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(512)?;
                let mut chunk_ids = Vec::new();
                for _ in 0..n {
                    chunk_ids.push(BlobChunkId::decode(decoder)?);
                }
                Ok(Self::FetchChunks { domain, chunk_ids })
            }
            (4, 5) => Ok(Self::Reconcile {
                domain: AccessDomainId::decode(decoder)?,
                aoi: ObjectScope::decode(decoder)?,
                message: ReconcileMessageV1::decode(decoder)?,
            }),
            (5, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_SYNC_RECORD_BATCH_ITEMS)?;
                let mut records = Vec::new();
                for _ in 0..n {
                    records.push(SignedRecordV1::decode(decoder)?);
                }
                Ok(Self::PushRecords { domain, records })
            }
            (6, 5) => {
                let domain = AccessDomainId::decode(decoder)?;
                let aoi = ObjectScope::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_SYNC_RECORD_BATCH_ITEMS)?;
                let mut record_ids = Vec::new();
                for _ in 0..n {
                    record_ids.push(RecordId::decode(decoder)?);
                }
                Ok(Self::FetchRecords {
                    domain,
                    aoi,
                    record_ids,
                })
            }
            (7, 4) => Ok(Self::FinalizeSync {
                domain: AccessDomainId::decode(decoder)?,
                aoi: ObjectScope::decode(decoder)?,
            }),
            (8, 5) => Ok(Self::FetchKeyShard {
                domain: AccessDomainId::decode(decoder)?,
                phase: DomainControlId::decode(decoder)?,
                user: UserId::decode(decoder)?,
            }),
            (9, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut phases = Vec::new();
                for _ in 0..n {
                    phases.push(DomainControlId::decode(decoder)?);
                }
                Ok(Self::FetchPhaseSecrets { domain, phases })
            }
            (10, 3) => Ok(Self::RequestManagementHandover {
                known_user_control_seq: decoder.unsigned()?,
            }),
            (11, 2) => Ok(Self::CommitManagementHandover),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncControlsResponsePayload {
    pub user_controls: Vec<UserControlRecordV1>,
    pub has_more_user_controls: bool,
    pub domain_controls: Vec<DomainControlRecordV1>,
    pub has_more_domain_controls: bool,
    pub remote_control_head: Option<DomainControlId>,
    pub shared_objects: ObjectScope,
    pub remote_aoi_version: u64,
    /// HPKE-sealed `PhaseSecret` envelopes bound strictly to `(domain, phase, recipient_device)`.
    pub phase_secret_envelopes: Vec<(DomainControlId, HpkeBox)>,
    /// Signed mutable `DeviceEndpointBeaconV1` updates for active domain/user devices.
    pub endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizeSyncResponsePayload {
    pub remote_control_head: Option<DomainControlId>,
    pub shared_scope_hash: ContentHash,
    pub shared_scope_root: ContentHash,
    pub shared_objects: ObjectScope,
    pub peer_aoi_digest: ContentHash,
    pub remote_aoi_version: u64,
    pub durable_ack: Option<DurableAckV1>,
    pub phase_secret_envelopes: Vec<(DomainControlId, HpkeBox)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkResp {
    SyncControls(Box<SyncControlsResponsePayload>),
    FetchChunks {
        chunks: Vec<(BlobChunkId, Vec<u8>)>,
    },
    Unauthorized,
    Reconcile {
        message: Option<ReconcileMessageV1>,
        request_ids: Vec<RecordId>,
        offer_ids: Vec<RecordId>,
    },
    PushRecordsAck {
        admitted: u32,
    },
    FetchRecords {
        records: Vec<SignedRecordV1>,
        phase_secret_envelopes: Vec<(DomainControlId, HpkeBox)>,
    },
    FinalizeSync(Box<FinalizeSyncResponsePayload>),
    KeyShard {
        shard: Box<KeyShardV1>,
        proof: Box<KeyShardInclusionProofV1>,
    },
    KeyShardNotFound,
    PhaseSecrets {
        phase_secret_envelopes: Vec<(DomainControlId, HpkeBox)>,
    },
    ManagementHandoverPayload {
        root_entropy: Option<HandoverRootSecret>,
        user_controls_tail: Vec<UserControlRecordV1>,
    },
    ManagementHandoverCommitted {
        control: Box<UserControlRecordV1>,
    },
}

impl WireValue for PeerLinkResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::SyncControls(payload) => {
                encoder.array(11);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(payload.user_controls.len() as u64);
                for u in &payload.user_controls {
                    u.encode(encoder);
                }
                encoder.boolean(payload.has_more_user_controls);
                encoder.array(payload.domain_controls.len() as u64);
                for c in &payload.domain_controls {
                    c.encode(encoder);
                }
                encoder.boolean(payload.has_more_domain_controls);
                encoder.option(payload.remote_control_head.as_ref());
                payload.shared_objects.encode(encoder);
                encoder.unsigned(payload.remote_aoi_version);
                encoder.array(payload.phase_secret_envelopes.len() as u64);
                for (cid, boxed) in &payload.phase_secret_envelopes {
                    encoder.array(2);
                    cid.encode(encoder);
                    boxed.encode(encoder);
                }
                encoder.array(payload.endpoint_beacons.len() as u64);
                for b in &payload.endpoint_beacons {
                    b.encode(encoder);
                }
            }
            Self::FetchChunks { chunks } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(chunks.len() as u64);
                for (id, bytes) in chunks {
                    encoder.array(2);
                    id.encode(encoder);
                    encoder.bytes(bytes);
                }
            }
            Self::Unauthorized => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::Reconcile {
                message,
                request_ids,
                offer_ids,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                encoder.option(message.as_ref());
                encoder.array(request_ids.len() as u64);
                for id in request_ids {
                    id.encode(encoder);
                }
                encoder.array(offer_ids.len() as u64);
                for id in offer_ids {
                    id.encode(encoder);
                }
            }
            Self::PushRecordsAck { admitted } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(7);
                encoder.unsigned(u64::from(*admitted));
            }
            Self::FetchRecords {
                records,
                phase_secret_envelopes,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(8);
                encoder.array(records.len() as u64);
                for r in records {
                    r.encode(encoder);
                }
                encoder.array(phase_secret_envelopes.len() as u64);
                for (cid, boxed) in phase_secret_envelopes {
                    encoder.array(2);
                    cid.encode(encoder);
                    boxed.encode(encoder);
                }
            }
            Self::FinalizeSync(payload) => {
                encoder.array(10);
                SchemaVersion.encode(encoder);
                encoder.unsigned(9);
                encoder.option(payload.remote_control_head.as_ref());
                payload.shared_scope_hash.encode(encoder);
                payload.shared_scope_root.encode(encoder);
                payload.shared_objects.encode(encoder);
                payload.peer_aoi_digest.encode(encoder);
                encoder.unsigned(payload.remote_aoi_version);
                encoder.option(payload.durable_ack.as_ref());
                encoder.array(payload.phase_secret_envelopes.len() as u64);
                for (cid, boxed) in &payload.phase_secret_envelopes {
                    encoder.array(2);
                    cid.encode(encoder);
                    boxed.encode(encoder);
                }
            }
            Self::KeyShard { shard, proof } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(10);
                shard.encode(encoder);
                proof.encode(encoder);
            }
            Self::KeyShardNotFound => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(11);
            }
            Self::PhaseSecrets {
                phase_secret_envelopes,
            } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(12);
                encoder.array(phase_secret_envelopes.len() as u64);
                for (cid, boxed) in phase_secret_envelopes {
                    encoder.array(2);
                    cid.encode(encoder);
                    boxed.encode(encoder);
                }
            }
            Self::ManagementHandoverPayload {
                root_entropy,
                user_controls_tail,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(13);
                encoder.option(root_entropy.as_ref());
                encoder.array(user_controls_tail.len() as u64);
                for rec in user_controls_tail {
                    rec.encode(encoder);
                }
            }
            Self::ManagementHandoverCommitted { control } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(14);
                control.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(11)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 11) => {
                let nu = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut user_controls = Vec::new();
                for _ in 0..nu {
                    user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let has_more_user_controls = decoder.boolean()?;
                let nc = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut domain_controls = Vec::new();
                for _ in 0..nc {
                    domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let has_more_domain_controls = decoder.boolean()?;
                let remote_control_head = decoder.option()?;
                let shared_objects = ObjectScope::decode(decoder)?;
                let remote_aoi_version = decoder.unsigned()?;
                let ne = decoder.bounded_array_len_max(512)?;
                let mut phase_secret_envelopes = Vec::new();
                for _ in 0..ne {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let boxed = HpkeBox::decode(decoder)?;
                    if boxed.ciphertext().len() > 128 {
                        return Err(DecodeError::LimitExceeded);
                    }
                    phase_secret_envelopes.push((cid, boxed));
                }
                let nb = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut endpoint_beacons = Vec::new();
                for _ in 0..nb {
                    endpoint_beacons.push(DeviceEndpointBeaconV1::decode(decoder)?);
                }
                Ok(Self::SyncControls(Box::new(SyncControlsResponsePayload {
                    user_controls,
                    has_more_user_controls,
                    domain_controls,
                    has_more_domain_controls,
                    remote_control_head,
                    shared_objects,
                    remote_aoi_version,
                    phase_secret_envelopes,
                    endpoint_beacons,
                })))
            }
            (1, 3) => {
                let n = decoder.bounded_array_len_max(512)?;
                let mut chunks = Vec::new();
                for _ in 0..n {
                    decoder.array(2)?;
                    let id = BlobChunkId::decode(decoder)?;
                    let data = decoder.bounded_bytes(5 * 1024 * 1024)?;
                    chunks.push((id, data));
                }
                Ok(Self::FetchChunks { chunks })
            }
            (2, 2) => Ok(Self::Unauthorized),
            (6, 5) => {
                let message = decoder.option()?;
                let nr = decoder.bounded_array_len_max(MAX_RECONCILE_RESP_IDS)?;
                let mut request_ids = Vec::new();
                for _ in 0..nr {
                    request_ids.push(RecordId::decode(decoder)?);
                }
                let no = decoder.bounded_array_len_max(MAX_RECONCILE_RESP_IDS)?;
                let mut offer_ids = Vec::new();
                for _ in 0..no {
                    offer_ids.push(RecordId::decode(decoder)?);
                }
                Ok(Self::Reconcile {
                    message,
                    request_ids,
                    offer_ids,
                })
            }
            (7, 3) => {
                let admitted =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                Ok(Self::PushRecordsAck { admitted })
            }
            (8, 4) => {
                let nr = decoder.bounded_array_len_max(MAX_SYNC_RECORD_BATCH_ITEMS)?;
                let mut records = Vec::new();
                for _ in 0..nr {
                    records.push(SignedRecordV1::decode(decoder)?);
                }
                let ne = decoder.bounded_array_len_max(512)?;
                let mut phase_secret_envelopes = Vec::new();
                for _ in 0..ne {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let boxed = HpkeBox::decode(decoder)?;
                    if boxed.ciphertext().len() > 128 {
                        return Err(DecodeError::LimitExceeded);
                    }
                    phase_secret_envelopes.push((cid, boxed));
                }
                Ok(Self::FetchRecords {
                    records,
                    phase_secret_envelopes,
                })
            }
            (9, 10) => {
                let remote_control_head = decoder.option()?;
                let shared_scope_hash = ContentHash::decode(decoder)?;
                let shared_scope_root = ContentHash::decode(decoder)?;
                let shared_objects = ObjectScope::decode(decoder)?;
                let peer_aoi_digest = ContentHash::decode(decoder)?;
                let remote_aoi_version = decoder.unsigned()?;
                let durable_ack = decoder.option()?;
                let ne = decoder.bounded_array_len_max(512)?;
                let mut phase_secret_envelopes = Vec::new();
                for _ in 0..ne {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let boxed = HpkeBox::decode(decoder)?;
                    if boxed.ciphertext().len() > 128 {
                        return Err(DecodeError::LimitExceeded);
                    }
                    phase_secret_envelopes.push((cid, boxed));
                }
                Ok(Self::FinalizeSync(Box::new(FinalizeSyncResponsePayload {
                    remote_control_head,
                    shared_scope_hash,
                    shared_scope_root,
                    shared_objects,
                    peer_aoi_digest,
                    remote_aoi_version,
                    durable_ack,
                    phase_secret_envelopes,
                })))
            }
            (10, 4) => Ok(Self::KeyShard {
                shard: Box::new(KeyShardV1::decode(decoder)?),
                proof: Box::new(KeyShardInclusionProofV1::decode(decoder)?),
            }),
            (11, 2) => Ok(Self::KeyShardNotFound),
            (12, 3) => {
                let ne = decoder.bounded_array_len_max(MAX_SYNC_PHASE_SECRET_ENVELOPES)?;
                let mut phase_secret_envelopes = Vec::new();
                for _ in 0..ne {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let boxed = HpkeBox::decode(decoder)?;
                    if boxed.ciphertext().len() > 128 {
                        return Err(DecodeError::LimitExceeded);
                    }
                    phase_secret_envelopes.push((cid, boxed));
                }
                Ok(Self::PhaseSecrets {
                    phase_secret_envelopes,
                })
            }
            (13, 4) => {
                let root_entropy = decoder.option()?;
                let nu = decoder.bounded_array_len_max(MAX_SYNC_CONTROL_PAGE_ITEMS)?;
                let mut user_controls_tail = Vec::new();
                for _ in 0..nu {
                    user_controls_tail.push(UserControlRecordV1::decode(decoder)?);
                }
                Ok(Self::ManagementHandoverPayload {
                    root_entropy,
                    user_controls_tail,
                })
            }
            (14, 3) => Ok(Self::ManagementHandoverCommitted {
                control: Box::new(UserControlRecordV1::decode(decoder)?),
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}
