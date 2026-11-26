//! L3 Wire Protocol Frames:
//! - Plane A: 3 E2EE Gossip topic frames (`RecordPush`, `StateDigest`, `Ephemeral`).
//! - Plane B: Authenticated `PeerLink` (`Sync` + `Fetch` + `DurableAckV1`).

use std::num::{NonZeroU32, NonZeroU64};

use node_substrate::{
    AccessDomainId, BlobChunkId, CanonicalSet, ContentHash, DecodeError, Decoder, DeviceIdentity,
    DeviceRef, DomainControlId, DomainControlRecordV1, Ed25519Signature, Encoder, HpkeBox,
    ObjectId, RecordId, SchemaVersion, SignedRecordV1, UserControlRecordV1, WireValue,
    verify_ed25519,
};

use crate::drop::{
    DEFAULT_DROP_TTL_MS, DropBucketId, DropEnvelopeV1, DropSubscribeCursor, MAX_DROP_TTL_MS,
};

pub const PEER_LINK_ALPN: &[u8] = b"noosalt/replication/1";
const PURPOSE_EPHEMERAL: &[u8] = b"noosalt/ephemeral/v1";
const PURPOSE_DURABLE_ACK: &[u8] = b"noosalt/durable-ack/v1";

/// Hard payload cap for `GossipFrameV1::Ephemeral`.
pub const MAX_EPHEMERAL_PAYLOAD_BYTES: usize = 16 * 1024;
/// Hard UTF-8 byte cap for ephemeral channel names.
pub const MAX_EPHEMERAL_CHANNEL_BYTES: usize = 128;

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

/// Validated peer protocol capability flags (fail-closed on unknown bits or zero).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolFlags(u32);

impl ProtocolFlags {
    pub const V1: Self = Self(1);
    const VALID_MASK: u32 = Self::V1.0;

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits != 0 && (bits & !Self::VALID_MASK) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u32 {
        self.0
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
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.storage_class.encode(encoder);
        encoder.unsigned(u64::from(self.max_frame_bytes.get()));
        encoder.unsigned(u64::from(self.protocol_flags.bits()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let raw_max_frame =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let max_frame_bytes = NonZeroU32::new(raw_max_frame).ok_or(DecodeError::InvalidValue)?;
        let raw_flags =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let protocol_flags =
            ProtocolFlags::from_bits(raw_flags).ok_or(DecodeError::InvalidValue)?;
        Ok(Self {
            storage_class,
            max_frame_bytes,
            protocol_flags,
        })
    }
}

/// Cryptographically authenticated PeerLink identity & capabilities witness.
/// Private fields prevent forging an unverified peer link outside the handshake completion path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedFabricPeerLink {
    peer: DeviceRef,
    caps: PeerCaps,
}

impl VerifiedFabricPeerLink {
    pub(crate) const fn new(peer: DeviceRef, caps: PeerCaps) -> Self {
        Self { peer, caps }
    }

    pub const fn peer(&self) -> DeviceRef {
        self.peer
    }

    pub const fn caps(&self) -> PeerCaps {
        self.caps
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
            (Self::Subset(a), Self::Subset(b)) => {
                let common: Vec<ObjectId> = a.iter().filter(|id| b.contains(id)).copied().collect();
                Self::Subset(CanonicalSet::new(common))
            }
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkReq {
    Sync {
        domain: AccessDomainId,
        aoi: ObjectScope,
        known_record_ids: CanonicalSet<RecordId>,
        offered_records: Vec<SignedRecordV1>,
        offered_domain_controls: Vec<DomainControlRecordV1>,
        offered_user_controls: Vec<UserControlRecordV1>,
    },
    FetchChunks {
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    },
    DropPut {
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        envelope: Box<DropEnvelopeV1>,
        ttl_ms: DropTtlMs,
    },
    DropSubscribe {
        parent_domain: AccessDomainId,
        subscriptions: Vec<DropSubscribeCursor>,
    },
}

impl WireValue for PeerLinkReq {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Sync {
                domain,
                aoi,
                known_record_ids,
                offered_records,
                offered_domain_controls,
                offered_user_controls,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                aoi.encode(encoder);
                known_record_ids.encode(encoder);
                encoder.array(offered_records.len() as u64);
                for r in offered_records {
                    r.encode(encoder);
                }
                encoder.array(offered_domain_controls.len() as u64);
                for c in offered_domain_controls {
                    c.encode(encoder);
                }
                encoder.array(offered_user_controls.len() as u64);
                for u in offered_user_controls {
                    u.encode(encoder);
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
            Self::DropPut {
                parent_domain,
                bucket,
                envelope,
                ttl_ms,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                parent_domain.encode(encoder);
                bucket.encode(encoder);
                envelope.encode(encoder);
                ttl_ms.encode(encoder);
            }
            Self::DropSubscribe {
                parent_domain,
                subscriptions,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                parent_domain.encode(encoder);
                encoder.array(subscriptions.len() as u64);
                for sub in subscriptions {
                    sub.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(8)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 8) => {
                let domain = AccessDomainId::decode(decoder)?;
                let aoi = ObjectScope::decode(decoder)?;
                let known_record_ids = CanonicalSet::decode(decoder)?;
                let nr = decoder.bounded_array_len_max(2048)?;
                let mut offered_records = Vec::new();
                for _ in 0..nr {
                    offered_records.push(SignedRecordV1::decode(decoder)?);
                }
                let nc = decoder.bounded_array_len_max(2048)?;
                let mut offered_domain_controls = Vec::new();
                for _ in 0..nc {
                    offered_domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let nu = decoder.bounded_array_len_max(2048)?;
                let mut offered_user_controls = Vec::new();
                for _ in 0..nu {
                    offered_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                Ok(Self::Sync {
                    domain,
                    aoi,
                    known_record_ids,
                    offered_records,
                    offered_domain_controls,
                    offered_user_controls,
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
            (2, 6) => Ok(Self::DropPut {
                parent_domain: AccessDomainId::decode(decoder)?,
                bucket: DropBucketId::decode(decoder)?,
                envelope: Box::new(DropEnvelopeV1::decode(decoder)?),
                ttl_ms: DropTtlMs::decode(decoder)?,
            }),
            (3, 4) => {
                let parent_domain = AccessDomainId::decode(decoder)?;
                let n = decoder.bounded_array_len_max(256)?;
                let mut subscriptions = Vec::new();
                for _ in 0..n {
                    subscriptions.push(DropSubscribeCursor::decode(decoder)?);
                }
                Ok(Self::DropSubscribe {
                    parent_domain,
                    subscriptions,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncResponsePayload {
    pub user_controls: Vec<UserControlRecordV1>,
    pub domain_controls: Vec<DomainControlRecordV1>,
    pub missing_records: Vec<SignedRecordV1>,
    pub remote_control_head: Option<DomainControlId>,
    pub shared_scope_hash: ContentHash,
    pub shared_scope_root: ContentHash,
    pub shared_objects: ObjectScope,
    pub peer_aoi_digest: ContentHash,
    pub remote_aoi_version: u64,
    pub durable_ack: Option<DurableAckV1>,
    /// HPKE-sealed `PhaseSecret` envelopes bound strictly to `(domain, phase, recipient_device)` (S3).
    pub phase_secret_envelopes: Vec<(DomainControlId, HpkeBox)>,
    /// True when responder truncated `missing_records` to stay within per-round Sync frame limits.
    pub has_more_records: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkResp {
    Sync(Box<SyncResponsePayload>),
    FetchChunks {
        chunks: Vec<(BlobChunkId, Vec<u8>)>,
    },
    Unauthorized,
    DropPutOk {
        ack: Box<DurableAckV1>,
        seq: NonZeroU64,
        custodian_boot_epoch: NonZeroU64,
    },
    DropQuotaExceeded,
    DropRejected,
}

impl WireValue for PeerLinkResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Sync(payload) => {
                encoder.array(14);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(payload.user_controls.len() as u64);
                for u in &payload.user_controls {
                    u.encode(encoder);
                }
                encoder.array(payload.domain_controls.len() as u64);
                for c in &payload.domain_controls {
                    c.encode(encoder);
                }
                encoder.array(payload.missing_records.len() as u64);
                for r in &payload.missing_records {
                    r.encode(encoder);
                }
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
                encoder.boolean(payload.has_more_records);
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
            Self::DropPutOk {
                ack,
                seq,
                custodian_boot_epoch,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                ack.encode(encoder);
                encoder.unsigned(seq.get());
                encoder.unsigned(custodian_boot_epoch.get());
            }
            Self::DropQuotaExceeded => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
            }
            Self::DropRejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(14)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 14) => {
                let nu = decoder.bounded_array_len_max(2048)?;
                let mut user_controls = Vec::new();
                for _ in 0..nu {
                    user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let nc = decoder.bounded_array_len_max(2048)?;
                let mut domain_controls = Vec::new();
                for _ in 0..nc {
                    domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let nr = decoder.bounded_array_len_max(2048)?;
                let mut missing_records = Vec::new();
                for _ in 0..nr {
                    missing_records.push(SignedRecordV1::decode(decoder)?);
                }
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
                let has_more_records = decoder.boolean()?;
                if has_more_records && missing_records.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Sync(Box::new(SyncResponsePayload {
                    user_controls,
                    domain_controls,
                    missing_records,
                    remote_control_head,
                    shared_scope_hash,
                    shared_scope_root,
                    shared_objects,
                    peer_aoi_digest,
                    remote_aoi_version,
                    durable_ack,
                    phase_secret_envelopes,
                    has_more_records,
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
            (3, 5) => Ok(Self::DropPutOk {
                ack: Box::new(DurableAckV1::decode(decoder)?),
                seq: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
                custodian_boot_epoch: NonZeroU64::new(decoder.unsigned()?)
                    .ok_or(DecodeError::InvalidValue)?,
            }),
            (4, 2) => Ok(Self::DropQuotaExceeded),
            (5, 2) => Ok(Self::DropRejected),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}
