//! L3 Wire Protocol Frames:
//! - Plane A: 3 E2EE Gossip topic frames (`RecordPush`, `StateDigest`, `Ephemeral`).
//! - Plane B: Authenticated `PeerLink` (`Sync` + `Fetch` + `DurableAckV1`).

use node_substrate::{
    AccessDomainId, BlobChunkId, CanonicalSet, ContentHash, DecodeError, Decoder, DeviceIdentity,
    DeviceRef, DomainControlId, DomainControlRecordV1, Ed25519Signature, Encoder, HpkeBox,
    ObjectId, RecordId, SchemaVersion, SignedRecordV1, UserControlRecordV1, WireValue,
    verify_ed25519,
};

use crate::drop::{DropBucketId, DropEnvelopeV1, DropSubscribeCursor};

pub const PEER_LINK_ALPN: &[u8] = b"noosalt/replication/1";
const PURPOSE_EPHEMERAL: &[u8] = b"noosalt/ephemeral/v1";
const PURPOSE_DURABLE_ACK: &[u8] = b"noosalt/durable-ack/v1";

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCaps {
    pub storage_class: StorageClass,
    pub max_frame_bytes: u32,
    pub protocol_flags: u32,
}

impl Default for PeerCaps {
    fn default() -> Self {
        Self {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 48 * 1024,
            protocol_flags: 1,
        }
    }
}

impl WireValue for PeerCaps {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.storage_class.encode(encoder);
        encoder.unsigned(u64::from(self.max_frame_bytes));
        encoder.unsigned(u64::from(self.protocol_flags));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let max_frame_bytes =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let protocol_flags =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self {
            storage_class,
            max_frame_bytes,
            protocol_flags,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedFabricPeerLink {
    pub peer: DeviceRef,
    pub caps: PeerCaps,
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

/// Hard payload cap for `GossipFrameV1::Ephemeral`.
pub const MAX_EPHEMERAL_PAYLOAD_BYTES: usize = 16 * 1024;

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
        class: EphemeralClass,
        channel: String,
        object: Option<ObjectId>,
        author: DeviceRef,
        payload: Vec<u8>,
        signature: Ed25519Signature,
    },
}

impl GossipFrameV1 {
    pub fn sign_ephemeral(
        domain: AccessDomainId,
        class: EphemeralClass,
        channel: String,
        object: Option<ObjectId>,
        payload: Vec<u8>,
        signer: &DeviceIdentity,
    ) -> Self {
        let author = signer.device_ref();
        let msg = Self::ephemeral_signable(domain, class, &channel, object, author, &payload);
        let signature = signer.signing_key.sign(PURPOSE_EPHEMERAL, &msg);
        Self::Ephemeral {
            class,
            channel,
            object,
            author,
            payload,
            signature,
        }
    }

    pub fn ephemeral_signable(
        domain: AccessDomainId,
        class: EphemeralClass,
        channel: &str,
        object: Option<ObjectId>,
        author: DeviceRef,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(7);
        SchemaVersion.encode(&mut enc);
        domain.encode(&mut enc);
        class.encode(&mut enc);
        enc.text(channel);
        enc.option(object.as_ref());
        author.encode(&mut enc);
        enc.bytes(payload);
        enc.into_bytes()
    }

    pub fn verify_ephemeral_sig(
        domain: AccessDomainId,
        class: EphemeralClass,
        channel: &str,
        object: Option<ObjectId>,
        author: DeviceRef,
        payload: &[u8],
        signature: &Ed25519Signature,
    ) -> bool {
        let msg = Self::ephemeral_signable(domain, class, channel, object, author, payload);
        verify_ed25519(author.device.as_bytes(), PURPOSE_EPHEMERAL, &msg, signature).is_ok()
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
                class,
                channel,
                object,
                author,
                payload,
                signature,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                class.encode(encoder);
                encoder.text(channel);
                encoder.option(object.as_ref());
                author.encode(encoder);
                encoder.bytes(payload);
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
            (3, 8) => Ok(Self::Ephemeral {
                class: EphemeralClass::decode(decoder)?,
                channel: decoder.text(128)?,
                object: decoder.option()?,
                author: DeviceRef::decode(decoder)?,
                payload: decoder.bounded_bytes(MAX_EPHEMERAL_PAYLOAD_BYTES)?,
                signature: Ed25519Signature::decode(decoder)?,
            }),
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableAckV1 {
    pub ack_node: DeviceRef,
    pub domain: AccessDomainId,
    pub frontier_root: ContentHash,
    pub coverage: AckCoverageKind,
    /// Monotonic retention window in milliseconds backed by L2 `RetentionPinReceipt` (P0-3 + P1-4.2).
    pub ttl_ms: u64,
    pub signature: Ed25519Signature,
}

impl DurableAckV1 {
    fn signable(
        ack_node: DeviceRef,
        domain: AccessDomainId,
        frontier_root: ContentHash,
        coverage: AckCoverageKind,
        ttl_ms: u64,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        ack_node.encode(&mut enc);
        domain.encode(&mut enc);
        frontier_root.encode(&mut enc);
        coverage.encode(&mut enc);
        enc.unsigned(ttl_ms);
        enc.into_bytes()
    }

    pub fn sign(
        signer: &DeviceIdentity,
        domain: AccessDomainId,
        frontier_root: ContentHash,
        coverage: AckCoverageKind,
        ttl_ms: u64,
    ) -> Self {
        let ack_node = signer.device_ref();
        let bytes = Self::signable(ack_node, domain, frontier_root, coverage, ttl_ms);
        let signature = signer.signing_key.sign(PURPOSE_DURABLE_ACK, &bytes);
        Self {
            ack_node,
            domain,
            frontier_root,
            coverage,
            ttl_ms,
            signature,
        }
    }

    pub fn verify(&self) -> bool {
        let bytes = Self::signable(
            self.ack_node,
            self.domain,
            self.frontier_root,
            self.coverage,
            self.ttl_ms,
        );
        verify_ed25519(
            self.ack_node.device.as_bytes(),
            PURPOSE_DURABLE_ACK,
            &bytes,
            &self.signature,
        )
        .is_ok()
    }
}

impl WireValue for DurableAckV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.ack_node.encode(encoder);
        self.domain.encode(encoder);
        self.frontier_root.encode(encoder);
        self.coverage.encode(encoder);
        encoder.unsigned(self.ttl_ms);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            ack_node: DeviceRef::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            frontier_root: ContentHash::decode(decoder)?,
            coverage: AckCoverageKind::decode(decoder)?,
            ttl_ms: decoder.unsigned()?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerLinkReq {
    Sync {
        domain: AccessDomainId,
        /// `None` = all objects in domain; `Some(set)` = explicit `AreaOfInterest` scope.
        aoi_objects: Option<CanonicalSet<ObjectId>>,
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
        ttl_ms: u64,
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
                aoi_objects,
                known_record_ids,
                offered_records,
                offered_domain_controls,
                offered_user_controls,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                domain.encode(encoder);
                encoder.option(aoi_objects.as_ref());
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
                encoder.unsigned(*ttl_ms);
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
                let aoi_objects = decoder.option()?;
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
                    aoi_objects,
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
                ttl_ms: decoder.unsigned()?,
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
    pub shared_objects: Option<CanonicalSet<ObjectId>>,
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
        seq: u64,
        custodian_boot_epoch: u64,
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
                encoder.option(payload.shared_objects.as_ref());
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
                encoder.unsigned(*seq);
                encoder.unsigned(*custodian_boot_epoch);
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
                let shared_objects = decoder.option()?;
                let peer_aoi_digest = ContentHash::decode(decoder)?;
                let remote_aoi_version = decoder.unsigned()?;
                let durable_ack = decoder.option()?;
                let ne = decoder.bounded_array_len_max(512)?;
                let mut phase_secret_envelopes = Vec::new();
                for _ in 0..ne {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let boxed = HpkeBox::decode(decoder)?;
                    if boxed.ciphertext.len() > 128 {
                        return Err(DecodeError::LimitExceeded);
                    }
                    phase_secret_envelopes.push((cid, boxed));
                }
                let has_more_records = decoder.boolean()?;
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
                seq: decoder.unsigned()?,
                custodian_boot_epoch: decoder.unsigned()?,
            }),
            (4, 2) => Ok(Self::DropQuotaExceeded),
            (5, 2) => Ok(Self::DropRejected),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}
