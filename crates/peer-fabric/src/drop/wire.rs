use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::{NonZeroU8, NonZeroU64};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use node_substrate::{
    AccessDomainId, BlobChunkId, DecodeError, Decoder, DeviceIdentity, DeviceRef, Ed25519PublicKey,
    Ed25519Signature, Encoder, EndpointId, ObjectId, RecordId, SchemaVersion, SigningKeyPair,
    UserId, WireValue, domain_separated_hash, verify_ed25519,
};
use zeroize::Zeroizing;

use super::{
    BLIND_CONNECTION_URI_PREFIX, BlindChunkEnvelopeV1, BlindChunkKey, BlindCipherEnvelopeV1,
    BlindMailboxKeys, DEFAULT_AUTO_BLIND_FILE_MAX_MB, DEFAULT_BLIND_CACHE_MAX_BYTES,
    DEFAULT_BLIND_CHUNK_BASE_POW_BITS, DEFAULT_BLIND_CHUNK_MAX_POW_BITS,
    DEFAULT_BLIND_CHUNK_PER_SOURCE_BYTES, DEFAULT_BLIND_CHUNK_POOL_MAX_BYTES,
    DEFAULT_BLIND_MAILBOX_MAX_BYTES, DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    DEFAULT_DROP_DISK_FLOOR_BYTES, DropBucketId, DropEnvelopeV1, MAX_BLIND_CONNECTION_URI_BYTES,
    MAX_DEDICATED_NODE_ADDR_BYTES, MAX_DEDICATED_NODE_ADDRS, MAX_DEDICATED_NODE_LABEL_BYTES,
    MAX_DROP_ENVELOPE_BYTES, MIN_BLIND_CHUNK_PER_SOURCE_BYTES, MIN_BLIND_MAILBOX_MAX_BYTES,
    PURPOSE_BLIND_ADMISSION_ACCOUNT, PURPOSE_BLIND_ADMISSION_TOKEN, PURPOSE_BLIND_SUB_AUTH,
    derive_blind_mailbox_id,
};
use crate::wire::{DropTtlMs, DurableAckV1, ObjectScope, VerifiedDurableAck};

/// Custodian operating mode for unified `BlindDrop`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BlindDropCustodianMode {
    /// Disabled: rejects both Put and Subscribe (Web, Mobile, or disabled node with empty cache).
    #[default]
    Off,
    /// Active: accepts self-certifying Put (with PoW + quota/LRU) and serves Subscribe.
    Active,
    /// Draining: rejects NEW Put with `Draining`, keeps serving retained items via Subscribe.
    Draining,
}

impl WireValue for BlindDropCustodianMode {
    fn encode(&self, encoder: &mut Encoder) {
        let tag = match self {
            Self::Off => 0u64,
            Self::Active => 1,
            Self::Draining => 2,
        };
        encoder.unsigned(tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Off),
            1 => Ok(Self::Active),
            2 => Ok(Self::Draining),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// First sub-discriminator under `ConnectionPreambleV1::BlindDrop`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum BlindDropStreamKind {
    Put = 0,
    Subscribe = 1,
    DhtPing = 2,
    DhtFindNode = 3,
    ChunkPut = 4,
    ChunkGet = 5,
}

impl WireValue for BlindDropStreamKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Put),
            1 => Ok(Self::Subscribe),
            2 => Ok(Self::DhtPing),
            3 => Ok(Self::DhtFindNode),
            4 => Ok(Self::ChunkPut),
            5 => Ok(Self::ChunkGet),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Constructs the 128-byte canonical admission payload bound to
/// `(custodian_endpoint, caller_endpoint, target_32b, payload_digest_32b)`.
pub fn blind_admission_message(
    custodian_endpoint: EndpointId,
    caller_endpoint: EndpointId,
    target_32b: [u8; 32],
    payload_digest_32b: [u8; 32],
) -> [u8; 128] {
    let mut msg = [0u8; 128];
    msg[..32].copy_from_slice(custodian_endpoint.as_bytes());
    msg[32..64].copy_from_slice(caller_endpoint.as_bytes());
    msg[64..96].copy_from_slice(&target_32b);
    msg[96..128].copy_from_slice(&payload_digest_32b);
    msg
}

/// Computes the keyed BLAKE3 authentication tag for [`BlindAccessTokenProofV1`].
pub fn compute_blind_access_token_tag(
    token_secret: &[u8; 32],
    custodian_endpoint: EndpointId,
    caller_endpoint: EndpointId,
    target_32b: [u8; 32],
    payload_digest_32b: [u8; 32],
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_BLIND_ADMISSION_TOKEN,
        &[
            token_secret,
            custodian_endpoint.as_bytes(),
            caller_endpoint.as_bytes(),
            &target_32b,
            &payload_digest_32b,
        ],
    )
}

/// Same-account active device admission proof verified against custodian's own `UserControlState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindAccountDeviceProofV1 {
    pub user_id: UserId,
    pub device_ref: DeviceRef,
    pub sig: Ed25519Signature,
}

impl BlindAccountDeviceProofV1 {
    pub fn sign(
        local_device: &DeviceIdentity,
        custodian_endpoint: EndpointId,
        caller_endpoint: EndpointId,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
    ) -> Self {
        let msg = blind_admission_message(
            custodian_endpoint,
            caller_endpoint,
            target_32b,
            payload_digest_32b,
        );
        let sig = local_device.sign(PURPOSE_BLIND_ADMISSION_ACCOUNT, &msg);
        Self {
            user_id: local_device.user_id(),
            device_ref: local_device.device_ref(),
            sig,
        }
    }

    pub fn verify_signature(
        &self,
        custodian_endpoint: EndpointId,
        caller_endpoint: EndpointId,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
    ) -> bool {
        if self.device_ref.user != self.user_id {
            return false;
        }
        let msg = blind_admission_message(
            custodian_endpoint,
            caller_endpoint,
            target_32b,
            payload_digest_32b,
        );
        verify_ed25519(
            &self.device_ref.device,
            PURPOSE_BLIND_ADMISSION_ACCOUNT,
            &msg,
            &self.sig,
        )
        .is_ok()
    }
}

/// Whitelist Access Token admission proof bound to `(custodian, caller, target, payload_digest)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindAccessTokenProofV1 {
    pub token_id: [u8; 16],
    pub auth_tag: [u8; 32],
}

impl BlindAccessTokenProofV1 {
    pub fn compute(
        token_id: [u8; 16],
        token_secret: &[u8; 32],
        custodian_endpoint: EndpointId,
        caller_endpoint: EndpointId,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
    ) -> Self {
        let auth_tag = compute_blind_access_token_tag(
            token_secret,
            custodian_endpoint,
            caller_endpoint,
            target_32b,
            payload_digest_32b,
        );
        Self { token_id, auth_tag }
    }
}

/// Closed-enum admission credential attached to blind custodian requests.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum BlindAdmissionCredentialV1 {
    #[default]
    Public,
    AccountDevice(Box<BlindAccountDeviceProofV1>),
    AccessToken(Box<BlindAccessTokenProofV1>),
}

impl WireValue for BlindAdmissionCredentialV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Public => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::AccountDevice(proof) => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                proof.user_id.encode(encoder);
                proof.device_ref.encode(encoder);
                proof.sig.encode(encoder);
            }
            Self::AccessToken(proof) => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.bytes(&proof.token_id);
                encoder.bytes(&proof.auth_tag);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::Public),
            (1, 5) => {
                let user_id = UserId::decode(decoder)?;
                let device_ref = DeviceRef::decode(decoder)?;
                if device_ref.user != user_id {
                    return Err(DecodeError::InvalidValue);
                }
                let sig = Ed25519Signature::decode(decoder)?;
                Ok(Self::AccountDevice(Box::new(BlindAccountDeviceProofV1 {
                    user_id,
                    device_ref,
                    sig,
                })))
            }
            (2, 4) => Ok(Self::AccessToken(Box::new(BlindAccessTokenProofV1 {
                token_id: decoder.fixed_bytes()?,
                auth_tag: decoder.fixed_bytes()?,
            }))),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Request sent on Stream #0 immediately after `ConnectionPreambleV1::BlindDrop(Put)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindDropPutReq {
    pub envelope: Box<BlindCipherEnvelopeV1>,
    pub ttl_ms: DropTtlMs,
    pub credential: BlindAdmissionCredentialV1,
}

impl WireValue for BlindDropPutReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.envelope.encode(encoder);
        self.ttl_ms.encode(encoder);
        self.credential.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            envelope: Box::new(BlindCipherEnvelopeV1::decode(decoder)?),
            ttl_ms: DropTtlMs::decode(decoder)?,
            credential: BlindAdmissionCredentialV1::decode(decoder)?,
        })
    }
}

/// Custodian response on `ConnectionPreambleV1::BlindDrop(Put)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindDropPutResp {
    Ok {
        ack: Box<DurableAckV1>,
        seq: NonZeroU64,
        custodian_boot_epoch: NonZeroU64,
    },
    Draining,
    QuotaExceeded,
    PowRequired {
        min_difficulty_bits: u8,
    },
    Rejected,
    Unauthorized,
}

impl WireValue for BlindDropPutResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Ok {
                ack,
                seq,
                custodian_boot_epoch,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                ack.encode(encoder);
                encoder.unsigned(seq.get());
                encoder.unsigned(custodian_boot_epoch.get());
            }
            Self::Draining => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::QuotaExceeded => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::PowRequired {
                min_difficulty_bits,
            } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                encoder.unsigned(u64::from(*min_difficulty_bits));
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
            }
            Self::Unauthorized => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 5) => Ok(Self::Ok {
                ack: Box::new(DurableAckV1::decode(decoder)?),
                seq: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
                custodian_boot_epoch: NonZeroU64::new(decoder.unsigned()?)
                    .ok_or(DecodeError::InvalidValue)?,
            }),
            (1, 2) => Ok(Self::Draining),
            (2, 2) => Ok(Self::QuotaExceeded),
            (3, 3) => {
                let bits =
                    u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                Ok(Self::PowRequired {
                    min_difficulty_bits: bits,
                })
            }
            (4, 2) => Ok(Self::Rejected),
            (5, 2) => Ok(Self::Unauthorized),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Request sent on Stream #0 immediately after `ConnectionPreambleV1::BlindDrop(ChunkPut)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindChunkPutReq {
    pub envelope: Box<BlindChunkEnvelopeV1>,
    pub ttl_ms: DropTtlMs,
    pub credential: BlindAdmissionCredentialV1,
}

impl WireValue for BlindChunkPutReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.envelope.encode(encoder);
        self.ttl_ms.encode(encoder);
        self.credential.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            envelope: Box::new(BlindChunkEnvelopeV1::decode(decoder)?),
            ttl_ms: DropTtlMs::decode(decoder)?,
            credential: BlindAdmissionCredentialV1::decode(decoder)?,
        })
    }
}

/// Custodian response on `ConnectionPreambleV1::BlindDrop(ChunkPut)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindChunkPutResp {
    Ok { ttl_ms: NonZeroU64 },
    Draining,
    QuotaExceeded,
    PowRequired { min_difficulty_bits: u8 },
    AlreadyExists,
    Unauthorized,
    Rejected,
}

impl WireValue for BlindChunkPutResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Ok { ttl_ms } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.unsigned(ttl_ms.get());
            }
            Self::Draining => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::QuotaExceeded => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::PowRequired {
                min_difficulty_bits,
            } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                encoder.unsigned(u64::from(*min_difficulty_bits));
            }
            Self::AlreadyExists => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
            }
            Self::Unauthorized => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Ok {
                ttl_ms: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
            }),
            (1, 2) => Ok(Self::Draining),
            (2, 2) => Ok(Self::QuotaExceeded),
            (3, 3) => {
                let bits =
                    u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                Ok(Self::PowRequired {
                    min_difficulty_bits: bits,
                })
            }
            (4, 2) => Ok(Self::AlreadyExists),
            (5, 2) => Ok(Self::Unauthorized),
            (6, 2) => Ok(Self::Rejected),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Request sent on Stream #0 immediately after `ConnectionPreambleV1::BlindDrop(ChunkGet)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindChunkGetReq {
    pub blind_chunk_key: BlindChunkKey,
    pub credential: BlindAdmissionCredentialV1,
}

impl WireValue for BlindChunkGetReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.blind_chunk_key.encode(encoder);
        self.credential.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            blind_chunk_key: BlindChunkKey::decode(decoder)?,
            credential: BlindAdmissionCredentialV1::decode(decoder)?,
        })
    }
}

/// Custodian response on `ConnectionPreambleV1::BlindDrop(ChunkGet)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindChunkGetResp {
    Found(Box<BlindChunkEnvelopeV1>),
    NotFound,
    Unauthorized,
    Rejected,
}

impl WireValue for BlindChunkGetResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Found(envelope) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                envelope.encode(encoder);
            }
            Self::NotFound => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::Unauthorized => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::Rejected => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Found(Box::new(BlindChunkEnvelopeV1::decode(
                decoder,
            )?))),
            (1, 2) => Ok(Self::NotFound),
            (2, 2) => Ok(Self::Unauthorized),
            (3, 2) => Ok(Self::Rejected),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// First frame sent by custodian on `ConnectionPreambleV1::BlindDrop(Subscribe)`:
/// 32-byte fresh anti-replay challenge nonce signed by each mailbox's `read_sk`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindDropSubChallenge {
    pub nonce: [u8; 32],
}

impl WireValue for BlindDropSubChallenge {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.bytes(&self.nonce);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            nonce: decoder.fixed_bytes()?,
        })
    }
}

/// Per-bucket delivery mode negotiated on `BlindDrop::Subscribe` and signed into
/// [`BlindMailboxSubAuth`] so delivery preferences cannot be tampered with in transit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DropSubDeliveryMode {
    /// Full ciphertext delivery (default member sync behavior).
    #[default]
    Full,
    /// Notification metadata only (`DropStreamFrame::Notify` with `pin_id` and `byte_len`);
    /// skips historical ciphertext replay on `Fresh` cursor and avoids cloning envelopes on push.
    NotifyOnly,
    /// Inline envelopes with canonical length `<= limit` as `DropStreamFrame::Item`,
    /// automatically degrading larger envelopes to `DropStreamFrame::Notify`.
    /// Capped at `MAX_DROP_ENVELOPE_BYTES`.
    InlineUpTo(u32),
}

impl DropSubDeliveryMode {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "MAX_DROP_ENVELOPE_BYTES (4 MiB) is statically verified to fit within u32"
    )]
    pub const MAX_INLINE_BYTES: u32 = {
        assert!(MAX_DROP_ENVELOPE_BYTES <= u32::MAX as usize);
        MAX_DROP_ENVELOPE_BYTES as u32
    };

    pub const fn is_valid(self) -> bool {
        match self {
            Self::Full | Self::NotifyOnly => true,
            Self::InlineUpTo(limit) => limit <= Self::MAX_INLINE_BYTES,
        }
    }

    pub const fn clamped(self) -> Self {
        match self {
            Self::Full => Self::Full,
            Self::NotifyOnly => Self::NotifyOnly,
            Self::InlineUpTo(limit) => {
                if limit > Self::MAX_INLINE_BYTES {
                    Self::InlineUpTo(Self::MAX_INLINE_BYTES)
                } else {
                    Self::InlineUpTo(limit)
                }
            }
        }
    }
}

impl WireValue for DropSubDeliveryMode {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Full => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::NotifyOnly => {
                encoder.array(1);
                encoder.unsigned(1);
            }
            Self::InlineUpTo(limit) => {
                encoder.array(2);
                encoder.unsigned(2);
                encoder.unsigned(u64::from(*limit));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 1) => Ok(Self::Full),
            (1, 1) => Ok(Self::NotifyOnly),
            (2, 2) => {
                let limit =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                if limit > Self::MAX_INLINE_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::InlineUpTo(limit))
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Self-certifying read capability proof for one mailbox on `BlindDrop::Subscribe`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindMailboxSubAuth {
    pub mailbox_id: DropBucketId,
    pub write_vk: Ed25519PublicKey,
    pub read_vk: Ed25519PublicKey,
    pub cursor: DropCursorState,
    pub delivery_mode: DropSubDeliveryMode,
    pub start_at_tail: bool,
    pub read_sig: Ed25519Signature,
}

impl BlindMailboxSubAuth {
    fn signable_bytes(
        custodian: EndpointId,
        nonce: [u8; 32],
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
        delivery_mode: DropSubDeliveryMode,
        start_at_tail: bool,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(8);
        SchemaVersion.encode(&mut enc);
        custodian.encode(&mut enc);
        enc.bytes(&nonce);
        mailbox_id.encode(&mut enc);
        write_vk.encode(&mut enc);
        read_vk.encode(&mut enc);
        delivery_mode.encode(&mut enc);
        enc.boolean(start_at_tail);
        enc.into_bytes()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "binds all self-certifying subscribe challenge fields into one signature"
    )]
    pub(super) fn sign_with_read_key(
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
        read_sk: &SigningKeyPair,
        custodian: EndpointId,
        nonce: [u8; 32],
        cursor: DropCursorState,
        delivery_mode: DropSubDeliveryMode,
        start_at_tail: bool,
    ) -> Self {
        let mode = delivery_mode.clamped();
        let msg = Self::signable_bytes(
            custodian,
            nonce,
            mailbox_id,
            write_vk,
            read_vk,
            mode,
            start_at_tail,
        );
        let read_sig = read_sk.sign(PURPOSE_BLIND_SUB_AUTH, &msg);
        Self {
            mailbox_id,
            write_vk,
            read_vk,
            cursor,
            delivery_mode: mode,
            start_at_tail,
            read_sig,
        }
    }

    pub fn sign_with_mode(
        keys: &BlindMailboxKeys,
        custodian: EndpointId,
        nonce: [u8; 32],
        cursor: DropCursorState,
        delivery_mode: DropSubDeliveryMode,
        start_at_tail: bool,
    ) -> Option<Self> {
        let read_sk = keys.read_sk.as_ref()?;
        if !delivery_mode.is_valid() {
            return None;
        }
        Some(Self::sign_with_read_key(
            keys.mailbox_id,
            keys.write_vk,
            keys.read_vk,
            read_sk,
            custodian,
            nonce,
            cursor,
            delivery_mode,
            start_at_tail,
        ))
    }

    pub fn sign(
        keys: &BlindMailboxKeys,
        custodian: EndpointId,
        nonce: [u8; 32],
        cursor: DropCursorState,
    ) -> Option<Self> {
        Self::sign_with_mode(
            keys,
            custodian,
            nonce,
            cursor,
            DropSubDeliveryMode::Full,
            false,
        )
    }

    pub fn verify(&self, custodian: EndpointId, nonce: [u8; 32]) -> bool {
        if !self.delivery_mode.is_valid() {
            return false;
        }
        if derive_blind_mailbox_id(self.write_vk, self.read_vk) != self.mailbox_id {
            return false;
        }
        let msg = Self::signable_bytes(
            custodian,
            nonce,
            self.mailbox_id,
            self.write_vk,
            self.read_vk,
            self.delivery_mode,
            self.start_at_tail,
        );
        verify_ed25519(&self.read_vk, PURPOSE_BLIND_SUB_AUTH, &msg, &self.read_sig).is_ok()
    }
}

impl WireValue for BlindMailboxSubAuth {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        self.mailbox_id.encode(encoder);
        self.write_vk.encode(encoder);
        self.read_vk.encode(encoder);
        self.cursor.encode(encoder);
        self.delivery_mode.encode(encoder);
        encoder.boolean(self.start_at_tail);
        self.read_sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        Ok(Self {
            mailbox_id: DropBucketId::decode(decoder)?,
            write_vk: Ed25519PublicKey::decode(decoder)?,
            read_vk: Ed25519PublicKey::decode(decoder)?,
            cursor: DropCursorState::decode(decoder)?,
            delivery_mode: DropSubDeliveryMode::decode(decoder)?,
            start_at_tail: decoder.boolean()?,
            read_sig: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Client subscription request sent in response to [`BlindDropSubChallenge`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindDropSubReq {
    pub subscriptions: Vec<BlindMailboxSubAuth>,
    pub credential: BlindAdmissionCredentialV1,
}

impl WireValue for BlindDropSubReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.subscriptions.len() as u64);
        for sub in &self.subscriptions {
            sub.encode(encoder);
        }
        self.credential.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let n = decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
        if n == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut subscriptions = Vec::with_capacity(n);
        for _ in 0..n {
            subscriptions.push(BlindMailboxSubAuth::decode(decoder)?);
        }
        let credential = BlindAdmissionCredentialV1::decode(decoder)?;
        Ok(Self {
            subscriptions,
            credential,
        })
    }
}

/// Client -> custodian incremental control frame sent over an already-established
/// `BlindDrop::Subscribe` stream to add or remove mailbox subscriptions without reconnecting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindDropSubControlFrame {
    AddBuckets {
        subscriptions: Vec<DropSubscribeCursor>,
        auths: Vec<BlindMailboxSubAuth>,
    },
    RemoveBuckets {
        buckets: Vec<DropBucketId>,
    },
}

impl WireValue for BlindDropSubControlFrame {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AddBuckets {
                subscriptions,
                auths,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(subscriptions.len() as u64);
                for sub in subscriptions {
                    sub.encode(encoder);
                }
                encoder.array(auths.len() as u64);
                for auth in auths {
                    auth.encode(encoder);
                }
            }
            Self::RemoveBuckets { buckets } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(buckets.len() as u64);
                for bucket in buckets {
                    bucket.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(4)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 4) => {
                let sub_len =
                    decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
                if sub_len == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut subscriptions = Vec::with_capacity(sub_len);
                for _ in 0..sub_len {
                    subscriptions.push(DropSubscribeCursor::decode(decoder)?);
                }
                let auth_len =
                    decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
                if auth_len != sub_len {
                    return Err(DecodeError::InvalidValue);
                }
                let mut auths = Vec::with_capacity(auth_len);
                for _ in 0..auth_len {
                    auths.push(BlindMailboxSubAuth::decode(decoder)?);
                }
                Ok(Self::AddBuckets {
                    subscriptions,
                    auths,
                })
            }
            (1, 3) => {
                let n = decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
                if n == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut buckets = Vec::with_capacity(n);
                for _ in 0..n {
                    buckets.push(DropBucketId::decode(decoder)?);
                }
                Ok(Self::RemoveBuckets { buckets })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Receiver durable cursor state: eliminates `(custodian_boot_epoch == 0, last_seq > 0)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DropCursorState {
    #[default]
    Fresh,
    Anchored {
        custodian_boot_epoch: NonZeroU64,
        last_seq: u64,
    },
}

impl DropCursorState {
    pub const fn boot_epoch(self) -> Option<NonZeroU64> {
        match self {
            Self::Fresh => None,
            Self::Anchored {
                custodian_boot_epoch,
                ..
            } => Some(custodian_boot_epoch),
        }
    }

    pub const fn last_seq(self) -> u64 {
        match self {
            Self::Fresh => 0,
            Self::Anchored { last_seq, .. } => last_seq,
        }
    }
}

impl WireValue for DropCursorState {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Fresh => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Anchored {
                custodian_boot_epoch,
                last_seq,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.unsigned(custodian_boot_epoch.get());
                encoder.unsigned(*last_seq);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(4)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::Fresh),
            (1, 4) => Ok(Self::Anchored {
                custodian_boot_epoch: NonZeroU64::new(decoder.unsigned()?)
                    .ok_or(DecodeError::InvalidValue)?,
                last_seq: decoder.unsigned()?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropSubscribeCursor {
    pub bucket: DropBucketId,
    pub cursor: DropCursorState,
    pub delivery_mode: DropSubDeliveryMode,
    pub start_at_tail: bool,
}

impl WireValue for DropSubscribeCursor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        self.bucket.encode(encoder);
        self.cursor.encode(encoder);
        self.delivery_mode.encode(encoder);
        encoder.boolean(self.start_at_tail);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        Ok(Self {
            bucket: DropBucketId::decode(decoder)?,
            cursor: DropCursorState::decode(decoder)?,
            delivery_mode: DropSubDeliveryMode::decode(decoder)?,
            start_at_tail: decoder.boolean()?,
        })
    }
}

/// Custodian retained sequence range: enforces `min_available <= latest` when non-empty and
/// prevents `(min_available > 0, latest == 0)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropBucketRange {
    Empty {
        latest_seq: u64,
    },
    Retained {
        min_available: NonZeroU64,
        latest: NonZeroU64,
    },
}

impl DropBucketRange {
    pub const fn retained(min_available: NonZeroU64, latest: NonZeroU64) -> Option<Self> {
        if min_available.get() > latest.get() {
            None
        } else {
            Some(Self::Retained {
                min_available,
                latest,
            })
        }
    }

    pub const fn min_available_seq(self) -> Option<NonZeroU64> {
        match self {
            Self::Empty { .. } => None,
            Self::Retained { min_available, .. } => Some(min_available),
        }
    }

    pub const fn latest_seq(self) -> u64 {
        match self {
            Self::Empty { latest_seq } => latest_seq,
            Self::Retained { latest, .. } => latest.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropBucketWatermark {
    pub bucket: DropBucketId,
    pub range: DropBucketRange,
}

impl WireValue for DropBucketWatermark {
    fn encode(&self, encoder: &mut Encoder) {
        match self.range {
            DropBucketRange::Empty { latest_seq } => {
                encoder.array(3);
                self.bucket.encode(encoder);
                encoder.unsigned(0);
                encoder.unsigned(latest_seq);
            }
            DropBucketRange::Retained {
                min_available,
                latest,
            } => {
                encoder.array(4);
                self.bucket.encode(encoder);
                encoder.unsigned(1);
                encoder.unsigned(min_available.get());
                encoder.unsigned(latest.get());
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(4)?;
        let bucket = DropBucketId::decode(decoder)?;
        let tag = decoder.unsigned()?;
        let range = match (tag, len) {
            (0, 3) => DropBucketRange::Empty {
                latest_seq: decoder.unsigned()?,
            },
            (1, 4) => {
                let min_available =
                    NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
                let latest =
                    NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
                DropBucketRange::retained(min_available, latest).ok_or(DecodeError::InvalidValue)?
            }
            _ => return Err(DecodeError::InvalidValue),
        };
        Ok(Self { bucket, range })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DropStreamFrame {
    Hello {
        custodian_boot_epoch: NonZeroU64,
        watermarks: Vec<DropBucketWatermark>,
    },
    Item {
        bucket: DropBucketId,
        seq: NonZeroU64,
        envelope: Box<BlindCipherEnvelopeV1>,
    },
    Unauthorized,
    Notify {
        bucket: DropBucketId,
        seq: NonZeroU64,
        pin_id: RecordId,
        byte_len: u32,
    },
}

impl WireValue for DropStreamFrame {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Hello {
                custodian_boot_epoch,
                watermarks,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.unsigned(custodian_boot_epoch.get());
                encoder.array(watermarks.len() as u64);
                for wm in watermarks {
                    wm.encode(encoder);
                }
            }
            Self::Item {
                bucket,
                seq,
                envelope,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                bucket.encode(encoder);
                encoder.unsigned(seq.get());
                envelope.encode(encoder);
            }
            Self::Unauthorized => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::Notify {
                bucket,
                seq,
                pin_id,
                byte_len,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                bucket.encode(encoder);
                encoder.unsigned(seq.get());
                pin_id.encode(encoder);
                encoder.unsigned(u64::from(*byte_len));
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(6)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 4) => {
                let custodian_boot_epoch =
                    NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
                let n = decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
                let mut watermarks = Vec::new();
                for _ in 0..n {
                    watermarks.push(DropBucketWatermark::decode(decoder)?);
                }
                Ok(Self::Hello {
                    custodian_boot_epoch,
                    watermarks,
                })
            }
            (1, 5) => Ok(Self::Item {
                bucket: DropBucketId::decode(decoder)?,
                seq: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
                envelope: Box::new(BlindCipherEnvelopeV1::decode(decoder)?),
            }),
            (2, 2) => Ok(Self::Unauthorized),
            (3, 6) => {
                let bucket = DropBucketId::decode(decoder)?;
                let seq = NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?;
                let pin_id = RecordId::decode(decoder)?;
                let byte_len =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                if byte_len > DropSubDeliveryMode::MAX_INLINE_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Notify {
                    bucket,
                    seq,
                    pin_id,
                    byte_len,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

// ==================== Durable Custodian, Cursor, PendingDep & OfflineObligation State ====================

/// Explicit custodian quota & eviction policy for `BlindDrop` message mailboxes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropQuotaPolicy {
    /// Volunteer / public blind anchor policy:
    /// - Global LRU cache bounded by `max_total_bytes` and disk headroom above the 4 GiB safety floor.
    /// - Per-mailbox FIFO ring cap (`max_per_mailbox_bytes`, default 16 MiB).
    /// - First-write BLAKE3 PoW on empty mailboxes (`pow_difficulty_bits`, default 12).
    BlindLru {
        max_total_bytes: u64,
        max_per_mailbox_bytes: u64,
        max_envelope_bytes: usize,
        pow_difficulty_bits: u8,
    },
    /// Strict non-evicting commitment-first quota: rejects with `QuotaExceeded` instead of LRU eviction.
    StrictExplicit {
        max_total_bytes: u64,
        max_per_mailbox_bytes: u64,
        max_envelope_bytes: usize,
        pow_difficulty_bits: u8,
    },
}

impl Default for DropQuotaPolicy {
    fn default() -> Self {
        Self::BlindLru {
            max_total_bytes: DEFAULT_BLIND_CACHE_MAX_BYTES,
            max_per_mailbox_bytes: DEFAULT_BLIND_MAILBOX_MAX_BYTES,
            max_envelope_bytes: MAX_DROP_ENVELOPE_BYTES,
            pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        }
    }
}

impl DropQuotaPolicy {
    pub const fn blind_lru_with_cache_mb(cache_mb: u32) -> Self {
        let bytes = (cache_mb as u64).saturating_mul(1024 * 1024);
        Self::BlindLru {
            max_total_bytes: bytes,
            max_per_mailbox_bytes: DEFAULT_BLIND_MAILBOX_MAX_BYTES,
            max_envelope_bytes: MAX_DROP_ENVELOPE_BYTES,
            pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        }
    }

    /// Constructs a `BlindLru` message pool policy with explicit 64-bit byte capacities
    /// (supports TiB-scale capacities; clamps per-mailbox ring to at least `1 MiB`).
    pub const fn blind_lru_with_bytes(max_total_bytes: u64, max_per_mailbox_bytes: u64) -> Self {
        let per_mb = if max_per_mailbox_bytes < MIN_BLIND_MAILBOX_MAX_BYTES {
            MIN_BLIND_MAILBOX_MAX_BYTES
        } else {
            max_per_mailbox_bytes
        };
        Self::BlindLru {
            max_total_bytes,
            max_per_mailbox_bytes: per_mb,
            max_envelope_bytes: MAX_DROP_ENVELOPE_BYTES,
            pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        }
    }

    pub const fn max_envelope_bytes(&self) -> usize {
        match self {
            Self::BlindLru {
                max_envelope_bytes, ..
            }
            | Self::StrictExplicit {
                max_envelope_bytes, ..
            } => *max_envelope_bytes,
        }
    }

    pub const fn pow_difficulty_bits(&self) -> u8 {
        match self {
            Self::BlindLru {
                pow_difficulty_bits,
                ..
            }
            | Self::StrictExplicit {
                pow_difficulty_bits,
                ..
            } => *pow_difficulty_bits,
        }
    }

    pub const fn evicts_lru(&self) -> bool {
        matches!(self, Self::BlindLru { .. })
    }

    /// Computes effective `(total_limit, per_mailbox_limit)` honoring the configured 64-bit
    /// capacity while enforcing strictly the `DEFAULT_DROP_DISK_FLOOR_BYTES` (4 GiB) safety floor
    /// whenever real disk free space is observable.
    pub fn effective_limits(&self, available_disk: Option<u64>) -> (u64, u64) {
        let (max_total_bytes, max_per_mailbox_bytes) = match *self {
            Self::BlindLru {
                max_total_bytes,
                max_per_mailbox_bytes,
                ..
            }
            | Self::StrictExplicit {
                max_total_bytes,
                max_per_mailbox_bytes,
                ..
            } => (max_total_bytes, max_per_mailbox_bytes),
        };
        match available_disk {
            Some(avail) => {
                let headroom = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES);
                let eff_total = max_total_bytes.min(headroom);
                (eff_total, max_per_mailbox_bytes.min(eff_total))
            }
            None => (max_total_bytes, max_per_mailbox_bytes.min(max_total_bytes)),
        }
    }
}

/// Access admission policy for a blind custodian node.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BlindCustodianAccessPolicy {
    /// Joins the public Blind Kademlia DHT and serves public callers (with fair-share caps & PoW)
    /// as well as verified same-account devices and whitelist access tokens.
    #[default]
    Public,
    /// Stays completely off the public Blind Kademlia DHT and admits ONLY verified same-account
    /// active devices and non-revoked Access Tokens.
    WhitelistOnly,
}

impl WireValue for BlindCustodianAccessPolicy {
    fn encode(&self, encoder: &mut Encoder) {
        let tag = match self {
            Self::Public => 0u64,
            Self::WhitelistOnly => 1,
        };
        encoder.unsigned(tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Public),
            1 => Ok(Self::WhitelistOnly),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Resolved effective 64-bit byte caps for the physical file-chunk hosting pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindChunkEffectiveLimits {
    pub total_bytes: u64,
    pub per_source_bytes: u64,
    pub per_subnet_bytes: u64,
    pub relay_aggregate_bytes: u64,
}

/// Dedicated quota & adaptive PoW policy for the isolated `BlindChunk` file-chunk hosting pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindChunkQuotaPolicy {
    /// Total file-chunk pool budget in bytes (`0` disables file-chunk hosting while keeping
    /// the message mailbox pool active).
    pub max_total_bytes: u64,
    /// Per-source `EndpointId` fair-share cap (default `64 MiB`, user-configured minimum `8 MiB`).
    pub per_source_bytes: u64,
    /// Baseline dynamic PoW difficulty for light public usage (default `12` bits).
    pub base_pow_difficulty_bits: u8,
    /// Maximum dynamic PoW difficulty ceiling under sustained burst/churn (default `24` bits).
    pub max_pow_difficulty_bits: u8,
}

impl Default for BlindChunkQuotaPolicy {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_BLIND_CHUNK_POOL_MAX_BYTES,
            per_source_bytes: DEFAULT_BLIND_CHUNK_PER_SOURCE_BYTES,
            base_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
            max_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_MAX_POW_BITS,
        }
    }
}

impl BlindChunkQuotaPolicy {
    /// Disables file-chunk hosting (`max_total_bytes = 0`, message-only custodian).
    pub const fn disabled() -> Self {
        Self {
            max_total_bytes: 0,
            per_source_bytes: DEFAULT_BLIND_CHUNK_PER_SOURCE_BYTES,
            base_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
            max_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_MAX_POW_BITS,
        }
    }

    /// Constructs a user-configured file-chunk pool policy enforcing the `8 MiB` per-source minimum.
    pub const fn with_bytes(max_total_bytes: u64, per_source_bytes: u64) -> Self {
        let clamped_per_source = if per_source_bytes < MIN_BLIND_CHUNK_PER_SOURCE_BYTES {
            MIN_BLIND_CHUNK_PER_SOURCE_BYTES
        } else {
            per_source_bytes
        };
        Self {
            max_total_bytes,
            per_source_bytes: clamped_per_source,
            base_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
            max_pow_difficulty_bits: DEFAULT_BLIND_CHUNK_MAX_POW_BITS,
        }
    }

    /// Computes overflow-safe 64-bit effective pool, per-source, per-subnet, and relay aggregate
    /// caps bounded strictly by the `DEFAULT_DROP_DISK_FLOOR_BYTES` (4 GiB) disk floor.
    pub fn effective_limits(&self, available_disk: Option<u64>) -> BlindChunkEffectiveLimits {
        let eff_total = match available_disk {
            Some(avail) => self
                .max_total_bytes
                .min(avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES)),
            None => self.max_total_bytes,
        };
        if eff_total == 0 {
            return BlindChunkEffectiveLimits {
                total_bytes: 0,
                per_source_bytes: 0,
                per_subnet_bytes: 0,
                relay_aggregate_bytes: 0,
            };
        }
        let eff_per_source = self.per_source_bytes.min(eff_total);
        let quarter_total = eff_total / 4;
        let eff_relay = eff_per_source.max(quarter_total).min(eff_total);
        let eff_subnet = eff_per_source
            .saturating_mul(2)
            .min(eff_relay)
            .min(eff_total);
        BlindChunkEffectiveLimits {
            total_bytes: eff_total,
            per_source_bytes: eff_per_source,
            per_subnet_bytes: eff_subnet,
            relay_aggregate_bytes: eff_relay,
        }
    }
}

/// Complete custodian hosting policy combining dual physical pools and admission mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindCustodianPolicy {
    pub enabled: bool,
    pub message_quota: DropQuotaPolicy,
    pub file_chunk_quota: BlindChunkQuotaPolicy,
    pub access_policy: BlindCustodianAccessPolicy,
}

impl Default for BlindCustodianPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            message_quota: DropQuotaPolicy::default(),
            file_chunk_quota: BlindChunkQuotaPolicy::default(),
            access_policy: BlindCustodianAccessPolicy::Public,
        }
    }
}

/// Live storage and mode summary across both physical blind custodian pools.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlindCustodianStats {
    pub mode: BlindDropCustodianMode,
    pub access_policy: BlindCustodianAccessPolicy,
    pub message_pool_bytes: u64,
    pub message_pool_count: usize,
    pub file_chunk_pool_bytes: u64,
    pub file_chunk_pool_count: usize,
    pub active_access_token_count: usize,
}

fn is_valid_blind_text(s: &str, max_bytes: usize) -> bool {
    !s.is_empty() && s.len() <= max_bytes && !s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

/// Secret credential pair `(token_id, token_secret)` for a whitelist Access Token.
#[derive(Clone, Eq, PartialEq)]
pub struct BlindAccessTokenPair {
    pub token_id: [u8; 16],
    pub token_secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for BlindAccessTokenPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindAccessTokenPair")
            .field(
                "token_id",
                &format!(
                    "{:02x}{:02x}{:02x}{:02x}..",
                    self.token_id[0], self.token_id[1], self.token_id[2], self.token_id[3]
                ),
            )
            .field("token_secret", &"[REDACTED]")
            .finish()
    }
}

impl WireValue for BlindAccessTokenPair {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.token_id);
        encoder.bytes(self.token_secret.as_slice());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            token_id: decoder.fixed_bytes()?,
            token_secret: Zeroizing::new(decoder.fixed_bytes()?),
        })
    }
}

/// Configuration for one dedicated blind custodian node (portable as `blind://v1/...`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DedicatedBlindNodeConfig {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub token: Option<BlindAccessTokenPair>,
    pub label: Option<String>,
}

impl DedicatedBlindNodeConfig {
    /// Encodes this dedicated blind node config as a canonical `blind://v1/<base64url-no-pad>` URI.
    pub fn to_connection_uri(&self) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(self.to_canonical_bytes());
        format!("{BLIND_CONNECTION_URI_PREFIX}{encoded}")
    }

    /// Parses and strictly validates a `blind://v1/<base64url-no-pad>` connection URI.
    pub fn from_connection_uri(uri: &str) -> Result<Self, DecodeError> {
        let trimmed = uri.trim();
        if trimmed.len() > MAX_BLIND_CONNECTION_URI_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        let payload = trimmed
            .strip_prefix(BLIND_CONNECTION_URI_PREFIX)
            .ok_or(DecodeError::InvalidValue)?;
        if payload.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&raw)
    }
}

impl WireValue for DedicatedBlindNodeConfig {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
        encoder.option(self.token.as_ref());
        match &self.label {
            None => encoder.null(),
            Some(label) => encoder.text(label),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        if endpoint.as_bytes() == &[0u8; 32] {
            return Err(DecodeError::InvalidValue);
        }
        let n_addrs = decoder.bounded_array_len_max(MAX_DEDICATED_NODE_ADDRS)?;
        let mut addrs = Vec::with_capacity(n_addrs);
        for _ in 0..n_addrs {
            let addr = decoder.text(MAX_DEDICATED_NODE_ADDR_BYTES)?;
            if !is_valid_blind_text(&addr, MAX_DEDICATED_NODE_ADDR_BYTES) {
                return Err(DecodeError::InvalidValue);
            }
            addrs.push(addr);
        }
        let token = decoder.option::<BlindAccessTokenPair>()?;
        let label = decoder.optional_text(MAX_DEDICATED_NODE_LABEL_BYTES)?;
        if let Some(ref lbl) = label
            && !is_valid_blind_text(lbl, MAX_DEDICATED_NODE_LABEL_BYTES)
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            endpoint,
            addrs,
            token,
            label,
        })
    }
}

/// Client-side routing and automatic blind file push policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindClientRoutingPolicy {
    pub dedicated_nodes: Vec<DedicatedBlindNodeConfig>,
    pub dedicated_only: bool,
    pub auto_blind_file_max_mb: u32,
}

impl Default for BlindClientRoutingPolicy {
    fn default() -> Self {
        Self {
            dedicated_nodes: Vec::new(),
            dedicated_only: false,
            auto_blind_file_max_mb: DEFAULT_AUTO_BLIND_FILE_MAX_MB,
        }
    }
}

/// Space-agnostic custodian stored metadata for one opaque blind envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropStoredMeta {
    pub bucket: DropBucketId,
    pub seq: NonZeroU64,
    pub pin_id: RecordId,
    pub chunk_id: BlobChunkId,
    pub byte_len: u64,
}

impl WireValue for DropStoredMeta {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.bucket.encode(encoder);
        encoder.unsigned(self.seq.get());
        self.pin_id.encode(encoder);
        self.chunk_id.encode(encoder);
        encoder.unsigned(self.byte_len);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            bucket: DropBucketId::decode(decoder)?,
            seq: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
            pin_id: RecordId::decode(decoder)?,
            chunk_id: BlobChunkId::decode(decoder)?,
            byte_len: decoder.unsigned()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropPendingEntry {
    pub item_id: RecordId,
    pub bucket: DropBucketId,
    pub envelope: DropEnvelopeV1,
}

impl WireValue for DropPendingEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.item_id.encode(encoder);
        self.bucket.encode(encoder);
        self.envelope.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            item_id: RecordId::decode(decoder)?,
            bucket: DropBucketId::decode(decoder)?,
            envelope: DropEnvelopeV1::decode(decoder)?,
        })
    }
}

/// Active verified custodian coverage entry (`remaining_ttl_ms > 0` and verified signature by construction).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodianCoverage {
    pub custodian: EndpointId,
    pub ack: VerifiedDurableAck,
    /// Sender-side monotonic clock anchor (`boot_epoch`, `monotonic_ms`).
    /// FAIL-CLOSED on sender crash/reboot: a boot_epoch mismatch yields `None` on reanchor so the
    /// sender never assumes a custodian's window survived an unknown power-off duration.
    pub anchor_boot_epoch: NonZeroU64,
    pub anchor_mono_ms: u64,
    pub remaining_ttl_ms: NonZeroU64,
}

impl CustodianCoverage {
    pub fn remaining_at_sender(&self, current_boot_epoch: NonZeroU64, current_mono_ms: u64) -> u64 {
        if current_boot_epoch != self.anchor_boot_epoch {
            return 0;
        }
        if current_mono_ms <= self.anchor_mono_ms {
            return self.remaining_ttl_ms.get();
        }
        self.remaining_ttl_ms
            .get()
            .saturating_sub(current_mono_ms - self.anchor_mono_ms)
    }

    pub fn is_active(&self, current_boot_epoch: NonZeroU64, current_mono_ms: u64) -> bool {
        self.remaining_at_sender(current_boot_epoch, current_mono_ms) > 0
    }

    /// Reanchors this coverage to `(current_boot_epoch, current_mono_ms)`, returning `None` if expired.
    pub fn reanchor_sender(
        &self,
        current_boot_epoch: NonZeroU64,
        current_mono_ms: u64,
    ) -> Option<Self> {
        let remaining =
            NonZeroU64::new(self.remaining_at_sender(current_boot_epoch, current_mono_ms))?;
        Some(Self {
            custodian: self.custodian,
            ack: self.ack.clone(),
            anchor_boot_epoch: current_boot_epoch,
            anchor_mono_ms: current_mono_ms,
            remaining_ttl_ms: remaining,
        })
    }
}

impl WireValue for CustodianCoverage {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.custodian.encode(encoder);
        self.ack.encode(encoder);
        encoder.unsigned(self.anchor_boot_epoch.get());
        encoder.unsigned(self.anchor_mono_ms);
        encoder.unsigned(self.remaining_ttl_ms.get());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            custodian: EndpointId::decode(decoder)?,
            ack: VerifiedDurableAck::decode(decoder)?,
            anchor_boot_epoch: NonZeroU64::new(decoder.unsigned()?)
                .ok_or(DecodeError::InvalidValue)?,
            anchor_mono_ms: decoder.unsigned()?,
            remaining_ttl_ms: NonZeroU64::new(decoder.unsigned()?)
                .ok_or(DecodeError::InvalidValue)?,
        })
    }
}

fn encode_coverage_map(encoder: &mut Encoder, map: &BTreeMap<EndpointId, CustodianCoverage>) {
    encoder.array(map.len() as u64);
    for cov in map.values() {
        cov.encode(encoder);
    }
}

fn decode_coverage_map(
    decoder: &mut Decoder<'_>,
) -> Result<BTreeMap<EndpointId, CustodianCoverage>, DecodeError> {
    let n = decoder.bounded_array_len_max(64)?;
    let mut map = BTreeMap::new();
    let mut prev: Option<EndpointId> = None;
    for _ in 0..n {
        let cov = CustodianCoverage::decode(decoder)?;
        if prev.is_some_and(|p| cov.custodian <= p) {
            return Err(DecodeError::NonCanonical);
        }
        prev = Some(cov.custodian);
        map.insert(cov.custodian, cov);
    }
    Ok(map)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfflineDeliveryState {
    Pending {
        partial_coverages: BTreeMap<EndpointId, CustodianCoverage>,
    },
    CustodianCovered {
        coverages: BTreeMap<EndpointId, CustodianCoverage>,
    },
    DeliveryWindowExpired {
        partial_coverages: BTreeMap<EndpointId, CustodianCoverage>,
    },
    RecipientDelivered,
}

impl WireValue for OfflineDeliveryState {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Pending { partial_coverages } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encode_coverage_map(encoder, partial_coverages);
            }
            Self::CustodianCovered { coverages } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encode_coverage_map(encoder, coverages);
            }
            Self::DeliveryWindowExpired { partial_coverages } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encode_coverage_map(encoder, partial_coverages);
            }
            Self::RecipientDelivered => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Pending {
                partial_coverages: decode_coverage_map(decoder)?,
            }),
            (1, 3) => Ok(Self::CustodianCovered {
                coverages: decode_coverage_map(decoder)?,
            }),
            (2, 3) => Ok(Self::DeliveryWindowExpired {
                partial_coverages: decode_coverage_map(decoder)?,
            }),
            (3, 2) => Ok(Self::RecipientDelivered),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineDeliveryObligation {
    pub obligation_id: RecordId,
    pub domain: AccessDomainId,
    pub parent_domain: AccessDomainId,
    pub bucket: DropBucketId,
    /// Optional target object for AOI scope membership verification during `Sync`.
    pub object: Option<ObjectId>,
    pub expected_recipients: BTreeSet<UserId>,
    pub delivered_recipients: BTreeSet<UserId>,
    pub required_custodians: NonZeroU8,
    pub state: OfflineDeliveryState,
}

impl OfflineDeliveryObligation {
    pub(super) fn object_in_scope(&self, shared_objects: &ObjectScope) -> bool {
        match (self.object, shared_objects) {
            (_, ObjectScope::All) => true,
            (Some(obj), ObjectScope::Subset(set)) => set.contains(&obj),
            (None, ObjectScope::Subset(_)) => false,
        }
    }

    pub(super) fn active_coverages_reanchored(
        &self,
        boot_epoch: NonZeroU64,
        now_mono: u64,
    ) -> BTreeMap<EndpointId, CustodianCoverage> {
        let src = match &self.state {
            OfflineDeliveryState::Pending { partial_coverages }
            | OfflineDeliveryState::DeliveryWindowExpired { partial_coverages } => {
                partial_coverages
            }
            OfflineDeliveryState::CustodianCovered { coverages } => coverages,
            OfflineDeliveryState::RecipientDelivered => return BTreeMap::new(),
        };
        src.values()
            .filter_map(|cov| cov.reanchor_sender(boot_epoch, now_mono))
            .map(|cov| (cov.custodian, cov))
            .collect()
    }
}

impl WireValue for OfflineDeliveryObligation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        SchemaVersion.encode(encoder);
        self.obligation_id.encode(encoder);
        self.domain.encode(encoder);
        self.parent_domain.encode(encoder);
        self.bucket.encode(encoder);
        encoder.option(self.object.as_ref());
        encoder.array(self.expected_recipients.len() as u64);
        for u in &self.expected_recipients {
            u.encode(encoder);
        }
        encoder.array(self.delivered_recipients.len() as u64);
        for u in &self.delivered_recipients {
            u.encode(encoder);
        }
        encoder.unsigned(u64::from(self.required_custodians.get()));
        self.state.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        SchemaVersion::decode(decoder)?;
        let obligation_id = RecordId::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let bucket = DropBucketId::decode(decoder)?;
        let object = decoder.option()?;
        let ne = decoder.bounded_array_len_max(1024)?;
        if ne == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut expected_recipients = BTreeSet::new();
        for _ in 0..ne {
            expected_recipients.insert(UserId::decode(decoder)?);
        }
        let nd = decoder.bounded_array_len_max(1024)?;
        let mut delivered_recipients = BTreeSet::new();
        for _ in 0..nd {
            delivered_recipients.insert(UserId::decode(decoder)?);
        }
        if !delivered_recipients.is_subset(&expected_recipients) {
            return Err(DecodeError::InvalidValue);
        }
        let raw_k = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let required_custodians = NonZeroU8::new(raw_k).ok_or(DecodeError::InvalidValue)?;
        let state = OfflineDeliveryState::decode(decoder)?;
        let all_delivered = expected_recipients.is_subset(&delivered_recipients);
        match &state {
            OfflineDeliveryState::RecipientDelivered if !all_delivered => {
                return Err(DecodeError::InvalidValue);
            }
            OfflineDeliveryState::Pending { .. }
            | OfflineDeliveryState::CustodianCovered { .. }
            | OfflineDeliveryState::DeliveryWindowExpired { .. }
                if all_delivered =>
            {
                return Err(DecodeError::InvalidValue);
            }
            OfflineDeliveryState::CustodianCovered { coverages }
                if coverages.len() < usize::from(required_custodians.get()) =>
            {
                return Err(DecodeError::InvalidValue);
            }
            OfflineDeliveryState::Pending { partial_coverages }
            | OfflineDeliveryState::DeliveryWindowExpired { partial_coverages }
                if partial_coverages.len() >= usize::from(required_custodians.get()) =>
            {
                return Err(DecodeError::InvalidValue);
            }
            _ => {}
        }
        Ok(Self {
            obligation_id,
            domain,
            parent_domain,
            bucket,
            object,
            expected_recipients,
            delivered_recipients,
            required_custodians,
            state,
        })
    }
}
