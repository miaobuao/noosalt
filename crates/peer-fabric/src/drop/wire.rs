use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU64};

use node_substrate::{
    AccessDomainId, BlobChunkId, DecodeError, Decoder, Ed25519PublicKey, Ed25519Signature, Encoder,
    EndpointId, ObjectId, RecordId, SchemaVersion, UserId, WireValue, verify_ed25519,
};

use super::{
    BlindCipherEnvelopeV1, BlindMailboxKeys, DEFAULT_BLIND_CACHE_MAX_BYTES,
    DEFAULT_BLIND_MAILBOX_MAX_BYTES, DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    DEFAULT_DROP_DISK_FLOOR_BYTES, DropBucketId, DropEnvelopeV1, MAX_DROP_ENVELOPE_BYTES,
    PURPOSE_BLIND_SUB_AUTH, derive_blind_mailbox_id,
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
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Request sent on Stream #0 immediately after `ConnectionPreambleV1::BlindDrop(Put)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindDropPutReq {
    pub envelope: Box<BlindCipherEnvelopeV1>,
    pub ttl_ms: DropTtlMs,
}

impl WireValue for BlindDropPutReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.envelope.encode(encoder);
        self.ttl_ms.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            envelope: Box::new(BlindCipherEnvelopeV1::decode(decoder)?),
            ttl_ms: DropTtlMs::decode(decoder)?,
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

/// Self-certifying read capability proof for one mailbox on `BlindDrop::Subscribe`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindMailboxSubAuth {
    pub mailbox_id: DropBucketId,
    pub write_vk: Ed25519PublicKey,
    pub read_vk: Ed25519PublicKey,
    pub cursor: DropCursorState,
    pub read_sig: Ed25519Signature,
}

impl BlindMailboxSubAuth {
    fn signable_bytes(
        nonce: [u8; 32],
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        enc.bytes(&nonce);
        mailbox_id.encode(&mut enc);
        write_vk.encode(&mut enc);
        read_vk.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(keys: &BlindMailboxKeys, nonce: [u8; 32], cursor: DropCursorState) -> Option<Self> {
        let read_sk = keys.read_sk.as_ref()?;
        let msg = Self::signable_bytes(nonce, keys.mailbox_id, keys.write_vk, keys.read_vk);
        let read_sig = read_sk.sign(PURPOSE_BLIND_SUB_AUTH, &msg);
        Some(Self {
            mailbox_id: keys.mailbox_id,
            write_vk: keys.write_vk,
            read_vk: keys.read_vk,
            cursor,
            read_sig,
        })
    }

    pub fn verify(&self, nonce: [u8; 32]) -> bool {
        if derive_blind_mailbox_id(self.write_vk, self.read_vk) != self.mailbox_id {
            return false;
        }
        let msg = Self::signable_bytes(nonce, self.mailbox_id, self.write_vk, self.read_vk);
        verify_ed25519(&self.read_vk, PURPOSE_BLIND_SUB_AUTH, &msg, &self.read_sig).is_ok()
    }
}

impl WireValue for BlindMailboxSubAuth {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        self.mailbox_id.encode(encoder);
        self.write_vk.encode(encoder);
        self.read_vk.encode(encoder);
        self.cursor.encode(encoder);
        self.read_sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        Ok(Self {
            mailbox_id: DropBucketId::decode(decoder)?,
            write_vk: Ed25519PublicKey::decode(decoder)?,
            read_vk: Ed25519PublicKey::decode(decoder)?,
            cursor: DropCursorState::decode(decoder)?,
            read_sig: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Client subscription request sent in response to [`BlindDropSubChallenge`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindDropSubReq {
    pub subscriptions: Vec<BlindMailboxSubAuth>,
}

impl WireValue for BlindDropSubReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.subscriptions.len() as u64);
        for sub in &self.subscriptions {
            sub.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let n = decoder.bounded_array_len_max(crate::wire::MAX_DROP_BUCKETS_PER_STREAM)?;
        if n == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut subscriptions = Vec::with_capacity(n);
        for _ in 0..n {
            subscriptions.push(BlindMailboxSubAuth::decode(decoder)?);
        }
        Ok(Self { subscriptions })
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
}

impl WireValue for DropSubscribeCursor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.bucket.encode(encoder);
        self.cursor.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            bucket: DropBucketId::decode(decoder)?,
            cursor: DropCursorState::decode(decoder)?,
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
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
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
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

// ==================== Durable Custodian, Cursor, PendingDep & OfflineObligation State ====================

/// Explicit custodian quota & eviction policy for `BlindDrop`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropQuotaPolicy {
    /// Volunteer / public blind anchor policy:
    /// - Global LRU cache bounded by `max_total_bytes` (and 1/4 disk headroom above 4 GiB floor).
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

    /// Computes effective `(total_limit, per_mailbox_limit)` bounded by elastic headroom above
    /// `DEFAULT_DROP_DISK_FLOOR_BYTES` (4 GiB) whenever real disk free space is observable.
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
                let elastic_total = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES) / 4;
                let eff_total = max_total_bytes.min(elastic_total);
                (eff_total, max_per_mailbox_bytes.min(eff_total))
            }
            None => (max_total_bytes, max_per_mailbox_bytes.min(max_total_bytes)),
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
