use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU64};

use node_substrate::{
    AccessDomainId, BlobChunkId, DecodeError, Decoder, DeviceRef, Encoder, EndpointId, ObjectId,
    RecordId, SchemaVersion, UserId, WireValue,
};

use super::{DEFAULT_DROP_DISK_FLOOR_BYTES, DropBucketId, DropEnvelopeV1, MAX_DROP_ENVELOPE_BYTES};
use crate::wire::{ObjectScope, VerifiedDurableAck};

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
        envelope: Box<DropEnvelopeV1>,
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
                envelope: Box::new(DropEnvelopeV1::decode(decoder)?),
            }),
            (2, 2) => Ok(Self::Unauthorized),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

// ==================== Durable Custodian, Cursor, PendingDep & OfflineObligation State ====================

/// Explicit custodian quota policy (replaces fragile sentinel equality check on `DEFAULT_DROP_DISK_FLOOR_BYTES`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DropQuotaPolicy {
    /// Elastic default: 4 GiB disk floor, 1/4 headroom total, 1/4 of that per uploader.
    #[default]
    ElasticDefault,
    /// Explicit upper bounds (still bounded by elastic headroom when real disk free space is observable).
    Explicit {
        max_total_bytes: u64,
        max_per_uploader_bytes: u64,
        max_envelope_bytes: usize,
    },
}

impl DropQuotaPolicy {
    pub const fn max_envelope_bytes(&self) -> usize {
        match self {
            Self::ElasticDefault => MAX_DROP_ENVELOPE_BYTES,
            Self::Explicit {
                max_envelope_bytes, ..
            } => *max_envelope_bytes,
        }
    }

    /// Computes effective `(total_limit, per_uploader_limit)` under elastic quota policy:
    /// when real free disk space is observable (`Some(avail)`), reserves `DEFAULT_DROP_DISK_FLOOR_BYTES`
    /// (4 GiB) as a hard floor and allows elastic custody up to `1/4` of headroom above that floor.
    pub fn effective_limits(&self, available_disk: Option<u64>) -> (u64, u64) {
        match *self {
            Self::ElasticDefault => match available_disk {
                Some(avail) => {
                    let elastic_total = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES) / 4;
                    let elastic_uploader = (elastic_total / 4).min(elastic_total);
                    (elastic_total, elastic_uploader)
                }
                None => (
                    DEFAULT_DROP_DISK_FLOOR_BYTES,
                    DEFAULT_DROP_DISK_FLOOR_BYTES / 4,
                ),
            },
            Self::Explicit {
                max_total_bytes,
                max_per_uploader_bytes,
                ..
            } => match available_disk {
                Some(avail) => {
                    let elastic_total = avail.saturating_sub(DEFAULT_DROP_DISK_FLOOR_BYTES) / 4;
                    (
                        max_total_bytes.min(elastic_total),
                        max_per_uploader_bytes.min(elastic_total),
                    )
                }
                None => (max_total_bytes, max_per_uploader_bytes),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropStoredMeta {
    pub bucket: DropBucketId,
    pub seq: NonZeroU64,
    pub pin_id: RecordId,
    pub chunk_id: BlobChunkId,
    pub parent_domain: AccessDomainId,
    pub uploader: DeviceRef,
    pub byte_len: u64,
}

impl WireValue for DropStoredMeta {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.bucket.encode(encoder);
        encoder.unsigned(self.seq.get());
        self.pin_id.encode(encoder);
        self.chunk_id.encode(encoder);
        self.parent_domain.encode(encoder);
        self.uploader.encode(encoder);
        encoder.unsigned(self.byte_len);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            bucket: DropBucketId::decode(decoder)?,
            seq: NonZeroU64::new(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)?,
            pin_id: RecordId::decode(decoder)?,
            chunk_id: BlobChunkId::decode(decoder)?,
            parent_domain: AccessDomainId::decode(decoder)?,
            uploader: DeviceRef::decode(decoder)?,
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
            // Fail-closed across sender reboot: power-off duration is unknown, so require renewal!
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

/// Phase-carrying offline delivery state:
/// - Unique custodians keyed by `EndpointId` (eliminates duplicate-custodian quorum inflation).
/// - Partial coverages are preserved in `Pending` and `DeliveryWindowExpired` for `k >= 2` quorum accumulation.
/// - `RecipientDelivered` holds no duplicate recipient set (`OfflineDeliveryObligation::delivered_recipients` is the single source of truth).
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
            // Domain-wide obligation without a specific object cannot be discharged by a partial AOI!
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
