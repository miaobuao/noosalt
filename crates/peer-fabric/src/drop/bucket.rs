use std::collections::BTreeSet;
use std::fmt;

use node_substrate::{
    AccessDomainId, DecodeError, Decoder, DomainControlId, Encoder, EndpointId, RecordId, UserId,
    WireValue, domain_separated_hash,
};

use super::{
    PURPOSE_DROP_DOMAIN_BUCKET, PURPOSE_DROP_HRW, PURPOSE_DROP_PIN_ID, PURPOSE_DROP_USER_BUCKET,
};
use crate::wire::StorageClass;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct DropBucketId([u8; 32]);

impl DropBucketId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for DropBucketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DropBucketId({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl WireValue for DropBucketId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Derives the blind domain offline delta bucket:
/// `BLAKE3("spacekernel/drop-domain/v1" || domain_id || phase_commitment)`.
pub fn derive_domain_drop_bucket(
    domain: AccessDomainId,
    phase_commitment: DomainControlId,
) -> DropBucketId {
    DropBucketId::from_bytes(domain_separated_hash(
        PURPOSE_DROP_DOMAIN_BUCKET,
        &[domain.as_bytes(), phase_commitment.as_bytes()],
    ))
}

/// Derives the targeted user onboarding/grant/approval bucket:
/// `BLAKE3("spacekernel/drop-user/v1" || parent_domain_id || recipient_user_id)`.
pub fn derive_user_drop_bucket(parent_domain: AccessDomainId, recipient: UserId) -> DropBucketId {
    DropBucketId::from_bytes(domain_separated_hash(
        PURPOSE_DROP_USER_BUCKET,
        &[parent_domain.as_bytes(), recipient.as_bytes()],
    ))
}

/// Derives `(parent_domain, bucket)`-scoped L2 `RetentionPin` ID so distinct spaces/buckets never
/// collide or truncate pins.
pub(super) fn derive_drop_pin_id(
    parent_domain: AccessDomainId,
    bucket: DropBucketId,
    envelope_bytes: &[u8],
) -> RecordId {
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_DROP_PIN_ID,
        &[parent_domain.as_bytes(), bucket.as_bytes(), envelope_bytes],
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropCandidate {
    pub endpoint: EndpointId,
    pub storage_class: StorageClass,
    pub is_in_audience: bool,
}

/// Deadlock-free HRW custodian selection:
/// Filters out `self_endpoint` and `StorageClass::Ephemeral`, then sorts ascending by
/// `(is_in_audience ASC, -storage_class ASC, hrw_hash ASC)` and selects up to `k` candidates.
pub fn select_drop_custodians(
    bucket: DropBucketId,
    self_endpoint: EndpointId,
    candidates: &[DropCandidate],
    k: usize,
) -> Vec<DropCandidate> {
    if k == 0 {
        return Vec::new();
    }
    type RankedCandidate = (
        (bool, std::cmp::Reverse<StorageClass>, [u8; 32]),
        DropCandidate,
    );
    let mut ranked: Vec<RankedCandidate> = candidates
        .iter()
        .copied()
        .filter(|c| c.endpoint != self_endpoint && c.storage_class != StorageClass::Ephemeral)
        .map(|c| {
            let hrw = domain_separated_hash(
                PURPOSE_DROP_HRW,
                &[bucket.as_bytes(), c.endpoint.as_bytes()],
            );
            (
                (c.is_in_audience, std::cmp::Reverse(c.storage_class), hrw),
                c,
            )
        })
        .collect();
    ranked.sort_by_key(|(key, _)| *key);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, cand) in ranked {
        if seen.insert(cand.endpoint) {
            out.push(cand);
            if out.len() == k {
                break;
            }
        }
    }
    out
}
