use std::collections::BTreeSet;
use std::fmt;

use node_substrate::{
    AccessDomainId, CeremonySecret, DecodeError, Decoder, Ed25519PublicKey, Encoder, EndpointId,
    InvitationId, PhaseSecret, RecordId, SigningKeyPair, SymmetricKey, UserId, WireValue,
    domain_separated_hash,
};
use zeroize::Zeroizing;

use super::{
    PURPOSE_BLIND_DOMAIN_AEAD, PURPOSE_BLIND_DOMAIN_READ, PURPOSE_BLIND_DOMAIN_WRITE,
    PURPOSE_BLIND_INVITE_CLAIM_AEAD, PURPOSE_BLIND_INVITE_CLAIM_WRITE, PURPOSE_BLIND_MAILBOX_ID,
    PURPOSE_BLIND_POW, PURPOSE_BLIND_USER_AEAD, PURPOSE_BLIND_USER_READ, PURPOSE_BLIND_USER_WRITE,
    PURPOSE_DROP_HRW, PURPOSE_DROP_PIN_ID,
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

/// Self-certifying mailbox identifier:
/// `BLAKE3("spacekernel/blind-mailbox/v1" || write_vk || read_vk)`.
pub fn derive_blind_mailbox_id(
    write_vk: Ed25519PublicKey,
    read_vk: Ed25519PublicKey,
) -> DropBucketId {
    DropBucketId::from_bytes(domain_separated_hash(
        PURPOSE_BLIND_MAILBOX_ID,
        &[write_vk.as_bytes(), read_vk.as_bytes()],
    ))
}

/// Cryptographic capability bundle for one self-certifying `BlindDrop` mailbox.
/// Supports full read+write capabilities (Space members) as well as asymmetric split capabilities
/// (write-only invitee depositing to a claim mailbox; read-only inviter subscribing to claims).
#[derive(Clone)]
pub struct BlindMailboxKeys {
    pub mailbox_id: DropBucketId,
    pub write_vk: Ed25519PublicKey,
    pub read_vk: Ed25519PublicKey,
    pub write_sk: Option<SigningKeyPair>,
    pub read_sk: Option<SigningKeyPair>,
    pub mailbox_secret: SymmetricKey,
}

impl fmt::Debug for BlindMailboxKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindMailboxKeys")
            .field("mailbox_id", &self.mailbox_id)
            .field("write_vk", &self.write_vk)
            .field("read_vk", &self.read_vk)
            .field("has_write_sk", &self.write_sk.is_some())
            .field("has_read_sk", &self.read_sk.is_some())
            .finish()
    }
}

impl BlindMailboxKeys {
    pub fn from_seeds(write_seed: [u8; 32], read_seed: [u8; 32], secret: [u8; 32]) -> Self {
        let write_kp = SigningKeyPair::from_seed(write_seed);
        let read_kp = SigningKeyPair::from_seed(read_seed);
        let write_vk = write_kp.verifying_key();
        let read_vk = read_kp.verifying_key();
        let mailbox_id = derive_blind_mailbox_id(write_vk, read_vk);
        Self {
            mailbox_id,
            write_vk,
            read_vk,
            write_sk: Some(write_kp),
            read_sk: Some(read_kp),
            mailbox_secret: SymmetricKey::from_bytes(secret),
        }
    }

    pub fn write_only(write_seed: [u8; 32], read_vk: Ed25519PublicKey, secret: [u8; 32]) -> Self {
        let write_kp = SigningKeyPair::from_seed(write_seed);
        let write_vk = write_kp.verifying_key();
        let mailbox_id = derive_blind_mailbox_id(write_vk, read_vk);
        Self {
            mailbox_id,
            write_vk,
            read_vk,
            write_sk: Some(write_kp),
            read_sk: None,
            mailbox_secret: SymmetricKey::from_bytes(secret),
        }
    }

    pub fn read_only(write_vk: Ed25519PublicKey, read_seed: [u8; 32], secret: [u8; 32]) -> Self {
        let read_kp = SigningKeyPair::from_seed(read_seed);
        let read_vk = read_kp.verifying_key();
        let mailbox_id = derive_blind_mailbox_id(write_vk, read_vk);
        Self {
            mailbox_id,
            write_vk,
            read_vk,
            write_sk: None,
            read_sk: Some(read_kp),
            mailbox_secret: SymmetricKey::from_bytes(secret),
        }
    }
}

/// Derives the self-certifying domain offline sync mailbox from `(domain, phase_secret)`.
/// Any membership removal + phase rotation immediately changes `(write_vk, read_vk, mailbox_id,
/// mailbox_secret)` with zero custodian membership tables.
pub fn derive_domain_blind_mailbox(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> BlindMailboxKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_DOMAIN_WRITE,
        &[domain.as_bytes(), phase_secret.expose_secret()],
    ));
    let read_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_DOMAIN_READ,
        &[domain.as_bytes(), phase_secret.expose_secret()],
    ));
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_DOMAIN_AEAD,
        &[domain.as_bytes(), phase_secret.expose_secret()],
    ));
    BlindMailboxKeys::from_seeds(*write_seed, *read_seed, *aead_key)
}

/// Convenience returning only the self-certifying domain mailbox ID.
pub fn derive_domain_drop_bucket(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> DropBucketId {
    derive_domain_blind_mailbox(domain, phase_secret).mailbox_id
}

/// Derives the self-certifying targeted user inbox mailbox from
/// `(parent_domain, parent_phase_secret, recipient)`.
/// Inner `DropUserEnvelopeV1` payloads remain HPKE-sealed strictly to `recipient`'s active devices.
pub fn derive_user_blind_mailbox(
    parent_domain: AccessDomainId,
    parent_phase_secret: &PhaseSecret,
    recipient: UserId,
) -> BlindMailboxKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_USER_WRITE,
        &[
            parent_domain.as_bytes(),
            parent_phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let read_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_USER_READ,
        &[
            parent_domain.as_bytes(),
            parent_phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_USER_AEAD,
        &[
            parent_domain.as_bytes(),
            parent_phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    BlindMailboxKeys::from_seeds(*write_seed, *read_seed, *aead_key)
}

/// Convenience returning only the self-certifying user inbox mailbox ID.
pub fn derive_user_drop_bucket(
    parent_domain: AccessDomainId,
    parent_phase_secret: &PhaseSecret,
    recipient: UserId,
) -> DropBucketId {
    derive_user_blind_mailbox(parent_domain, parent_phase_secret, recipient).mailbox_id
}

/// Derives the write-only claim mailbox capability for an invitee holding `(grant_id, secret,
/// claim_read_vk)`. Invitees can deposit claims but CANNOT read other invitees' claims.
pub fn derive_invite_claim_mailbox_writer(
    grant_id: InvitationId,
    secret: &CeremonySecret,
    claim_read_vk: Ed25519PublicKey,
) -> BlindMailboxKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_INVITE_CLAIM_WRITE,
        &[grant_id.as_bytes(), secret.expose_secret()],
    ));
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_INVITE_CLAIM_AEAD,
        &[
            grant_id.as_bytes(),
            secret.expose_secret(),
            claim_read_vk.as_bytes(),
        ],
    ));
    BlindMailboxKeys::write_only(*write_seed, claim_read_vk, *aead_key)
}

/// Derives the read-only claim mailbox capability for the inviter holding `(grant_id, secret,
/// claim_read_seed)`.
pub fn derive_invite_claim_mailbox_reader(
    grant_id: InvitationId,
    secret: &CeremonySecret,
    claim_read_seed: [u8; 32],
) -> BlindMailboxKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_INVITE_CLAIM_WRITE,
        &[grant_id.as_bytes(), secret.expose_secret()],
    ));
    let write_vk = SigningKeyPair::from_seed(*write_seed).verifying_key();
    let read_kp = SigningKeyPair::from_seed(claim_read_seed);
    let read_vk = read_kp.verifying_key();
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_INVITE_CLAIM_AEAD,
        &[
            grant_id.as_bytes(),
            secret.expose_secret(),
            read_vk.as_bytes(),
        ],
    ));
    BlindMailboxKeys::read_only(write_vk, claim_read_seed, *aead_key)
}

/// Derives a mailbox-scoped `RetentionPin` ID so distinct mailboxes never collide or truncate pins.
pub(super) fn derive_drop_pin_id(mailbox_id: DropBucketId, envelope_bytes: &[u8]) -> RecordId {
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_DROP_PIN_ID,
        &[mailbox_id.as_bytes(), envelope_bytes],
    ))
}

/// Computes the BLAKE3 hash used for first-write anti-spam PoW on empty mailboxes.
pub fn compute_blind_pow_hash(
    mailbox_id: DropBucketId,
    write_vk: Ed25519PublicKey,
    pow_nonce: u64,
) -> [u8; 32] {
    let nonce_be = pow_nonce.to_be_bytes();
    domain_separated_hash(
        PURPOSE_BLIND_POW,
        &[mailbox_id.as_bytes(), write_vk.as_bytes(), &nonce_be],
    )
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for &byte in hash {
        if byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }
    total
}

/// Verifies that `compute_blind_pow_hash(mailbox_id, write_vk, pow_nonce)` has at least `min_bits`
/// leading zero bits.
pub fn verify_first_write_pow(
    mailbox_id: DropBucketId,
    write_vk: Ed25519PublicKey,
    pow_nonce: u64,
    min_bits: u8,
) -> bool {
    if min_bits == 0 {
        return true;
    }
    let hash = compute_blind_pow_hash(mailbox_id, write_vk, pow_nonce);
    leading_zero_bits(&hash) >= u32::from(min_bits)
}

/// Solves a deterministic first-write BLAKE3 PoW nonce with at least `min_bits` leading zero bits.
pub fn solve_first_write_pow(
    mailbox_id: DropBucketId,
    write_vk: Ed25519PublicKey,
    min_bits: u8,
) -> u64 {
    if min_bits == 0 {
        return 0;
    }
    let clamped = min_bits.min(super::MAX_BLIND_POW_DIFFICULTY_BITS);
    let mut nonce = 0u64;
    loop {
        if verify_first_write_pow(mailbox_id, write_vk, nonce, clamped) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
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

/// Unified BlindDrop HRW custodian selection:
/// Guarantees at least ONE stable anchor from `stable_anchors` whenever available (excluding
/// `self_endpoint`), then fills remaining slots up to `k` from all remaining stable anchors and
/// volunteer peers ranked by `(is_in_audience ASC, -storage_class ASC, hrw_hash ASC)`.
pub fn select_blind_drop_custodians(
    mailbox_id: DropBucketId,
    self_endpoint: EndpointId,
    stable_anchors: &[EndpointId],
    volunteer_peers: &[DropCandidate],
    k: usize,
) -> Vec<DropCandidate> {
    if k == 0 {
        return Vec::new();
    }
    let anchor_candidates: Vec<DropCandidate> = stable_anchors
        .iter()
        .copied()
        .filter(|&ep| ep != self_endpoint)
        .map(|endpoint| DropCandidate {
            endpoint,
            storage_class: StorageClass::AlwaysOn,
            is_in_audience: false,
        })
        .collect();
    let mut out = Vec::with_capacity(k);
    let mut seen = BTreeSet::new();

    // Slot 0: guarantee at least one stable anchor when configured.
    if let Some(primary_anchor) =
        select_drop_custodians(mailbox_id, self_endpoint, &anchor_candidates, 1)
            .into_iter()
            .next()
    {
        seen.insert(primary_anchor.endpoint);
        out.push(primary_anchor);
    }

    if out.len() >= k {
        return out;
    }

    let mut combined = Vec::with_capacity(anchor_candidates.len() + volunteer_peers.len());
    combined.extend(anchor_candidates);
    combined.extend(volunteer_peers.iter().copied());
    for cand in select_drop_custodians(mailbox_id, self_endpoint, &combined, combined.len()) {
        if seen.insert(cand.endpoint) {
            out.push(cand);
            if out.len() >= k {
                break;
            }
        }
    }
    out
}
