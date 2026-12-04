use std::fmt;

use node_substrate::{
    AccessDomainId, CeremonySecret, DecodeError, Decoder, Ed25519PublicKey, Encoder, EndpointId,
    InvitationId, PhaseSecret, RecordId, SchemaVersion, SigningKeyPair, SymmetricKey, UserId,
    WireValue, domain_separated_hash,
};
use zeroize::Zeroizing;

use super::{
    BlindMailboxSubAuth, DropCursorState, DropSubDeliveryMode, PURPOSE_BLIND_DOMAIN_AEAD,
    PURPOSE_BLIND_DOMAIN_READ, PURPOSE_BLIND_DOMAIN_WRITE, PURPOSE_BLIND_INVITE_CLAIM_AEAD,
    PURPOSE_BLIND_INVITE_CLAIM_WRITE, PURPOSE_BLIND_MAILBOX_ID, PURPOSE_BLIND_NOTIFY_AEAD,
    PURPOSE_BLIND_NOTIFY_READ, PURPOSE_BLIND_NOTIFY_WRITE, PURPOSE_BLIND_POW,
    PURPOSE_BLIND_USER_AEAD, PURPOSE_BLIND_USER_READ, PURPOSE_BLIND_USER_WRITE,
    PURPOSE_DROP_PIN_ID,
};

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

/// Derives the per-recipient isolated notification blind mailbox from
/// `(domain, phase_secret, recipient)`.
///
/// Cryptographically separated from both domain sync mailboxes and user HPKE inboxes:
/// - Distinct per-recipient `mailbox_id` prevents third-party observers from correlating co-members
///   of the same group.
/// - Narrow `mailbox_secret` (`notify_aead_key`) cannot decrypt Space history or forge writes.
pub fn derive_notify_blind_mailbox(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
    recipient: UserId,
) -> BlindMailboxKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_WRITE,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let read_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_READ,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_AEAD,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    BlindMailboxKeys::from_seeds(*write_seed, *read_seed, *aead_key)
}

/// Convenience returning only the self-certifying per-recipient notification mailbox ID.
pub fn derive_notify_drop_bucket(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
    recipient: UserId,
) -> DropBucketId {
    derive_notify_blind_mailbox(domain, phase_secret, recipient).mailbox_id
}

/// Opaque read-only blind mailbox watch capability for delegating subscription rights to an
/// external observer (such as a Blind Push Agent) or local custodian observer hook.
///
/// Type-system invariant:
/// - Contains ONLY `(mailbox_id, write_vk, read_vk, read_sk_seed)` validated such that
///   `SigningKeyPair::from_seed(read_sk_seed).verifying_key() == read_vk` and
///   `derive_blind_mailbox_id(write_vk, read_vk) == mailbox_id`.
/// - NEVER holds or exposes `mailbox_secret`, `write_sk`, or `phase_secret`.
#[derive(Clone, Eq, PartialEq)]
pub struct DelegatedMailboxWatch {
    mailbox_id: DropBucketId,
    write_vk: Ed25519PublicKey,
    read_vk: Ed25519PublicKey,
    read_sk_seed: Zeroizing<[u8; 32]>,
}

/// Canonical read-only delegation wire representation of [`DelegatedMailboxWatch`].
pub type DelegatedMailboxWatchWire = DelegatedMailboxWatch;

impl fmt::Debug for DelegatedMailboxWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegatedMailboxWatch")
            .field("mailbox_id", &self.mailbox_id)
            .field("write_vk", &self.write_vk)
            .field("read_vk", &self.read_vk)
            .field("read_sk_seed", &"[REDACTED]")
            .finish()
    }
}

impl DelegatedMailboxWatch {
    pub(crate) fn from_read_seed(write_vk: Ed25519PublicKey, read_sk_seed: [u8; 32]) -> Self {
        let read_sk_seed = Zeroizing::new(read_sk_seed);
        let read_vk = SigningKeyPair::from_seed(*read_sk_seed).verifying_key();
        let mailbox_id = derive_blind_mailbox_id(write_vk, read_vk);
        Self {
            mailbox_id,
            write_vk,
            read_vk,
            read_sk_seed,
        }
    }

    /// Validates `(mailbox_id, write_vk, read_sk_seed)` against `derive_blind_mailbox_id`,
    /// failing closed with [`DecodeError::InvalidValue`] if the triple is not self-certifying.
    pub fn try_from_parts(
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_sk_seed: [u8; 32],
    ) -> Result<Self, DecodeError> {
        let candidate = Self::from_read_seed(write_vk, read_sk_seed);
        if candidate.mailbox_id != mailbox_id {
            return Err(DecodeError::InvalidValue);
        }
        Ok(candidate)
    }

    pub const fn mailbox_id(&self) -> DropBucketId {
        self.mailbox_id
    }

    pub const fn write_vk(&self) -> Ed25519PublicKey {
        self.write_vk
    }

    pub const fn read_vk(&self) -> Ed25519PublicKey {
        self.read_vk
    }

    /// Re-verifies self-certifying mailbox binding (`read_sk_seed -> read_vk` and
    /// `derive_blind_mailbox_id(write_vk, read_vk) == mailbox_id`).
    pub fn verify_self_certifying(&self) -> bool {
        let derived_vk = SigningKeyPair::from_seed(*self.read_sk_seed).verifying_key();
        derived_vk == self.read_vk
            && derive_blind_mailbox_id(self.write_vk, self.read_vk) == self.mailbox_id
    }

    /// Signs a `BlindDrop::Subscribe` challenge binding `(custodian, challenge_nonce, mailbox_id,
    /// write_vk, read_vk, delivery_mode, start_at_tail)` using the encapsulated `read_sk`.
    pub fn sign_subscribe_challenge(
        &self,
        custodian: EndpointId,
        challenge_nonce: [u8; 32],
        cursor: DropCursorState,
        delivery_mode: DropSubDeliveryMode,
        start_at_tail: bool,
    ) -> BlindMailboxSubAuth {
        let read_sk = SigningKeyPair::from_seed(*self.read_sk_seed);
        BlindMailboxSubAuth::sign_with_read_key(
            self.mailbox_id,
            self.write_vk,
            self.read_vk,
            &read_sk,
            custodian,
            challenge_nonce,
            cursor,
            delivery_mode.clamped(),
            start_at_tail,
        )
    }
}

impl WireValue for DelegatedMailboxWatch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.mailbox_id.encode(encoder);
        self.write_vk.encode(encoder);
        encoder.bytes(self.read_sk_seed.as_slice());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let mailbox_id = DropBucketId::decode(decoder)?;
        let write_vk = Ed25519PublicKey::decode(decoder)?;
        let read_sk_seed = Zeroizing::new(decoder.fixed_bytes()?);
        Self::try_from_parts(mailbox_id, write_vk, *read_sk_seed)
    }
}

/// Derives the separated `(DelegatedMailboxWatch, notify_aead_key)` pair for `(domain, phase_secret,
/// recipient)`. `write_sk` is zeroized immediately after deriving `write_vk`, and `notify_aead_key`
/// is returned separately so it is never bundled into read-only observer delegations.
pub fn derive_domain_notify_watch(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
    recipient: UserId,
) -> (DelegatedMailboxWatch, SymmetricKey) {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_WRITE,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let read_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_READ,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let aead_key = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_NOTIFY_AEAD,
        &[
            domain.as_bytes(),
            phase_secret.expose_secret(),
            recipient.as_bytes(),
        ],
    ));
    let write_vk = SigningKeyPair::from_seed(*write_seed).verifying_key();
    let watch = DelegatedMailboxWatch::from_read_seed(write_vk, *read_seed);
    (watch, SymmetricKey::from_bytes(*aead_key))
}

/// Derives the read-only [`DelegatedMailboxWatch`] for a recipient's targeted HPKE user inbox
/// mailbox (`derive_user_blind_mailbox`), discarding `write_sk` and omitting `mailbox_secret`.
pub fn derive_user_inbox_watch(
    parent_domain: AccessDomainId,
    parent_phase_secret: &PhaseSecret,
    recipient: UserId,
) -> DelegatedMailboxWatch {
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
    let write_vk = SigningKeyPair::from_seed(*write_seed).verifying_key();
    DelegatedMailboxWatch::from_read_seed(write_vk, *read_seed)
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

/// Derives a mailbox-scoped `RetentionPin` ID strictly from `(mailbox_id, ciphertext)` so the
/// identifier is invariant across differing `pow_nonce` / `write_sig` values on PoW retries and
/// across independent custodians storing the same sealed envelope.
pub(super) fn derive_drop_pin_id(
    mailbox_id: DropBucketId,
    ciphertext: &node_substrate::AeadBox,
) -> RecordId {
    let ct_bytes = ciphertext.to_canonical_bytes();
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_DROP_PIN_ID,
        &[mailbox_id.as_bytes(), &ct_bytes],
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

pub(super) fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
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

pub(super) fn has_leading_zero_bits(hash: &[u8; 32], min_bits: u8) -> bool {
    min_bits == 0 || leading_zero_bits(hash) >= u32::from(min_bits)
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
    has_leading_zero_bits(&hash, min_bits)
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
