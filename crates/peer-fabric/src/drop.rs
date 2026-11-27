//! L3 Isolated `Drop` Blind Store-and-Forward Subsystem.
//!
//! Strictly isolated inside L3 `peer-fabric` (zero `Drop` leakage into L0/L1/L2):
//! - Dual blind buckets (`drop-domain` and HPKE-wrapped `drop-user` onboarding/grants/approvals).
//! - `VerifiedBlindScope` admission (`OuterAuthenticated` only; custodian has ZERO decrypt keys,
//!   enforces bucket/envelope type binding, active device/parent-domain membership, per-user private
//!   `drop-user` subscribe isolation, and live post-revocation push cutoff).
//! - Commitment-first quota + L2 `put_pinned_opaque_chunk` (`RetentionPinReceipt`) BEFORE signing
//!   `DurableAckV1` (bucket-scoped `pin_id`, monotonic non-truncating TTL extension, duplicate/renewal
//!   deduplication, atomic expired `RetentionPin` release preventing leaks & reboot resurrection).
//! - Deadlock-free HRW custodian selection `(is_in_audience ASC, -storage_class ASC, hrw_hash ASC)`
//!   excluding `self` and `StorageClass::Ephemeral`.
//! - Zero-polling bounded-channel long-lived `Drop(Subscribe)` push stream with RAII subscriber
//!   cleanup + client-disconnect `select!`, and HOL-blocking-free durable cursor `(custodian_boot_epoch,
//!   last_seq)` atomically coupled with `Admitted | PendingDependency | DeterministicallyRejected`
//!   never advancing cursor on dropped/transient/full-queue errors, and
//!   triggering fallback `Sync` on `boot_epoch` change or `seq` gap (including emptied-after-expiry).
//! - Separated `OfflineDeliveryObligation`: `Durable` member peers NEVER satisfy offline
//!   delivery; `DurableAckV1` strictly bound to `verified.peer`, frontier, & clamped TTL; sender
//!   reboot fails closed to `DeliveryWindowExpired`; `RecipientDelivered` requires converged scope.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::{NonZeroU8, NonZeroU32, NonZeroU64};

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, AeadBox, BlobChunkId, ContentHash, CoreError, DecodeError, Decoder, DeviceId,
    DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainTopology, Ed25519Signature, Encoder, EndpointId, FabricKvOp, HpkeBox, HpkePublicKey,
    KernelError, LocalNode, NodeError, ObjectId, ObjectNonce, PhaseSecret, RecordId, Role,
    SchemaVersion, SignedRecordV1, SymmetricKey, UserId, WireValue, aead_decrypt, aead_encrypt,
    derive_content_hash, domain_separated_hash, hpke_seal, verify_ed25519,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::engine::FabricBucket;
use crate::wire::{
    AckScope, DropTtlMs, DurableAckV1, ObjectScope, StorageClass, VerifiedDurableAck,
    VerifiedFabricPeerLink,
};

/// Hard cap for a single blind Drop envelope.
pub const MAX_DROP_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
/// Default Drop retention TTL (24h monotonic).
pub const DEFAULT_DROP_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum permitted Drop retention TTL (7 days monotonic).
pub const MAX_DROP_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Default custodian disk floor (4 GiB).
pub const DEFAULT_DROP_DISK_FLOOR_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Hard bound on receiver durable `PendingDependency` queue.
pub const MAX_PENDING_DEP_QUEUE: usize = 2048;
/// Bounded per-subscriber live push queue depth (prevents slow-client OOM).
const SUBSCRIBER_CHANNEL_CAPACITY: usize = 256;
/// Maximum HPKE device slots per `DropUserEnvelopeV1` (each DEK ciphertext is 48B).
const MAX_USER_DROP_DEVICE_SLOTS: usize = 64;
const MAX_DEK_SLOT_CIPHERTEXT_BYTES: usize = 64;

const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};

const PURPOSE_DROP_DOMAIN_BUCKET: &[u8] = b"spacekernel/drop-domain/v1";
const PURPOSE_DROP_USER_BUCKET: &[u8] = b"spacekernel/drop-user/v1";
const PURPOSE_DROP_PIN_ID: &[u8] = b"spacekernel/drop-pin/v1";
const PURPOSE_DROP_HRW: &[u8] = b"spacekernel/drop-hrw/v1";
const PURPOSE_DROP_USER_SIG: &[u8] = b"spacekernel/drop-user-sig/v1";
const PURPOSE_DROP_USER_SLOT_INFO: &[u8] = b"spacekernel/drop-user-slot-info/v1";
const PURPOSE_DROP_USER_SLOT_AAD: &[u8] = b"spacekernel/drop-user-slot-aad/v1";
const PURPOSE_DROP_USER_BODY_AAD: &[u8] = b"spacekernel/drop-user-body-aad/v1";

// ==================== Blind Bucket IDs & HRW Selection ====================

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
fn derive_drop_pin_id(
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

// ==================== HPKE `drop-user` Payloads & Blind Envelopes ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UserDropPayloadV1 {
    /// Offline managed child domain creation/onboarding invite (zero custodian visibility!).
    ChildDomainInvite {
        child_domain: AccessDomainId,
        parent_domain: AccessDomainId,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
        root_object: Option<ObjectId>,
    },
    /// Asynchronous single-object `WriteGrant` delivery.
    WriteGrantDelivery {
        domain: AccessDomainId,
        control_record: Box<DomainControlRecordV1>,
    },
    /// Offline management approval proposal or signed decision.
    GovernanceProposal {
        domain: AccessDomainId,
        proposal_id: RecordId,
        payload: Vec<u8>,
    },
    /// Rotated `PhaseSecret` distribution for active members after revocation / rotation (S3).
    PhaseSecretUpdate {
        domain: AccessDomainId,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
    },
}

impl WireValue for UserDropPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls,
                phase_secrets,
                root_object,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                child_domain.encode(encoder);
                parent_domain.encode(encoder);
                encoder.array(domain_controls.len() as u64);
                for dc in domain_controls {
                    dc.encode(encoder);
                }
                encoder.array(phase_secrets.len() as u64);
                for (cid, sec) in phase_secrets {
                    encoder.array(2);
                    cid.encode(encoder);
                    encoder.bytes(sec.expose_secret());
                }
                encoder.option(root_object.as_ref());
            }
            Self::WriteGrantDelivery {
                domain,
                control_record,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                control_record.encode(encoder);
            }
            Self::GovernanceProposal {
                domain,
                proposal_id,
                payload,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                domain.encode(encoder);
                proposal_id.encode(encoder);
                encoder.bytes(payload);
            }
            Self::PhaseSecretUpdate {
                domain,
                domain_controls,
                phase_secrets,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                domain.encode(encoder);
                encoder.array(domain_controls.len() as u64);
                for dc in domain_controls {
                    dc.encode(encoder);
                }
                encoder.array(phase_secrets.len() as u64);
                for (cid, sec) in phase_secrets {
                    encoder.array(2);
                    cid.encode(encoder);
                    encoder.bytes(sec.expose_secret());
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(7)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 7) => {
                let child_domain = AccessDomainId::decode(decoder)?;
                let parent_domain = AccessDomainId::decode(decoder)?;
                let nc = decoder.bounded_array_len_max(256)?;
                if nc == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut domain_controls = Vec::new();
                for _ in 0..nc {
                    let dc = DomainControlRecordV1::decode(decoder)?;
                    if dc.domain != child_domain {
                        return Err(DecodeError::InvalidValue);
                    }
                    domain_controls.push(dc);
                }
                let ns = decoder.bounded_array_len_max(256)?;
                let mut phase_secrets = BTreeMap::new();
                let mut prev_cid: Option<DomainControlId> = None;
                for _ in 0..ns {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    if prev_cid.is_some_and(|prev| cid <= prev) {
                        return Err(DecodeError::NonCanonical);
                    }
                    prev_cid = Some(cid);
                    let sec = PhaseSecret::from_bytes(decoder.fixed_bytes()?);
                    phase_secrets.insert(cid, sec);
                }
                let root_object = decoder.option()?;
                Ok(Self::ChildDomainInvite {
                    child_domain,
                    parent_domain,
                    domain_controls,
                    phase_secrets,
                    root_object,
                })
            }
            (1, 4) => {
                let domain = AccessDomainId::decode(decoder)?;
                let control_record = Box::new(DomainControlRecordV1::decode(decoder)?);
                if control_record.domain != domain {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::WriteGrantDelivery {
                    domain,
                    control_record,
                })
            }
            (2, 5) => Ok(Self::GovernanceProposal {
                domain: AccessDomainId::decode(decoder)?,
                proposal_id: RecordId::decode(decoder)?,
                payload: decoder.bounded_bytes(MAX_DROP_ENVELOPE_BYTES)?,
            }),
            (3, 5) => {
                let domain = AccessDomainId::decode(decoder)?;
                let nc = decoder.bounded_array_len_max(512)?;
                let mut domain_controls = Vec::new();
                for _ in 0..nc {
                    let dc = DomainControlRecordV1::decode(decoder)?;
                    if dc.domain != domain {
                        return Err(DecodeError::InvalidValue);
                    }
                    domain_controls.push(dc);
                }
                let ns = decoder.bounded_array_len_max(512)?;
                let mut phase_secrets = BTreeMap::new();
                let mut prev_cid: Option<DomainControlId> = None;
                for _ in 0..ns {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    if prev_cid.is_some_and(|prev| cid <= prev) {
                        return Err(DecodeError::NonCanonical);
                    }
                    prev_cid = Some(cid);
                    let sec = PhaseSecret::from_bytes(decoder.fixed_bytes()?);
                    phase_secrets.insert(cid, sec);
                }
                Ok(Self::PhaseSecretUpdate {
                    domain,
                    domain_controls,
                    phase_secrets,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Sharded RFC 9180 HPKE-wrapped targeted user drop envelope.
/// Payload is encrypted once with a random 32-byte DEK via XChaCha20Poly1305; each active
/// recipient device receives a unique HPKE-wrapped DEK slot authenticated to
/// `(parent_domain, recipient, uploader, device)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropUserEnvelopeV1 {
    pub parent_domain: AccessDomainId,
    pub recipient: UserId,
    pub uploader: DeviceRef,
    pub device_slots: BTreeMap<DeviceId, HpkeBox>,
    pub ciphertext: AeadBox,
    pub signature: Ed25519Signature,
}

impl DropUserEnvelopeV1 {
    fn slot_aad(
        parent_domain: AccessDomainId,
        recipient: UserId,
        uploader: DeviceRef,
        target_device: DeviceId,
    ) -> [u8; 32] {
        domain_separated_hash(
            PURPOSE_DROP_USER_SLOT_AAD,
            &[
                parent_domain.as_bytes(),
                recipient.as_bytes(),
                uploader.user.as_bytes(),
                uploader.device.as_bytes(),
                target_device.as_bytes(),
            ],
        )
    }

    fn body_aad(parent_domain: AccessDomainId, recipient: UserId, uploader: DeviceRef) -> [u8; 32] {
        domain_separated_hash(
            PURPOSE_DROP_USER_BODY_AAD,
            &[
                parent_domain.as_bytes(),
                recipient.as_bytes(),
                uploader.user.as_bytes(),
                uploader.device.as_bytes(),
            ],
        )
    }

    fn signable(
        parent_domain: AccessDomainId,
        recipient: UserId,
        uploader: DeviceRef,
        device_slots: &BTreeMap<DeviceId, HpkeBox>,
        ciphertext: &AeadBox,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        parent_domain.encode(&mut enc);
        recipient.encode(&mut enc);
        uploader.encode(&mut enc);
        enc.array(device_slots.len() as u64);
        for (dev, hpke_box) in device_slots {
            enc.array(2);
            dev.encode(&mut enc);
            hpke_box.encode(&mut enc);
        }
        ciphertext.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn seal(
        parent_domain: AccessDomainId,
        recipient: UserId,
        recipient_devices: &[(DeviceId, HpkePublicKey)],
        payload: &UserDropPayloadV1,
        signer: &DeviceIdentity,
        mut fill_random: impl FnMut(&mut [u8]),
    ) -> Result<Self, CoreError> {
        let mut unique_devices = BTreeMap::new();
        for &(dev_id, pk) in recipient_devices {
            if unique_devices.insert(dev_id, pk).is_some() {
                return Err(CoreError::InvalidKeyMaterial);
            }
        }
        if unique_devices.is_empty() || unique_devices.len() > MAX_USER_DROP_DEVICE_SLOTS {
            return Err(CoreError::InvalidKeyMaterial);
        }
        let uploader = signer.device_ref();
        let mut dek_bytes = Zeroizing::new([0u8; 32]);
        let mut body_nonce = [0u8; 24];
        fill_random(&mut *dek_bytes);
        fill_random(&mut body_nonce);
        let dek = SymmetricKey::from_bytes(*dek_bytes);

        let body_aad = Self::body_aad(parent_domain, recipient, uploader);
        let ciphertext = aead_encrypt(
            &dek,
            ObjectNonce::from_bytes(body_nonce),
            &body_aad,
            &payload.to_canonical_bytes(),
        )?;

        let mut device_slots = BTreeMap::new();
        for (dev_id, pk) in unique_devices {
            let mut eph_seed = Zeroizing::new([0u8; 32]);
            fill_random(&mut *eph_seed);
            let slot_aad = Self::slot_aad(parent_domain, recipient, uploader, dev_id);
            let boxed = hpke_seal(
                &pk,
                PURPOSE_DROP_USER_SLOT_INFO,
                &slot_aad,
                dek.expose_secret(),
                *eph_seed,
            )?;
            device_slots.insert(dev_id, boxed);
        }

        let signable = Self::signable(
            parent_domain,
            recipient,
            uploader,
            &device_slots,
            &ciphertext,
        );
        let signature = signer.sign(PURPOSE_DROP_USER_SIG, &signable);

        Ok(Self {
            parent_domain,
            recipient,
            uploader,
            device_slots,
            ciphertext,
            signature,
        })
    }

    pub fn verify_outer_signature(&self) -> bool {
        if self.device_slots.is_empty() || self.device_slots.len() > MAX_USER_DROP_DEVICE_SLOTS {
            return false;
        }
        let signable = Self::signable(
            self.parent_domain,
            self.recipient,
            self.uploader,
            &self.device_slots,
            &self.ciphertext,
        );
        verify_ed25519(
            &self.uploader.device,
            PURPOSE_DROP_USER_SIG,
            &signable,
            &self.signature,
        )
        .is_ok()
    }

    pub fn open_for_device(&self, local: &DeviceIdentity) -> Result<UserDropPayloadV1, CoreError> {
        if !self.verify_outer_signature() {
            return Err(CoreError::InvalidSignature);
        }
        if local.user_id() != self.recipient {
            return Err(CoreError::AeadDecryptFailed);
        }
        let slot_box = self
            .device_slots
            .get(&local.device_id())
            .ok_or(CoreError::AeadDecryptFailed)?;
        let slot_aad = Self::slot_aad(
            self.parent_domain,
            self.recipient,
            self.uploader,
            local.device_id(),
        );
        let dek_raw = local
            .hpke_key()
            .open(slot_box, PURPOSE_DROP_USER_SLOT_INFO, &slot_aad)?;
        let dek_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            dek_raw
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        let dek = SymmetricKey::from_bytes(*dek_arr);
        let body_aad = Self::body_aad(self.parent_domain, self.recipient, self.uploader);
        let plain = aead_decrypt(&dek, &self.ciphertext, &body_aad)?;
        UserDropPayloadV1::from_canonical_bytes(&plain).map_err(|_| CoreError::AeadDecryptFailed)
    }
}

impl WireValue for DropUserEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.parent_domain.encode(encoder);
        self.recipient.encode(encoder);
        self.uploader.encode(encoder);
        encoder.array(self.device_slots.len() as u64);
        for (dev, hpke_box) in &self.device_slots {
            encoder.array(2);
            dev.encode(encoder);
            hpke_box.encode(encoder);
        }
        self.ciphertext.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let recipient = UserId::decode(decoder)?;
        let uploader = DeviceRef::decode(decoder)?;
        let ns = decoder.bounded_array_len_max(MAX_USER_DROP_DEVICE_SLOTS)?;
        if ns == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut device_slots = BTreeMap::new();
        let mut prev_dev: Option<DeviceId> = None;
        for _ in 0..ns {
            decoder.array(2)?;
            let dev = DeviceId::decode(decoder)?;
            if prev_dev.is_some_and(|prev| dev <= prev) {
                return Err(DecodeError::NonCanonical);
            }
            prev_dev = Some(dev);
            let hpke_box = HpkeBox::decode(decoder)?;
            // DEK slot holds 32B symmetric key + 16B Poly1305 tag (48B); reject oversized slot bombs!
            if hpke_box.ciphertext().len() > MAX_DEK_SLOT_CIPHERTEXT_BYTES {
                return Err(DecodeError::LimitExceeded);
            }
            device_slots.insert(dev, hpke_box);
        }
        let ciphertext = AeadBox::decode(decoder)?;
        let signature = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            parent_domain,
            recipient,
            uploader,
            device_slots,
            ciphertext,
            signature,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DropEnvelopeV1 {
    DomainRecord(SignedRecordV1),
    DomainControl(DomainControlRecordV1),
    UserPayload(DropUserEnvelopeV1),
}

impl DropEnvelopeV1 {
    /// Verifies `OuterAuthenticated` cryptographic integrity without decrypting any inner payload.
    pub fn verify_blind_outer_auth(
        &self,
        peer: DeviceRef,
        expected_parent_domain: AccessDomainId,
    ) -> bool {
        match self {
            Self::DomainRecord(rec) => rec.verify_outer_signature().is_ok(),
            Self::DomainControl(dc) => dc.verify_signature().is_ok(),
            Self::UserPayload(env) => {
                env.uploader == peer
                    && env.parent_domain == expected_parent_domain
                    && env.verify_outer_signature()
            }
        }
    }

    pub fn inner_author(&self) -> DeviceRef {
        match self {
            Self::DomainRecord(rec) => rec.context.author,
            Self::DomainControl(dc) => dc.author,
            Self::UserPayload(env) => env.uploader,
        }
    }

    pub fn item_id(&self) -> RecordId {
        match self {
            Self::DomainRecord(rec) => rec.record_id(),
            Self::DomainControl(dc) => RecordId::from_bytes(*dc.control_id().as_bytes()),
            Self::UserPayload(env) => {
                RecordId::from_bytes(*derive_content_hash(&env.to_canonical_bytes()).as_bytes())
            }
        }
    }
}

impl WireValue for DropEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DomainRecord(rec) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                rec.encode(encoder);
            }
            Self::DomainControl(dc) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                dc.encode(encoder);
            }
            Self::UserPayload(env) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                env.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::DomainRecord(SignedRecordV1::decode(decoder)?)),
            1 => Ok(Self::DomainControl(DomainControlRecordV1::decode(decoder)?)),
            2 => Ok(Self::UserPayload(DropUserEnvelopeV1::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

// ==================== Subscribe Wire Frames ====================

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
                let n = decoder.bounded_array_len_max(256)?;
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
    fn object_in_scope(&self, shared_objects: &ObjectScope) -> bool {
        match (self.object, shared_objects) {
            (_, ObjectScope::All) => true,
            (Some(obj), ObjectScope::Subset(set)) => set.contains(&obj),
            // Domain-wide obligation without a specific object cannot be discharged by a partial AOI!
            (None, ObjectScope::Subset(_)) => false,
        }
    }

    fn active_coverages_reanchored(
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

// ==================== Key Encoding Helpers for FabricKv ====================

pub(crate) fn drop_item_kv_key(
    parent_domain: AccessDomainId,
    bucket: DropBucketId,
    seq: NonZeroU64,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(72);
    k.extend_from_slice(parent_domain.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k.extend_from_slice(&seq.get().to_be_bytes());
    k
}

pub(crate) fn drop_seq_kv_key(parent_domain: AccessDomainId, bucket: DropBucketId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(parent_domain.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k
}

pub(crate) fn drop_cursor_kv_key(custodian: EndpointId, bucket: DropBucketId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(custodian.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k
}

pub(crate) fn encode_seq_u64(seq: NonZeroU64) -> Bytes {
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(seq.get());
    Bytes::from(enc.into_bytes())
}

pub(crate) fn decode_seq_u64(bytes: &[u8]) -> Result<NonZeroU64, DecodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2)?;
    SchemaVersion::decode(&mut dec)?;
    let v = NonZeroU64::new(dec.unsigned()?).ok_or(DecodeError::InvalidValue)?;
    dec.finish()?;
    Ok(v)
}

// ==================== Drop Subsystem Runtime State ====================

pub(crate) type ActiveQuotaPartition = (
    Vec<((AccessDomainId, DropBucketId, NonZeroU64), RecordId)>,
    u64,
    BTreeMap<(AccessDomainId, DeviceRef), u64>,
);

#[derive(Debug, Eq, PartialEq)]
pub enum DropPutDecision {
    Accepted {
        ack: Box<VerifiedDurableAck>,
        seq: NonZeroU64,
        custodian_boot_epoch: NonZeroU64,
    },
    Unauthorized,
    QuotaExceeded,
    Rejected,
}

/// Live push subscriber entry registered by `Drop(Subscribe)` (bounded channel, zero polling).
pub(crate) struct DropSubscriber {
    pub id: u64,
    pub tx: mpsc::Sender<DropStreamFrame>,
}

/// RAII guard guaranteeing subscriber cleanup even on `?` errors or task abort.
struct SubscriberGuard<'a> {
    fabric: &'a crate::engine::FabricNode,
    sub_id: u64,
}

impl Drop for SubscriberGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.unregister_subscriber(self.sub_id);
        }
    }
}

/// Custodian-only Drop state: exists ONLY on non-Ephemeral nodes (`Option<CustodianState>`).
#[derive(Default)]
pub(crate) struct CustodianState {
    pub quota: DropQuotaPolicy,
    /// Custodian stored metadata strictly namespaced by `(parent_domain, bucket, seq)`.
    pub stored_items: BTreeMap<(AccessDomainId, DropBucketId, NonZeroU64), DropStoredMeta>,
    /// Next sequence number per `(parent_domain, bucket)` on custodian (starts at 1).
    pub next_seq: BTreeMap<(AccessDomainId, DropBucketId), NonZeroU64>,
    /// Live push subscribers per `(parent_domain, bucket)` (bounded channels, event-driven, zero polling).
    pub subscribers: BTreeMap<(AccessDomainId, DropBucketId), Vec<DropSubscriber>>,
    pub next_subscriber_id: u64,
    /// Cached `drop-user` bucket -> user lookup per `parent_domain`, invalidated whenever `dom.head()` advances.
    pub member_bucket_cache:
        BTreeMap<AccessDomainId, (DomainControlId, BTreeMap<DropBucketId, UserId>)>,
}

impl CustodianState {
    /// Computes active bytes & per-`(parent_domain, uploader)` bytes strictly over items
    /// whose L2 `RetentionPin` is still active; collects expired `(bucket, seq, pin_id)` for safe eviction ONLY.
    pub fn partition_expired_and_active(
        &self,
        node: &LocalNode,
    ) -> Result<ActiveQuotaPartition, NodeError> {
        let mut expired = Vec::new();
        let mut total_active: u64 = 0;
        let mut per_uploader: BTreeMap<(AccessDomainId, DeviceRef), u64> = BTreeMap::new();
        for (&key, meta) in &self.stored_items {
            if node.is_retention_pin_active(meta.pin_id)? {
                total_active = total_active.saturating_add(meta.byte_len);
                let entry = per_uploader
                    .entry((meta.parent_domain, meta.uploader))
                    .or_insert(0);
                *entry = entry.saturating_add(meta.byte_len);
            } else {
                expired.push((key, meta.pin_id));
            }
        }
        Ok((expired, total_active, per_uploader))
    }

    pub fn find_active_pin_in_bucket(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        pin_id: RecordId,
    ) -> Option<DropStoredMeta> {
        self.stored_items
            .range(
                (parent_domain, bucket, NonZeroU64::MIN)..=(parent_domain, bucket, NonZeroU64::MAX),
            )
            .find_map(|(_, meta)| (meta.pin_id == pin_id).then(|| meta.clone()))
    }

    /// Computes the bucket watermark strictly for items `seq > start_after` so heterogeneous TTL
    /// expiry (either an interior hole like `{1, 3, 4}` or an expired tail `{1}` with `next_seq = 3`)
    /// is ALWAYS surfaced synchronously in `DropStreamFrame::Hello` without silent sync holes.
    pub fn bucket_watermark_for_cursor(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        start_after: u64,
    ) -> DropBucketWatermark {
        let mut min_seq: Option<NonZeroU64> = None;
        let mut max_seq: Option<NonZeroU64> = None;
        if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
            let mut range = self.stored_items.range(
                (parent_domain, bucket, start_seq)..=(parent_domain, bucket, NonZeroU64::MAX),
            );
            if let Some((&(_, _, first_seq), _)) = range.next() {
                min_seq = Some(first_seq);
                max_seq = match range.next_back() {
                    Some((&(_, _, last_seq), _)) => Some(last_seq),
                    None => Some(first_seq),
                };
            }
        }
        let assigned_latest = self
            .next_seq
            .get(&(parent_domain, bucket))
            .map_or(0, |n| n.get().saturating_sub(1));
        let range = match (min_seq, max_seq) {
            (Some(min_available), Some(max_s)) => {
                let latest = NonZeroU64::new(max_s.get().max(assigned_latest)).unwrap_or(max_s);
                DropBucketRange::Retained {
                    min_available,
                    latest,
                }
            }
            _ => DropBucketRange::Empty {
                latest_seq: assigned_latest,
            },
        };
        DropBucketWatermark { bucket, range }
    }

    pub fn register_subscriber(
        &mut self,
        parent_domain: AccessDomainId,
        buckets: &BTreeSet<DropBucketId>,
        tx: mpsc::Sender<DropStreamFrame>,
    ) -> u64 {
        let id = self.next_subscriber_id;
        self.next_subscriber_id = self.next_subscriber_id.saturating_add(1);
        for &b in buckets {
            self.subscribers
                .entry((parent_domain, b))
                .or_default()
                .push(DropSubscriber { id, tx: tx.clone() });
        }
        id
    }

    pub fn unregister_subscriber(&mut self, id: u64) {
        self.subscribers.retain(|_, subs| {
            subs.retain(|s| s.id != id);
            !subs.is_empty()
        });
    }

    pub fn push_to_subscribers(
        &mut self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        frame: DropStreamFrame,
    ) {
        let key = (parent_domain, bucket);
        if let Some(subs) = self.subscribers.get_mut(&key) {
            subs.retain(|s| match s.tx.try_send(frame.clone()) {
                Ok(()) => true,
                // Bounded backpressure: slow or closed subscribers are pruned cleanly (never OOM!).
                Err(mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_)) => {
                    false
                }
            });
            if subs.is_empty() {
                self.subscribers.remove(&key);
            }
        }
    }
}

pub(crate) struct DropSubsystemState {
    /// Custodian storage & push state: `None` on `StorageClass::Ephemeral` nodes.
    pub custodian: Option<CustodianState>,
    /// Receiver durable cursors indexed by `(custodian, bucket)`.
    pub cursors: BTreeMap<(EndpointId, DropBucketId), DropCursorState>,
    /// Receiver bounded durable `PendingDependency` queue (survives crash/restart).
    pub pending_deps: BTreeMap<RecordId, DropPendingEntry>,
    /// Optional mapping from blind bucket to local domain ID (for gap-triggered fallback `Sync`).
    pub bucket_domain_map: BTreeMap<DropBucketId, AccessDomainId>,
    /// Sender durable `OfflineDeliveryObligation`s.
    pub offline_obligations: BTreeMap<RecordId, OfflineDeliveryObligation>,
    /// Durable domains that observed a Drop cursor gap or custodian reboot and require fallback
    /// `Sync` (survives network partition + receiver crash/reboot until reconciled).
    pub pending_gap_sync_domains: BTreeSet<AccessDomainId>,
}

impl DropSubsystemState {
    pub fn new(storage_class: StorageClass) -> Self {
        Self {
            custodian: (storage_class != StorageClass::Ephemeral).then(CustodianState::default),
            cursors: BTreeMap::new(),
            pending_deps: BTreeMap::new(),
            bucket_domain_map: BTreeMap::new(),
            offline_obligations: BTreeMap::new(),
            pending_gap_sync_domains: BTreeSet::new(),
        }
    }
}

/// Pure helper producing `FabricKvOp`s to clean up expired custodian items (NEVER active pins!).
pub(crate) fn expired_item_delete_ops(
    expired: &[((AccessDomainId, DropBucketId, NonZeroU64), RecordId)],
) -> Vec<FabricKvOp> {
    expired
        .iter()
        .map(|&((parent_domain, bucket, seq), _)| FabricKvOp::Delete {
            bucket: FabricBucket::DropItems as u8,
            key: drop_item_kv_key(parent_domain, bucket, seq),
        })
        .collect()
}

/// Verifies a custodian [`DurableAckV1`] strictly bound to `expected_signer`, `AckScope::DropBucket(bucket)`,
/// and `envelope_digest`, returning a [`VerifiedDurableAck`] witness on success.
pub fn verify_drop_put_ack(
    ack: DurableAckV1,
    expected_signer: DeviceRef,
    bucket: DropBucketId,
    envelope_digest: ContentHash,
) -> Option<VerifiedDurableAck> {
    if ack.ack_node() != expected_signer
        || ack.scope() != AckScope::DropBucket(bucket)
        || ack.frontier_root() != envelope_digest
    {
        return None;
    }
    ack.into_verified()
}

#[derive(Debug)]
enum UserPayloadApplyOutcome {
    Applied { made_progress: bool },
    PendingDependency,
    Rejected,
}

// ==================== Isolated `Drop` Runtime Methods on `FabricNode` ====================

impl crate::engine::FabricNode {
    fn current_boot_epoch(&self) -> Result<NonZeroU64, crate::engine::FabricError> {
        NonZeroU64::new(self.node.boot_epoch()?)
            .ok_or_else(|| crate::engine::FabricError::Transport("invalid zero boot_epoch".into()))
    }

    /// Recovers all durable Drop custodian items, seq counters, receiver cursors,
    /// `PendingDependency` entries, and `OfflineDeliveryObligation`s
    /// from `FabricKv` on boot.
    pub(crate) async fn boot_drop_subsystem(&self) -> Result<(), crate::engine::FabricError> {
        let kv = self.node.fabric_kv();
        let boot_epoch = self.current_boot_epoch()?;
        let boot_mono = self.node.env().monotonic_ms();

        // 1. Recover custodian stored item metadata
        let mut stored_items = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropItems as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                if let Ok(meta) = DropStoredMeta::from_canonical_bytes(&val) {
                    stored_items.insert((meta.parent_domain, meta.bucket, meta.seq), meta);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 2. Recover custodian per-(parent_domain, bucket) next_seq
        let mut next_seq = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropSeq as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() == 64
                    && let Ok(parent_arr) = <[u8; 32]>::try_from(&k[..32])
                    && let Ok(bucket_arr) = <[u8; 32]>::try_from(&k[32..])
                    && let Ok(seq) = decode_seq_u64(&val)
                {
                    next_seq.insert(
                        (
                            AccessDomainId::from_bytes(parent_arr),
                            DropBucketId::from_bytes(bucket_arr),
                        ),
                        seq,
                    );
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 3. Recover receiver durable cursors `(custodian, bucket) -> DropCursorState`
        let mut cursors = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropCursors as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() == 64
                    && let Ok(ep) = <[u8; 32]>::try_from(&k[..32])
                    && let Ok(b) = <[u8; 32]>::try_from(&k[32..])
                    && let Ok(st) = DropCursorState::from_canonical_bytes(&val)
                {
                    cursors.insert(
                        (EndpointId::from_bytes(ep), DropBucketId::from_bytes(b)),
                        st,
                    );
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 4. Recover receiver bounded durable `PendingDependency` queue
        let mut pending_deps = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::PendingDeps as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                if let Ok(entry) = DropPendingEntry::from_canonical_bytes(&val) {
                    pending_deps.insert(entry.item_id, entry);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 5. Recover sender durable `OfflineDeliveryObligation`s (FAIL-CLOSED on sender reboot!)
        let mut offline_obligations = BTreeMap::new();
        let mut reanchor_ops = Vec::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::OfflineObl as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                if let Ok(mut obl) = OfflineDeliveryObligation::from_canonical_bytes(&val) {
                    let prev_state = obl.state.clone();
                    match &obl.state {
                        OfflineDeliveryState::CustodianCovered { .. } => {
                            let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                            if surviving.len() < usize::from(obl.required_custodians.get()) {
                                obl.state = OfflineDeliveryState::DeliveryWindowExpired {
                                    partial_coverages: surviving,
                                };
                            } else {
                                obl.state = OfflineDeliveryState::CustodianCovered {
                                    coverages: surviving,
                                };
                            }
                        }
                        OfflineDeliveryState::Pending { .. } => {
                            let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                            obl.state = OfflineDeliveryState::Pending {
                                partial_coverages: surviving,
                            };
                        }
                        OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                            let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                            obl.state = OfflineDeliveryState::DeliveryWindowExpired {
                                partial_coverages: surviving,
                            };
                        }
                        OfflineDeliveryState::RecipientDelivered => {}
                    }
                    if obl.state != prev_state {
                        reanchor_ops.push(FabricKvOp::Put {
                            bucket: FabricBucket::OfflineObl as u8,
                            key: obl.obligation_id.as_bytes().to_vec(),
                            value: Bytes::from(obl.to_canonical_bytes()),
                        });
                    }
                    offline_obligations.insert(obl.obligation_id, obl);
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        if !reanchor_ops.is_empty() {
            kv.commit(reanchor_ops).await?;
        }

        // 6. Recover durable Drop gap-sync recovery domains
        let mut pending_gap_sync_domains = BTreeSet::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropGapSync as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, _) in entries {
                if let Ok(raw) = <[u8; 32]>::try_from(k.as_slice()) {
                    pending_gap_sync_domains.insert(AccessDomainId::from_bytes(raw));
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        if let Ok(mut drop_st) = self.drop.lock() {
            if let Some(custodian) = drop_st.custodian.as_mut() {
                custodian.stored_items = stored_items;
                custodian.next_seq = next_seq;
            }
            drop_st.cursors = cursors;
            drop_st.pending_deps = pending_deps;
            drop_st.offline_obligations = offline_obligations;
            drop_st.pending_gap_sync_domains = pending_gap_sync_domains;
        }
        let _ = self.drain_pending_dependencies().await?;
        Ok(())
    }

    pub(crate) fn pending_drop_gap_sync_domains(&self) -> BTreeSet<AccessDomainId> {
        self.drop
            .lock()
            .map(|st| st.pending_gap_sync_domains.clone())
            .unwrap_or_default()
    }

    pub(crate) async fn clear_drop_gap_sync_domain(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), crate::engine::FabricError> {
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Delete {
                bucket: FabricBucket::DropGapSync as u8,
                key: domain.as_bytes().to_vec(),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.pending_gap_sync_domains.remove(&domain);
        }
        Ok(())
    }

    pub fn configure_drop_quota(&self, quota: DropQuotaPolicy) {
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.quota = quota;
        }
    }

    pub fn register_drop_bucket_domain(&self, bucket: DropBucketId, domain: AccessDomainId) {
        if let Ok(mut st) = self.drop.lock() {
            st.bucket_domain_map.insert(bucket, domain);
        }
    }

    pub fn drop_cursor(
        &self,
        custodian: EndpointId,
        bucket: DropBucketId,
    ) -> Option<DropCursorState> {
        self.drop
            .lock()
            .ok()
            .and_then(|st| st.cursors.get(&(custodian, bucket)).copied())
    }

    pub fn pending_drop_dependencies(&self) -> Vec<DropPendingEntry> {
        self.drop
            .lock()
            .map(|st| st.pending_deps.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn custodian_stored_count(&self, bucket: DropBucketId) -> usize {
        self.drop
            .lock()
            .map(|st| {
                st.custodian.as_ref().map_or(0, |c| {
                    c.stored_items
                        .keys()
                        .filter(|(_, b, _)| *b == bucket)
                        .count()
                })
            })
            .unwrap_or(0)
    }

    pub fn custodian_stored_count_in_parent(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
    ) -> usize {
        self.drop
            .lock()
            .map(|st| {
                st.custodian.as_ref().map_or(0, |c| {
                    c.stored_items
                        .range(
                            (parent_domain, bucket, NonZeroU64::MIN)
                                ..=(parent_domain, bucket, NonZeroU64::MAX),
                        )
                        .count()
                })
            })
            .unwrap_or(0)
    }

    pub fn custodian_active_bytes(&self) -> Result<u64, crate::engine::FabricError> {
        let st = self
            .drop
            .lock()
            .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
        let Some(custodian) = st.custodian.as_ref() else {
            return Ok(0);
        };
        let (_, total_active, _) = custodian.partition_expired_and_active(&self.node)?;
        Ok(total_active)
    }

    /// Computes all `drop-user` buckets belonging to current and historical members of `parent_domain`
    /// (preventing other parent members from subscribing to a freshly-revoked member's residual bucket).
    /// Cached per `(parent_domain, dom.head())` so custodian `DropPut` does not re-hash all members per request.
    fn parent_member_user_buckets(
        &self,
        parent_domain: AccessDomainId,
    ) -> Result<BTreeMap<DropBucketId, UserId>, crate::engine::FabricError> {
        let Some(dom) = self.node.domain_state(parent_domain)? else {
            return Ok(BTreeMap::new());
        };
        let head = dom.head();
        if let Ok(st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_ref()
            && let Some((cached_head, cached_map)) =
                custodian.member_bucket_cache.get(&parent_domain)
            && *cached_head == head
        {
            return Ok(cached_map.clone());
        }
        let mut map = BTreeMap::new();
        for user in dom.all_historical_members() {
            map.insert(derive_user_drop_bucket(parent_domain, user), user);
        }
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian
                .member_bucket_cache
                .insert(parent_domain, (head, map.clone()));
        }
        Ok(map)
    }

    fn is_parent_member_user_bucket(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
    ) -> Result<bool, crate::engine::FabricError> {
        let Some(dom) = self.node.domain_state(parent_domain)? else {
            return Ok(false);
        };
        let head = dom.head();
        if let Ok(st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_ref()
            && let Some((cached_head, cached_map)) =
                custodian.member_bucket_cache.get(&parent_domain)
            && *cached_head == head
        {
            return Ok(cached_map.contains_key(&bucket));
        }
        let map = self.parent_member_user_buckets(parent_domain)?;
        Ok(map.contains_key(&bucket))
    }

    /// Sweeps ONLY expired custodian Drop metadata AND atomically releases their expired L2
    /// `RetentionPin`s (NEVER evicts active pins; prevents pin leaks and reboot resurrection).
    pub async fn sweep_expired_drop_items(&self) -> Result<usize, crate::engine::FabricError> {
        let _drop_gate = self.drop_write_gate.lock().await;
        self.sweep_expired_drop_items_locked().await
    }

    async fn sweep_expired_drop_items_locked(&self) -> Result<usize, crate::engine::FabricError> {
        let expired = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(0);
            };
            let (exp, _, _) = custodian.partition_expired_and_active(&self.node)?;
            exp
        };
        if expired.is_empty() {
            return Ok(0);
        }
        let del_ops = expired_item_delete_ops(&expired);
        let pin_ids: Vec<RecordId> = expired.iter().map(|&(_, pid)| pid).collect();
        // Persist-Before-Commit: delete expired L2 RetentionPins + FabricKv metadata atomically FIRST!
        let _ = self
            .node
            .release_expired_retention_pins(&pin_ids, del_ops)
            .await?;
        let count = expired.len();
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            for (key, _) in expired {
                custodian.stored_items.remove(&key);
            }
        }
        Ok(count)
    }

    /// Custodian handler for `PeerLinkReq::DropPut`: enforces `VerifiedBlindScope`, bucket-type
    /// binding, commitment-first quota, duplicate/renewal deduplication, and L2
    /// `put_pinned_opaque_chunk` BEFORE signing `DurableAckV1`.
    pub(crate) async fn handle_drop_put_request(
        &self,
        peer: DeviceRef,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<crate::wire::PeerLinkResp, crate::engine::FabricError> {
        // Ephemeral nodes MUST NEVER act as Drop custodians.
        if self.caps.storage_class == StorageClass::Ephemeral {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        }
        // VerifiedBlindScope: authenticate uploader device liveness & membership in `parent_domain` ONLY.
        // Custodian holds ZERO child domain decrypt keys (`OuterAuthenticated`).
        if !self.node.is_device_active(peer)?
            || self
                .node
                .effective_role(parent_domain, peer.user)?
                .is_none()
        {
            return Ok(crate::wire::PeerLinkResp::Unauthorized);
        }
        if !envelope.verify_blind_outer_auth(peer, parent_domain) {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        }

        // Strict bucket-to-envelope type binding & inner author validation (prevents cross-bucket
        // injection and bogus unknown-author spam into `drop-user` buckets).
        match &envelope {
            DropEnvelopeV1::UserPayload(env) => {
                if bucket != derive_user_drop_bucket(parent_domain, env.recipient)
                    || self
                        .node
                        .effective_role(parent_domain, env.recipient)?
                        .is_none()
                {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
            }
            DropEnvelopeV1::DomainRecord(_) | DropEnvelopeV1::DomainControl(_) => {
                // Forbid injecting domain envelopes into ANY member's `drop-user` bucket!
                if self.is_parent_member_user_bucket(parent_domain, bucket)? {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
                let inner_author = envelope.inner_author();
                if !self.node.is_device_active(inner_author)?
                    || self
                        .node
                        .effective_role(parent_domain, inner_author.user)?
                        .is_none()
                {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
            }
        }

        let envelope_bytes = Bytes::from(envelope.to_canonical_bytes());
        let byte_len = envelope_bytes.len() as u64;
        let envelope_digest = derive_content_hash(&envelope_bytes);
        let pin_id = derive_drop_pin_id(parent_domain, bucket, &envelope_bytes);

        let _drop_gate = self.drop_write_gate.lock().await;

        // Sweep ONLY expired Drop items (and release their expired L2 RetentionPins) FIRST!
        let _ = self.sweep_expired_drop_items_locked().await?;

        let (quota, existing_active, total_active, uploader_active, seq) = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            };
            if envelope_bytes.len() > custodian.quota.max_envelope_bytes() {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            }
            let existing = custodian.find_active_pin_in_bucket(parent_domain, bucket, pin_id);
            let (_, total_act, per_up) = custodian.partition_expired_and_active(&self.node)?;
            let up_act = per_up.get(&(parent_domain, peer)).copied().unwrap_or(0);
            let next = custodian
                .next_seq
                .get(&(parent_domain, bucket))
                .copied()
                .unwrap_or(NonZeroU64::MIN);
            (custodian.quota, existing, total_act, up_act, next)
        };

        // Idempotent duplicate / renewal path: monotonically extend existing L2 RetentionPin
        // (NEVER truncates active TTL, zero extra quota charge, zero duplicate row or fan-out!).
        if let Some(existing) = existing_active {
            let receipt = match self
                .node
                .put_pinned_opaque_chunk(envelope_bytes, pin_id, ttl_ms.as_non_zero(), Vec::new())
                .await
            {
                Ok((_, r)) => r,
                Err(NodeError::QuotaExceeded) => {
                    return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
                }
                Err(err) => return Err(err.into()),
            };
            let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            };
            let dev = self.node.local_device()?;
            let custodian_boot_epoch = self.current_boot_epoch()?;
            let ack = DurableAckV1::sign(
                &dev,
                AckScope::DropBucket(bucket),
                envelope_digest,
                receipt_ttl,
            );
            return Ok(crate::wire::PeerLinkResp::DropPutOk {
                ack: Box::new(ack),
                seq: existing.seq,
                custodian_boot_epoch,
            });
        }

        // Commitment-first elastic quota enforcement (1/4 headroom above 4 GiB disk floor).
        let available_disk = self.node.available_storage_bytes().await;
        let (eff_total_limit, eff_uploader_limit) = quota.effective_limits(available_disk);
        if total_active
            .checked_add(byte_len)
            .is_none_or(|sum| sum > eff_total_limit)
            || uploader_active
                .checked_add(byte_len)
                .is_none_or(|sum| sum > eff_uploader_limit)
        {
            return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
        }

        let chunk_id = BlobChunkId::from_bytes(*envelope_digest.as_bytes());
        let meta = DropStoredMeta {
            bucket,
            seq,
            pin_id,
            chunk_id,
            parent_domain,
            uploader: peer,
            byte_len,
        };
        let next_seq_val = seq.saturating_add(1);
        let fabric_ops = vec![
            FabricKvOp::Put {
                bucket: FabricBucket::DropItems as u8,
                key: drop_item_kv_key(parent_domain, bucket, seq),
                value: Bytes::from(meta.to_canonical_bytes()),
            },
            FabricKvOp::Put {
                bucket: FabricBucket::DropSeq as u8,
                key: drop_seq_kv_key(parent_domain, bucket),
                value: encode_seq_u64(next_seq_val),
            },
        ];

        // Persist opaque blind chunk + L2 RetentionPin + FabricKv metadata atomically FIRST!
        let receipt = match self
            .node
            .put_pinned_opaque_chunk(envelope_bytes, pin_id, ttl_ms.as_non_zero(), fabric_ops)
            .await
        {
            Ok((_, r)) => r,
            Err(NodeError::QuotaExceeded) => {
                return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
            }
            Err(err) => return Err(err.into()),
        };
        let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        };

        // ONLY AFTER durable L2 RetentionPinReceipt: update in-memory index, notify live subscribers, sign DurableAckV1!
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian
                .stored_items
                .insert((parent_domain, bucket, seq), meta);
            custodian
                .next_seq
                .insert((parent_domain, bucket), next_seq_val);
            custodian.push_to_subscribers(
                parent_domain,
                bucket,
                DropStreamFrame::Item {
                    bucket,
                    seq,
                    envelope: Box::new(envelope),
                },
            );
        }

        let dev = self.node.local_device()?;
        let custodian_boot_epoch = self.current_boot_epoch()?;
        let ack = DurableAckV1::sign(
            &dev,
            AckScope::DropBucket(bucket),
            envelope_digest,
            receipt_ttl,
        );
        Ok(crate::wire::PeerLinkResp::DropPutOk {
            ack: Box::new(ack),
            seq,
            custodian_boot_epoch,
        })
    }

    /// Custodian handler for long-lived `PeerLinkReq::DropSubscribe` push stream (zero polling,
    /// private `drop-user` bucket isolation, RAII subscriber cleanup, client-disconnect detection,
    /// and live post-revocation authorization cutoff!).
    pub(crate) async fn handle_drop_subscribe_stream(
        &self,
        peer: DeviceRef,
        stream: Box<dyn node_substrate::ByteStream>,
        parent_domain: AccessDomainId,
        subscriptions: Vec<DropSubscribeCursor>,
    ) -> Result<(), crate::engine::FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.node.is_device_active(peer)?
            || self
                .node
                .effective_role(parent_domain, peer.user)?
                .is_none()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort rejection frame on unauthorized subscribe stream"
            )]
            let _ = stream
                .send_frame(Bytes::from(
                    DropStreamFrame::Unauthorized.to_canonical_bytes(),
                ))
                .await;
            stream.close().await;
            return Ok(());
        }

        // Enforce per-user privacy on `drop-user` buckets: reject subscribing to ANY other user's bucket!
        let user_buckets = self.parent_member_user_buckets(parent_domain)?;
        for sub in &subscriptions {
            if let Some(&owner_user) = user_buckets.get(&sub.bucket)
                && owner_user != peer.user
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rejection frame on unauthorized user bucket subscribe"
                )]
                let _ = stream
                    .send_frame(Bytes::from(
                        DropStreamFrame::Unauthorized.to_canonical_bytes(),
                    ))
                    .await;
                stream.close().await;
                return Ok(());
            }
        }

        // Sweep expired items first so watermarks reflect live retained ranges accurately.
        let _ = self.sweep_expired_drop_items().await?;

        // Deduplicate requested buckets (prevents 256x subscriber fan-out amplification!).
        let mut dedup_subs: Vec<DropSubscribeCursor> = Vec::new();
        let mut unique_buckets: BTreeSet<DropBucketId> = BTreeSet::new();
        for sub in subscriptions {
            if unique_buckets.insert(sub.bucket) {
                dedup_subs.push(sub);
            }
        }

        let custodian_boot_epoch = self.current_boot_epoch()?;
        let (tx, mut rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);

        // Register subscriber BEFORE snapshotting backlog to avoid missing concurrent puts.
        let maybe_subscribed = {
            let mut st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            if let Some(custodian) = st.custodian.as_mut() {
                let sub_id = custodian.register_subscriber(parent_domain, &unique_buckets, tx);
                let mut watermarks = Vec::with_capacity(dedup_subs.len());
                let mut backlog = Vec::new();
                for sub in &dedup_subs {
                    let start_after = match sub.cursor {
                        DropCursorState::Fresh => 0,
                        DropCursorState::Anchored {
                            custodian_boot_epoch: known_epoch,
                            ..
                        } if known_epoch != custodian_boot_epoch => 0,
                        DropCursorState::Anchored { last_seq, .. } => last_seq,
                    };
                    watermarks.push(custodian.bucket_watermark_for_cursor(
                        parent_domain,
                        sub.bucket,
                        start_after,
                    ));
                    if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
                        for (&(p, b, _seq), meta) in custodian.stored_items.range(
                            (parent_domain, sub.bucket, start_seq)
                                ..=(parent_domain, sub.bucket, NonZeroU64::MAX),
                        ) {
                            if p != parent_domain || b != sub.bucket {
                                break;
                            }
                            if meta.parent_domain == parent_domain {
                                backlog.push(meta.clone());
                            }
                        }
                    }
                }
                Some((sub_id, watermarks, backlog))
            } else {
                None
            }
        };
        let Some((sub_id, watermarks, backlog_metas)) = maybe_subscribed else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort rejection frame when node has no custodian state"
            )]
            let _ = stream
                .send_frame(Bytes::from(
                    DropStreamFrame::Unauthorized.to_canonical_bytes(),
                ))
                .await;
            stream.close().await;
            return Ok(());
        };
        let _sub_guard = SubscriberGuard {
            fabric: self,
            sub_id,
        };

        let hello = DropStreamFrame::Hello {
            custodian_boot_epoch,
            watermarks,
        };
        if stream
            .send_frame(Bytes::from(hello.to_canonical_bytes()))
            .await
            .is_err()
        {
            stream.close().await;
            return Ok(());
        }

        let mut sent_high: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        for meta in backlog_metas {
            if let Some(raw) = self.node.get_raw_blob_chunk(meta.chunk_id).await?
                && let Ok(envelope) = DropEnvelopeV1::from_canonical_bytes(&raw)
            {
                let frame = DropStreamFrame::Item {
                    bucket: meta.bucket,
                    seq: meta.seq,
                    envelope: Box::new(envelope),
                };
                if stream
                    .send_frame(Bytes::from(frame.to_canonical_bytes()))
                    .await
                    .is_err()
                {
                    stream.close().await;
                    return Ok(());
                }
                sent_high.insert(meta.bucket, meta.seq.get());
            }
        }

        // Event-driven live push loop (ZERO polling!) + disconnect detection + live revocation cutoff!
        loop {
            tokio::select! {
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    // Live authorization cutoff: stop pushing immediately if member revoked or device retired!
                    if !self.node.is_device_active(peer)?
                        || self.node.effective_role(parent_domain, peer.user)?.is_none()
                    {
                        break;
                    }
                    if let DropStreamFrame::Item { bucket, seq, .. } = &frame {
                        if sent_high.get(bucket).copied().unwrap_or(0) >= seq.get() {
                            continue;
                        }
                        sent_high.insert(*bucket, seq.get());
                    }
                    if stream
                        .send_frame(Bytes::from(frame.to_canonical_bytes()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                client_read = stream.recv_frame() => {
                    // Any client EOF/close immediately frees this stream & RAII subscriber guard!
                    match client_read {
                        Ok(None) | Err(_) => break,
                        Ok(Some(_)) => {}
                    }
                }
            }
        }

        stream.close().await;
        Ok(())
    }

    /// Client `Drop(Put)` to one custodian over authenticated `PeerLink`.
    /// Verifies `verified.caps().storage_class != Ephemeral`, `DurableAckV1` signer (`ack_node ==
    /// verified.peer()`), blind bucket scope, and envelope digest.
    pub async fn drop_put(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let envelope_bytes = envelope.to_canonical_bytes();
        let envelope_digest = derive_content_hash(&envelope_bytes);
        // Authenticate custodian FIRST and verify membership in `parent_domain` BEFORE
        // sending any blind envelope or bucket ID (prevents cross-Space metadata leakage!).
        let (verified, stream) = self.open_authenticated_peer_stream(custodian).await?;
        if self
            .node
            .effective_role(parent_domain, verified.peer().user)?
            .is_none()
        {
            stream.close().await;
            return Ok(DropPutDecision::Unauthorized);
        }
        let req = crate::wire::PeerLinkReq::DropPut {
            parent_domain,
            bucket,
            envelope: Box::new(envelope),
            ttl_ms,
        };
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?;
        let resp_bytes = stream
            .recv_frame()
            .await
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?
            .ok_or_else(|| {
                crate::engine::FabricError::Transport("drop put stream closed before reply".into())
            })?;
        stream.close().await;
        let resp = crate::wire::PeerLinkResp::from_canonical_bytes(&resp_bytes)
            .map_err(node_substrate::KernelError::from)?;
        match resp {
            crate::wire::PeerLinkResp::DropPutOk {
                ack,
                seq,
                custodian_boot_epoch,
            } => {
                if verified.caps().storage_class == StorageClass::Ephemeral {
                    return Ok(DropPutDecision::Rejected);
                }
                let Some(verified_ack) =
                    verify_drop_put_ack(*ack, verified.peer(), bucket, envelope_digest)
                else {
                    return Ok(DropPutDecision::Rejected);
                };
                Ok(DropPutDecision::Accepted {
                    ack: Box::new(verified_ack),
                    seq,
                    custodian_boot_epoch,
                })
            }
            crate::wire::PeerLinkResp::Unauthorized => Ok(DropPutDecision::Unauthorized),
            crate::wire::PeerLinkResp::DropQuotaExceeded => Ok(DropPutDecision::QuotaExceeded),
            _ => Ok(DropPutDecision::Rejected),
        }
    }

    /// Seals and sends a sharded RFC 9180 HPKE `drop-user` onboarding/grant/approval payload to `recipient`.
    pub async fn send_user_drop_hpke(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        recipient: UserId,
        payload: &UserDropPayloadV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let recipient_devices = self.node.user_active_device_hpke_keys(recipient)?;
        let signer = self.node.local_device()?;
        let env = self.node.env();
        let user_env = DropUserEnvelopeV1::seal(
            parent_domain,
            recipient,
            &recipient_devices,
            payload,
            &signer,
            |buf| env.fill_random(buf),
        )
        .map_err(node_substrate::KernelError::from)?;
        let bucket = derive_user_drop_bucket(parent_domain, recipient);
        self.drop_put(
            custodian,
            parent_domain,
            bucket,
            DropEnvelopeV1::UserPayload(user_env),
            ttl_ms,
        )
        .await
    }

    /// Opens a zero-polling long-lived `Drop(Subscribe)` push stream to `custodian`,
    /// awaits the initial `Hello` (immediately detecting any `boot_epoch` change or `seq` gap
    /// and triggering fallback `Sync`), and spawns the push receiver task.
    pub async fn subscribe_drop(
        self: &std::sync::Arc<Self>,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        buckets: Vec<DropBucketId>,
    ) -> Result<tokio::task::JoinHandle<()>, crate::engine::FabricError> {
        let (_verified, stream) = self.open_authenticated_peer_stream(custodian).await?;
        let subscriptions: Vec<DropSubscribeCursor> = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            buckets
                .iter()
                .map(|&bucket| DropSubscribeCursor {
                    bucket,
                    cursor: st
                        .cursors
                        .get(&(custodian, bucket))
                        .copied()
                        .unwrap_or_default(),
                })
                .collect()
        };
        let req = crate::wire::PeerLinkReq::DropSubscribe {
            parent_domain,
            subscriptions,
        };
        stream
            .send_frame(Bytes::from(req.to_canonical_bytes()))
            .await
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?;

        // Synchronously await initial Hello so boot_epoch / gap detection completes immediately!
        let hello_bytes = stream
            .recv_frame()
            .await
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?
            .ok_or_else(|| {
                crate::engine::FabricError::Transport("drop subscribe closed before hello".into())
            })?;
        let subscribed_set: BTreeSet<DropBucketId> = buckets.iter().copied().collect();
        let hello = DropStreamFrame::from_canonical_bytes(&hello_bytes)
            .map_err(node_substrate::KernelError::from)?;
        let custodian_boot_epoch = match hello {
            DropStreamFrame::Hello {
                custodian_boot_epoch,
                watermarks,
            } => {
                self.process_drop_hello(
                    custodian,
                    custodian_boot_epoch,
                    &watermarks,
                    &subscribed_set,
                )
                .await?;
                custodian_boot_epoch
            }
            DropStreamFrame::Unauthorized => return Err(crate::engine::FabricError::Unauthorized),
            DropStreamFrame::Item { .. } => {
                return Err(crate::engine::FabricError::Transport(
                    "unexpected item before drop hello".into(),
                ));
            }
        };

        let fabric = std::sync::Arc::clone(self);
        let handle = tokio::spawn(async move {
            while let Ok(Some(bytes)) = stream.recv_frame().await {
                let Ok(DropStreamFrame::Item {
                    bucket,
                    seq,
                    envelope,
                }) = DropStreamFrame::from_canonical_bytes(&bytes)
                else {
                    break;
                };
                // Reject unsolicited items for buckets not in this subscription!
                if !subscribed_set.contains(&bucket) {
                    break;
                }
                // NEVER skip an unpersisted item (`seq = N`) and advance cursor on `N+1`!
                // Any transient/full-queue/lock failure breaks & closes the stream so reconnect retries `N`.
                if fabric
                    .handle_inbound_drop_item(
                        custodian,
                        custodian_boot_epoch,
                        bucket,
                        seq,
                        *envelope,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            stream.close().await;
        });
        Ok(handle)
    }

    async fn process_drop_hello(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        watermarks: &[DropBucketWatermark],
        subscribed_buckets: &BTreeSet<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        let mut cursor_ops = Vec::new();
        let mut staged_cursors = Vec::new();
        let mut gap_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut gap_events = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for wm in watermarks {
                if !subscribed_buckets.contains(&wm.bucket) {
                    continue;
                }
                let prev = st
                    .cursors
                    .get(&(custodian, wm.bucket))
                    .copied()
                    .unwrap_or_default();
                let prev_last_seq = prev.last_seq();
                let prev_boot_epoch = prev.boot_epoch();
                let boot_changed =
                    prev_boot_epoch.is_some_and(|epoch| epoch != custodian_boot_epoch);
                let latest_seq = wm.range.latest_seq();
                let min_available = wm.range.min_available_seq();
                // Detect ALL gap cases:
                // 1. Live watermark trimmed past `prev_last_seq + 1`
                // 2. Bucket emptied after expiry while `latest_seq > prev_last_seq`
                // 3. Same `boot_epoch` rollback (`latest_seq < prev_last_seq`)
                let seq_gap = match wm.range {
                    DropBucketRange::Retained { min_available, .. }
                        if prev_last_seq.saturating_add(1) < min_available.get() =>
                    {
                        true
                    }
                    DropBucketRange::Empty { latest_seq } if latest_seq > prev_last_seq => true,
                    _ => !boot_changed && latest_seq < prev_last_seq,
                };

                if boot_changed || seq_gap {
                    let observed_seq = min_available.map_or(latest_seq, NonZeroU64::get);
                    let expected_seq =
                        NonZeroU64::new(prev_last_seq.saturating_add(1)).unwrap_or(NonZeroU64::MAX);
                    gap_events.push(crate::facade::FabricEvent::DropGapDetected {
                        custodian,
                        bucket: wm.bucket,
                        prev_boot_epoch,
                        new_boot_epoch: custodian_boot_epoch,
                        expected_seq,
                        observed_seq,
                    });
                    if let Some(&dom) = st.bucket_domain_map.get(&wm.bucket) {
                        gap_domains.insert(dom);
                    }
                }

                let next_last_seq = if boot_changed {
                    0
                } else if let DropBucketRange::Retained { min_available, .. } = wm.range
                    && prev_last_seq.saturating_add(1) < min_available.get()
                {
                    min_available.get().saturating_sub(1)
                } else if matches!(wm.range, DropBucketRange::Empty { .. })
                    && latest_seq > prev_last_seq
                {
                    latest_seq
                } else if !boot_changed && latest_seq < prev_last_seq {
                    min_available.map_or(0, |m| m.get().saturating_sub(1))
                } else {
                    prev_last_seq
                };
                let next_cursor = DropCursorState::Anchored {
                    custodian_boot_epoch,
                    last_seq: next_last_seq,
                };
                if next_cursor != prev {
                    staged_cursors.push(((custodian, wm.bucket), next_cursor));
                    cursor_ops.push(FabricKvOp::Put {
                        bucket: FabricBucket::DropCursors as u8,
                        key: drop_cursor_kv_key(custodian, wm.bucket),
                        value: Bytes::from(next_cursor.to_canonical_bytes()),
                    });
                }
            }
        }

        // Persist-Before-Commit: atomically commit cursor updates AND durable gap-sync domains
        // to FabricKv FIRST so any partition/reboot during fallback Sync never loses gap recovery!
        for &domain in &gap_domains {
            cursor_ops.push(FabricKvOp::Put {
                bucket: FabricBucket::DropGapSync as u8,
                key: domain.as_bytes().to_vec(),
                value: Bytes::from_static(&[1]),
            });
        }
        if !cursor_ops.is_empty() {
            self.node.fabric_kv().commit(cursor_ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for (k, v) in staged_cursors {
                    st.cursors.insert(k, v);
                }
                for &domain in &gap_domains {
                    st.pending_gap_sync_domains.insert(domain);
                }
            }
        }

        for ev in gap_events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(ev);
        }
        // Fallback Sync on boot_epoch change or seq gap! Clear durable marker ONLY on actual success.
        if !gap_domains.is_empty() {
            let peers = self.known_peers_snapshot();
            for domain in gap_domains {
                let mut synced_any = false;
                for &peer in &peers {
                    if self.sync_with_peer(peer, domain).await.is_ok() {
                        synced_any = true;
                    }
                }
                if synced_any {
                    self.clear_drop_gap_sync_domain(domain).await?;
                }
            }
        }
        Ok(())
    }

    async fn apply_user_drop_envelope(
        &self,
        user_env: &DropUserEnvelopeV1,
    ) -> Result<UserPayloadApplyOutcome, crate::engine::FabricError> {
        // Authenticate `uploader` is an active device in `Kernel.users` AND active member of `parent_domain`!
        if !self.node.is_device_active(user_env.uploader)?
            || self
                .node
                .effective_role(user_env.parent_domain, user_env.uploader.user)?
                .is_none()
        {
            return Ok(UserPayloadApplyOutcome::Rejected);
        }
        let local_dev = self.node.local_device()?;
        let Ok(payload) = user_env.open_for_device(&local_dev) else {
            return Ok(UserPayloadApplyOutcome::Rejected);
        };

        match &payload {
            UserDropPayloadV1::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls,
                phase_secrets,
                ..
            } => {
                // Strict structural & parent-domain binding BEFORE applying anything!
                if *parent_domain != user_env.parent_domain || domain_controls.is_empty() {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                if domain_controls.iter().any(|dc| dc.domain != *child_domain) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                let first_is_matching_child_genesis = matches!(
                    &domain_controls[0].op,
                    DomainControlOp::Genesis { spec, .. }
                        if spec.domain == *child_domain
                            && spec.parent_domain() == Some(user_env.parent_domain)
                );
                if !first_is_matching_child_genesis {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                // Atomic pure dry-run BEFORE committing any state!
                // Verifies the entire control chain AND confirms `uploader` is genuinely a
                // Manager/Owner of `child_domain` with ZERO partial mutation on unauthorized invites.
                let preview_role = match self.node.preview_domain_controls_effective_role(
                    *child_domain,
                    domain_controls,
                    user_env.uploader.user,
                ) {
                    Ok(role) => role,
                    Err(NodeError::Kernel(
                        node_substrate::KernelError::UnknownDomain
                        | node_substrate::KernelError::InvalidControlChain
                        | node_substrate::KernelError::MissingParentControlAnchor,
                    )) => return Ok(UserPayloadApplyOutcome::PendingDependency),
                    Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                        return Err(err.into());
                    }
                    Err(_) => return Ok(UserPayloadApplyOutcome::Rejected),
                };
                if !preview_role.is_some_and(Role::is_manager_or_owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                let mut made_progress = false;
                for dc in domain_controls {
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            made_progress = true;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "watch channel may have no subscribers"
                            )]
                            let _ = self.events_tx.send(
                                crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: *child_domain,
                                    head,
                                },
                            );
                        }
                        Err(NodeError::Kernel(
                            node_substrate::KernelError::UnknownDomain
                            | node_substrate::KernelError::InvalidControlChain
                            | node_substrate::KernelError::MissingParentControlAnchor,
                        )) => return Ok(UserPayloadApplyOutcome::PendingDependency),
                        Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                            return Err(err.into());
                        }
                        Err(_) => return Ok(UserPayloadApplyOutcome::Rejected),
                    }
                }

                // Re-verify post-commit effective role as defense-in-depth before registering secrets.
                let uploader_child_role = self
                    .node
                    .effective_role(*child_domain, user_env.uploader.user)?;
                if !uploader_child_role.is_some_and(Role::is_manager_or_owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                // Collect valid control IDs actually present on `child_domain`; NEVER register
                // secrets for unknown phases or overwrite existing `(child_domain, cid)` secrets!
                let valid_cids: BTreeSet<DomainControlId> = self
                    .node
                    .domain_control_records(*child_domain)?
                    .into_iter()
                    .map(|dc| dc.control_id())
                    .collect();
                for (&cid, sec) in phase_secrets {
                    if !valid_cids.contains(&cid) {
                        continue;
                    }
                    if self.node.domain_phase_secret(*child_domain, cid)?.is_some() {
                        // Write-once immutability: never overwrite an already-registered PhaseSecret!
                        continue;
                    }
                    if self
                        .node
                        .register_phase_secret(*child_domain, cid, sec.clone())
                        .await
                        .is_err()
                    {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }
                self.refresh_or_leave_domain_topic(*child_domain).await?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied { made_progress })
            }
            UserDropPayloadV1::WriteGrantDelivery {
                domain,
                control_record,
            } => {
                // Enforce strict domain binding!
                if control_record.domain != *domain {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                match self
                    .node
                    .apply_domain_control((**control_record).clone())
                    .await
                {
                    Ok(head) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ =
                            self.events_tx
                                .send(crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: *domain,
                                    head,
                                });
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = self.events_tx.send(
                            crate::facade::FabricEvent::DropUserPayloadReceived {
                                parent_domain: user_env.parent_domain,
                                uploader: user_env.uploader,
                                payload: Box::new(payload),
                            },
                        );
                        Ok(UserPayloadApplyOutcome::Applied {
                            made_progress: true,
                        })
                    }
                    Err(NodeError::Kernel(
                        node_substrate::KernelError::UnknownDomain
                        | node_substrate::KernelError::InvalidControlChain
                        | node_substrate::KernelError::MissingParentControlAnchor,
                    )) => Ok(UserPayloadApplyOutcome::PendingDependency),
                    Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => Err(err.into()),
                    Err(_) => Ok(UserPayloadApplyOutcome::Rejected),
                }
            }
            UserDropPayloadV1::GovernanceProposal { .. } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied {
                    made_progress: false,
                })
            }
            UserDropPayloadV1::PhaseSecretUpdate {
                domain,
                domain_controls,
                phase_secrets,
            } => {
                if domain_controls.iter().any(|dc| dc.domain != *domain) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                // Verify strict parent_domain binding BEFORE applying ANY domain_controls!
                // A `PhaseSecretUpdate` delivered via `user_env.parent_domain` may ONLY target
                // `user_env.parent_domain` itself (root) or a managed child whose `parent_domain == user_env.parent_domain`.
                let existing_dom = self.node.domain_state(*domain)?;
                let genesis_parent_ok = match &existing_dom {
                    Some(dom_state) => match dom_state.genesis().topology {
                        DomainTopology::ManagedChild { parent_domain, .. } => {
                            parent_domain == user_env.parent_domain
                        }
                        DomainTopology::Root => *domain == user_env.parent_domain,
                    },
                    None => match domain_controls.first().map(|dc| &dc.op) {
                        Some(DomainControlOp::Genesis { spec, .. }) => {
                            spec.domain == *domain
                                && match spec.topology {
                                    DomainTopology::ManagedChild { parent_domain, .. } => {
                                        parent_domain == user_env.parent_domain
                                    }
                                    DomainTopology::Root => *domain == user_env.parent_domain,
                                }
                        }
                        _ => return Ok(UserPayloadApplyOutcome::PendingDependency),
                    },
                };
                if !genesis_parent_ok {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                // Only the Domain Owner rotates & distributes PhaseSecrets (plus L1 verifies phase_secret_commit).
                if !domain_controls.is_empty() {
                    let preview_role = match self.node.preview_domain_controls_effective_role(
                        *domain,
                        domain_controls,
                        user_env.uploader.user,
                    ) {
                        Ok(role) => role,
                        Err(NodeError::Kernel(
                            node_substrate::KernelError::UnknownDomain
                            | node_substrate::KernelError::InvalidControlChain
                            | node_substrate::KernelError::MissingParentControlAnchor,
                        )) => return Ok(UserPayloadApplyOutcome::PendingDependency),
                        Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                            return Err(err.into());
                        }
                        Err(_) => return Ok(UserPayloadApplyOutcome::Rejected),
                    };
                    if preview_role != Some(Role::Owner) {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                } else {
                    let role = self.node.effective_role(*domain, user_env.uploader.user)?;
                    if role != Some(Role::Owner) {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }

                let mut made_progress = false;
                for dc in domain_controls {
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            made_progress = true;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "watch channel may have no subscribers"
                            )]
                            let _ = self.events_tx.send(
                                crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: *domain,
                                    head,
                                },
                            );
                        }
                        Err(NodeError::Kernel(
                            node_substrate::KernelError::UnknownDomain
                            | node_substrate::KernelError::InvalidControlChain
                            | node_substrate::KernelError::MissingParentControlAnchor,
                        )) => return Ok(UserPayloadApplyOutcome::PendingDependency),
                        Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                            return Err(err.into());
                        }
                        Err(_) => return Ok(UserPayloadApplyOutcome::Rejected),
                    }
                }

                // Re-verify post-commit authority & parent binding before registering phase secrets.
                if let Some(dom_state) = self.node.domain_state(*domain)? {
                    let parent_ok = match dom_state.genesis().topology {
                        DomainTopology::ManagedChild { parent_domain, .. } => {
                            parent_domain == user_env.parent_domain
                        }
                        DomainTopology::Root => *domain == user_env.parent_domain,
                    };
                    if !parent_ok {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }
                if self.node.effective_role(*domain, user_env.uploader.user)? != Some(Role::Owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                let valid_cids: BTreeSet<DomainControlId> = self
                    .node
                    .domain_control_records(*domain)?
                    .into_iter()
                    .map(|dc| dc.control_id())
                    .collect();
                for (&cid, sec) in phase_secrets {
                    if !valid_cids.contains(&cid) {
                        continue;
                    }
                    if self.node.domain_phase_secret(*domain, cid)?.is_some() {
                        continue;
                    }
                    // L1 verifies cryptographic `phase_secret_commit`; reject forged secrets cleanly.
                    if self
                        .node
                        .register_phase_secret(*domain, cid, sec.clone())
                        .await
                        .is_err()
                    {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                    made_progress = true;
                }
                self.refresh_or_leave_domain_topic(*domain).await?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied { made_progress })
            }
        }
    }

    async fn handle_inbound_drop_item(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        envelope: DropEnvelopeV1,
    ) -> Result<(), crate::engine::FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;

        let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
        let prev_last_seq = prev.last_seq();
        let prev_boot_epoch = prev.boot_epoch();
        if prev_boot_epoch == Some(custodian_boot_epoch) && seq.get() <= prev_last_seq {
            return Ok(());
        }

        // Detect live sequence gap -> emit event & defer fallback Sync until `_recv_gate` is released
        // (avoids reentrant self-deadlock when `sync_with_peer` calls `drain_pending_dependencies`).
        let expected_seq =
            NonZeroU64::new(prev_last_seq.saturating_add(1)).unwrap_or(NonZeroU64::MAX);
        let gap_sync_domain = if seq > expected_seq {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::DropGapDetected {
                    custodian,
                    bucket,
                    prev_boot_epoch,
                    new_boot_epoch: custodian_boot_epoch,
                    expected_seq,
                    observed_seq: seq.get(),
                });
            self.drop
                .lock()
                .ok()
                .and_then(|st| st.bucket_domain_map.get(&bucket).copied())
        } else {
            None
        };

        let next_cursor = DropCursorState::Anchored {
            custodian_boot_epoch,
            last_seq: seq.get(),
        };
        let cursor_op = FabricKvOp::Put {
            bucket: FabricBucket::DropCursors as u8,
            key: drop_cursor_kv_key(custodian, bucket),
            value: Bytes::from(next_cursor.to_canonical_bytes()),
        };

        let item_id = envelope.item_id();
        let has_pending_capacity = self
            .drop
            .lock()
            .map(|st| {
                st.pending_deps.contains_key(&item_id)
                    || st.pending_deps.len() < MAX_PENDING_DEP_QUEUE
            })
            .unwrap_or(false);

        let mut made_progress = false;
        match envelope {
            DropEnvelopeV1::DomainRecord(rec) => {
                let dom = rec.context.domain;
                let obj = rec.context.object;
                let mut staged_pending: Option<DropPendingEntry> = None;

                // Single ACID L2 transaction binding Admit | PendingDependency | DeterministicallyRejected
                // with durable cursor advance (ZERO head-of-line blocking!).
                // If PendingDependency queue is FULL, commits NEITHER pending nor cursor -> zero silent loss!
                let outcome = self
                    .node
                    .admit_record_with_outcome_ops(
                        rec.clone(),
                        node_substrate::AdmissionOrigin::Remote,
                        |outcome| match outcome {
                            node_substrate::AcceptOutcome::PendingDependency { .. } => {
                                if has_pending_capacity {
                                    let entry = DropPendingEntry {
                                        item_id,
                                        bucket,
                                        envelope: DropEnvelopeV1::DomainRecord(rec),
                                    };
                                    let encoded = Bytes::from(entry.to_canonical_bytes());
                                    staged_pending = Some(entry);
                                    vec![
                                        cursor_op.clone(),
                                        FabricKvOp::Put {
                                            bucket: FabricBucket::PendingDeps as u8,
                                            key: item_id.as_bytes().to_vec(),
                                            value: encoded,
                                        },
                                    ]
                                } else {
                                    Vec::new()
                                }
                            }
                            node_substrate::AcceptOutcome::Admitted { .. }
                            | node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                            | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                vec![cursor_op.clone()]
                            }
                        },
                    )
                    .await?;

                if matches!(
                    outcome,
                    node_substrate::AcceptOutcome::PendingDependency { .. }
                ) && !has_pending_capacity
                {
                    return Err(crate::engine::FabricError::Transport(
                        "pending dependency queue full".into(),
                    ));
                }

                if let Ok(mut st) = self.drop.lock() {
                    st.cursors.insert((custodian, bucket), next_cursor);
                    if let Some(pending_entry) = staged_pending {
                        st.pending_deps.insert(item_id, pending_entry);
                    }
                }
                if let node_substrate::AcceptOutcome::Admitted { record_id, .. } = outcome {
                    made_progress = true;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "watch channel may have no subscribers"
                    )]
                    let _ = self
                        .events_tx
                        .send(crate::facade::FabricEvent::RecordAccepted {
                            domain: dom,
                            object: obj,
                            record_id,
                        });
                }
            }
            DropEnvelopeV1::DomainControl(dc) => {
                let dom = dc.domain;
                match self
                    .node
                    .apply_domain_control_with_fabric_ops(dc.clone(), vec![cursor_op.clone()])
                    .await
                {
                    Ok(head) => {
                        made_progress = true;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort topic refresh/leave after drop domain control"
                        )]
                        let _ = self.refresh_or_leave_domain_topic(dom).await;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ =
                            self.events_tx
                                .send(crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: dom,
                                    head,
                                });
                    }
                    Err(NodeError::Kernel(
                        node_substrate::KernelError::UnknownDomain
                        | node_substrate::KernelError::InvalidControlChain
                        | node_substrate::KernelError::MissingParentControlAnchor,
                    )) => {
                        if !has_pending_capacity {
                            return Err(crate::engine::FabricError::Transport(
                                "pending dependency queue full".into(),
                            ));
                        }
                        let pending_entry = DropPendingEntry {
                            item_id,
                            bucket,
                            envelope: DropEnvelopeV1::DomainControl(dc),
                        };
                        let ops = vec![
                            cursor_op,
                            FabricKvOp::Put {
                                bucket: FabricBucket::PendingDeps as u8,
                                key: item_id.as_bytes().to_vec(),
                                value: Bytes::from(pending_entry.to_canonical_bytes()),
                            },
                        ];
                        self.node.fabric_kv().commit(ops).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                            st.pending_deps.insert(item_id, pending_entry);
                        }
                    }
                    Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                        // Transient storage/lock error: NEVER advance cursor or drop item!
                        return Err(err.into());
                    }
                    Err(_) => {
                        // Deterministically invalid control record -> advance cursor without HOL stall.
                        self.node.fabric_kv().commit(vec![cursor_op]).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    }
                }
            }
            DropEnvelopeV1::UserPayload(user_env) => {
                match self.apply_user_drop_envelope(&user_env).await? {
                    UserPayloadApplyOutcome::Applied {
                        made_progress: prog,
                    } => {
                        made_progress = prog;
                        self.node.fabric_kv().commit(vec![cursor_op]).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    }
                    UserPayloadApplyOutcome::PendingDependency => {
                        if !has_pending_capacity {
                            return Err(crate::engine::FabricError::Transport(
                                "pending dependency queue full".into(),
                            ));
                        }
                        let pending_entry = DropPendingEntry {
                            item_id,
                            bucket,
                            envelope: DropEnvelopeV1::UserPayload(user_env),
                        };
                        let ops = vec![
                            cursor_op,
                            FabricKvOp::Put {
                                bucket: FabricBucket::PendingDeps as u8,
                                key: item_id.as_bytes().to_vec(),
                                value: Bytes::from(pending_entry.to_canonical_bytes()),
                            },
                        ];
                        self.node.fabric_kv().commit(ops).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                            st.pending_deps.insert(item_id, pending_entry);
                        }
                    }
                    UserPayloadApplyOutcome::Rejected => {
                        // Deterministically unauthorized/not-for-this-device -> advance cursor cleanly.
                        self.node.fabric_kv().commit(vec![cursor_op]).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    }
                }
            }
        }

        if made_progress {
            let _ = self.drain_pending_dependencies_unlocked().await?;
        }
        // Release `_recv_gate` BEFORE any network `sync_with_peer` (which calls `drain_pending_dependencies`)
        // to eliminate reentrant self-deadlock and avoid holding the local receive gate across network I/O.
        drop(_recv_gate);

        if let Some(domain) = gap_sync_domain {
            self.node
                .fabric_kv()
                .commit(vec![FabricKvOp::Put {
                    bucket: FabricBucket::DropGapSync as u8,
                    key: domain.as_bytes().to_vec(),
                    value: Bytes::from_static(&[1]),
                }])
                .await?;
            if let Ok(mut st) = self.drop.lock() {
                st.pending_gap_sync_domains.insert(domain);
            }
            let mut synced_any = false;
            for peer in self.known_peers_snapshot() {
                if self.sync_with_peer(peer, domain).await.is_ok() {
                    synced_any = true;
                }
            }
            if synced_any {
                self.clear_drop_gap_sync_domain(domain).await?;
            }
        }
        Ok(())
    }

    /// Re-enters L1 `Kernel::accept_record` / `apply_domain_control` / `apply_user_drop_envelope`
    /// for all durably staged `PendingDependency` items in a fixed-point loop until no more
    /// dependencies unblock (supports reverse chains up to `MAX_PENDING_DEP_QUEUE`).
    pub async fn drain_pending_dependencies(&self) -> Result<usize, crate::engine::FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;
        self.drain_pending_dependencies_unlocked().await
    }

    async fn drain_pending_dependencies_unlocked(
        &self,
    ) -> Result<usize, crate::engine::FabricError> {
        let mut admitted_total: usize = 0;
        for _ in 0..=MAX_PENDING_DEP_QUEUE {
            let entries: Vec<DropPendingEntry> = self.pending_drop_dependencies();
            if entries.is_empty() {
                break;
            }
            let mut progressed = false;
            for entry in entries {
                let del_op = FabricKvOp::Delete {
                    bucket: FabricBucket::PendingDeps as u8,
                    key: entry.item_id.as_bytes().to_vec(),
                };
                match entry.envelope {
                    DropEnvelopeV1::DomainRecord(rec) => {
                        let dom = rec.context.domain;
                        let obj = rec.context.object;
                        let outcome = self
                            .node
                            .admit_record_with_outcome_ops(
                                rec,
                                node_substrate::AdmissionOrigin::Remote,
                                |out| match out {
                                    node_substrate::AcceptOutcome::Admitted { .. }
                                    | node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                                    | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                        vec![del_op.clone()]
                                    }
                                    node_substrate::AcceptOutcome::PendingDependency { .. } => {
                                        Vec::new()
                                    }
                                },
                            )
                            .await?;
                        match outcome {
                            node_substrate::AcceptOutcome::Admitted { record_id, .. } => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                                admitted_total = admitted_total.saturating_add(1);
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(
                                    crate::facade::FabricEvent::RecordAccepted {
                                        domain: dom,
                                        object: obj,
                                        record_id,
                                    },
                                );
                            }
                            node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                            | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                            }
                            node_substrate::AcceptOutcome::PendingDependency { .. } => {}
                        }
                    }
                    DropEnvelopeV1::DomainControl(dc) => {
                        let dom = dc.domain;
                        match self
                            .node
                            .apply_domain_control_with_fabric_ops(dc, vec![del_op.clone()])
                            .await
                        {
                            Ok(head) => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                                admitted_total = admitted_total.saturating_add(1);
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort topic refresh/leave after pending domain control drain"
                                )]
                                let _ = self.refresh_or_leave_domain_topic(dom).await;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(
                                    crate::facade::FabricEvent::DomainControlUpdated {
                                        domain: dom,
                                        head,
                                    },
                                );
                            }
                            Err(NodeError::Kernel(
                                node_substrate::KernelError::UnknownDomain
                                | node_substrate::KernelError::InvalidControlChain
                                | node_substrate::KernelError::MissingParentControlAnchor,
                            )) => {}
                            Err(err @ (NodeError::Hal(_) | NodeError::Locked)) => {
                                return Err(err.into());
                            }
                            Err(_) => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                            }
                        }
                    }
                    DropEnvelopeV1::UserPayload(user_env) => {
                        match self.apply_user_drop_envelope(&user_env).await? {
                            UserPayloadApplyOutcome::Applied { made_progress } => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                if made_progress {
                                    progressed = true;
                                    admitted_total = admitted_total.saturating_add(1);
                                }
                            }
                            UserPayloadApplyOutcome::PendingDependency => {}
                            UserPayloadApplyOutcome::Rejected => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                            }
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(admitted_total)
    }

    // ==================== Separated `OfflineDeliveryObligation` ====================

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit domain, parent, blind bucket, optional object, recipients, and custodian quorum K"
    )]
    pub async fn register_offline_obligation(
        &self,
        obligation_id: RecordId,
        domain: AccessDomainId,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        object: Option<ObjectId>,
        expected_recipients: BTreeSet<UserId>,
        required_custodians: NonZeroU8,
    ) -> Result<OfflineDeliveryObligation, crate::engine::FabricError> {
        if expected_recipients.is_empty() {
            return Err(KernelError::Decode(DecodeError::InvalidValue).into());
        }
        let obl = OfflineDeliveryObligation {
            obligation_id,
            domain,
            parent_domain,
            bucket,
            object,
            expected_recipients,
            delivered_recipients: BTreeSet::new(),
            required_custodians,
            state: OfflineDeliveryState::Pending {
                partial_coverages: BTreeMap::new(),
            },
        };
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Put {
                bucket: FabricBucket::OfflineObl as u8,
                key: obligation_id.as_bytes().to_vec(),
                value: Bytes::from(obl.to_canonical_bytes()),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.offline_obligations.insert(obligation_id, obl.clone());
        }
        Ok(obl)
    }

    pub fn offline_obligation(&self, obligation_id: RecordId) -> Option<OfflineDeliveryObligation> {
        self.drop
            .lock()
            .ok()
            .and_then(|st| st.offline_obligations.get(&obligation_id).cloned())
    }

    /// Selects up to `k` deadlock-free HRW custodians (excluding `self` & `Ephemeral`) and delivers
    /// `envelope` via `Drop(Put)`, merging verified `DurableAckV1`s with any existing active partial
    /// coverages and transitioning `Pending | DeliveryWindowExpired -> CustodianCovered` ONLY when
    /// `>= required_custodians` unique active custodians cover the obligation (with atomic re-read merge
    /// preventing lost updates against concurrent `RecipientDelivered`).
    pub async fn fulfill_offline_obligation_via_drop(
        &self,
        obligation_id: RecordId,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
        candidates: &[DropCandidate],
    ) -> Result<OfflineDeliveryState, crate::engine::FabricError> {
        let initial = self.offline_obligation(obligation_id).ok_or_else(|| {
            crate::engine::FabricError::Transport("unknown offline obligation".into())
        })?;
        if matches!(initial.state, OfflineDeliveryState::RecipientDelivered) {
            return Ok(initial.state);
        }

        let k = usize::from(initial.required_custodians.get());
        let selected = select_drop_custodians(
            initial.bucket,
            self.endpoint_id(),
            candidates,
            candidates.len(),
        );
        let boot_epoch = self.current_boot_epoch()?;
        let mut newly_acquired: BTreeMap<EndpointId, CustodianCoverage> = BTreeMap::new();
        for cand in selected {
            if let Ok(DropPutDecision::Accepted { ack, .. }) = self
                .drop_put(
                    cand.endpoint,
                    initial.parent_domain,
                    initial.bucket,
                    envelope.clone(),
                    ttl_ms,
                )
                .await
            {
                let mono_now = self.node.env().monotonic_ms();
                // Clamp sender-side trusted TTL to requested bound & MAX_DROP_TTL_MS!
                let effective_ttl = ack.ttl_ms().min(ttl_ms.as_non_zero());
                newly_acquired.insert(
                    cand.endpoint,
                    CustodianCoverage {
                        custodian: cand.endpoint,
                        remaining_ttl_ms: effective_ttl,
                        ack: *ack,
                        anchor_boot_epoch: boot_epoch,
                        anchor_mono_ms: mono_now,
                    },
                );
                if newly_acquired.len() >= k {
                    break;
                }
            }
        }

        // Re-read LIVE obligation AFTER network awaits to prevent clobbering concurrent RecipientDelivered!
        let mut latest = self.offline_obligation(obligation_id).ok_or_else(|| {
            crate::engine::FabricError::Transport("unknown offline obligation".into())
        })?;
        if matches!(latest.state, OfflineDeliveryState::RecipientDelivered) {
            return Ok(latest.state);
        }
        let now_mono = self.node.env().monotonic_ms();
        let mut merged = latest.active_coverages_reanchored(boot_epoch, now_mono);
        merged.extend(newly_acquired);
        let next_state = if merged.len() >= k {
            OfflineDeliveryState::CustodianCovered { coverages: merged }
        } else {
            match latest.state {
                OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                    OfflineDeliveryState::DeliveryWindowExpired {
                        partial_coverages: merged,
                    }
                }
                OfflineDeliveryState::Pending { .. }
                | OfflineDeliveryState::CustodianCovered { .. } => OfflineDeliveryState::Pending {
                    partial_coverages: merged,
                },
                OfflineDeliveryState::RecipientDelivered => {
                    OfflineDeliveryState::RecipientDelivered
                }
            }
        };
        latest.state = next_state.clone();
        self.persist_offline_obligation(latest).await?;
        Ok(next_state)
    }

    /// Evaluates Fail-Closed Monotonic TTL on all non-delivered offline obligations:
    /// if fewer than `required_custodians` remain active before `RecipientDelivered`,
    /// transitions explicitly to `DeliveryWindowExpired` (retaining any still-active partial
    /// coverages, dropping expired ones; Persist-Before-Commit; NEVER silently clears!).
    pub async fn refresh_offline_obligations(
        &self,
    ) -> Result<Vec<(RecordId, OfflineDeliveryState)>, crate::engine::FabricError> {
        let boot_epoch = self.current_boot_epoch()?;
        let now_mono = self.node.env().monotonic_ms();
        let mut staged_updates = Vec::new();
        let mut changed = Vec::new();
        let mut ops = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for obl in st.offline_obligations.values() {
                if matches!(obl.state, OfflineDeliveryState::RecipientDelivered) {
                    continue;
                }
                let mut updated = obl.clone();
                let surviving = updated.active_coverages_reanchored(boot_epoch, now_mono);
                let next_state = match &obl.state {
                    OfflineDeliveryState::CustodianCovered { .. } => {
                        if surviving.len() < usize::from(updated.required_custodians.get()) {
                            let expired_state = OfflineDeliveryState::DeliveryWindowExpired {
                                partial_coverages: surviving,
                            };
                            changed.push((updated.obligation_id, expired_state.clone()));
                            expired_state
                        } else {
                            OfflineDeliveryState::CustodianCovered {
                                coverages: surviving,
                            }
                        }
                    }
                    OfflineDeliveryState::Pending { .. } => OfflineDeliveryState::Pending {
                        partial_coverages: surviving,
                    },
                    OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                        OfflineDeliveryState::DeliveryWindowExpired {
                            partial_coverages: surviving,
                        }
                    }
                    OfflineDeliveryState::RecipientDelivered => continue,
                };
                if next_state != updated.state {
                    updated.state = next_state;
                    ops.push(FabricKvOp::Put {
                        bucket: FabricBucket::OfflineObl as u8,
                        key: updated.obligation_id.as_bytes().to_vec(),
                        value: Bytes::from(updated.to_canonical_bytes()),
                    });
                    staged_updates.push(updated);
                }
            }
        }

        // Persist-Before-Commit: commit durable KV FIRST, then commit in-memory state!
        if !ops.is_empty() {
            self.node.fabric_kv().commit(ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for obl in staged_updates {
                    st.offline_obligations.insert(obl.obligation_id, obl);
                }
            }
        }
        for (id, state) in &changed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                    obligation_id: *id,
                    state: state.clone(),
                });
        }
        Ok(changed)
    }

    /// Honest `Sync` feedback hook:
    /// - Requires `converged_in_shared`, `obl.object_in_scope(shared_objects)`, AND a verified
    ///   `DurableAckV1` signed by `verified.peer()` covering `shared_scope_root`!
    /// - If `verified.peer().user` is an `expected_recipient` of an obligation in `domain`,
    ///   marks that recipient delivered (reaching `RecipientDelivered` once all expected recipients sync).
    /// - If `verified.peer().user` is NOT an expected recipient:
    ///   * `StorageClass::Durable` (or `Intermittent`/`Ephemeral`) member peer **NEVER** satisfies
    ///     `OfflineDeliveryObligation`!
    ///   * Only `>= required_custodians` unique `StorageClass::AlwaysOn` peers with valid non-expired
    ///     `VerifiedDurableAck`s can transition `Pending | DeliveryWindowExpired -> CustodianCovered`
    ///     (preserving partial coverages across `k >= 2` AlwaysOn syncs!).
    #[allow(
        clippy::too_many_arguments,
        reason = "passes full verified Sync convergence proof (peer, caps, domain, shared AOI, root, ack)"
    )]
    pub(crate) async fn on_peer_sync_completed(
        &self,
        peer_endpoint: EndpointId,
        verified: VerifiedFabricPeerLink,
        domain: AccessDomainId,
        shared_objects: &ObjectScope,
        converged_in_shared: bool,
        shared_scope_root: ContentHash,
        verified_ack: Option<&VerifiedDurableAck>,
    ) -> Result<(), crate::engine::FabricError> {
        let Some(ack) = verified_ack else {
            return Ok(());
        };
        if !converged_in_shared
            || ack.ack_node() != verified.peer()
            || !matches!(ack.scope(), AckScope::Domain { domain: d, .. } if d == domain)
            || ack.frontier_root() != shared_scope_root
        {
            return Ok(());
        }

        let boot_epoch = self.current_boot_epoch()?;
        let now_mono = self.node.env().monotonic_ms();
        let clamped_ttl = DropTtlMs::clamped_non_zero(ack.ttl_ms()).as_non_zero();
        let mut staged_updates = Vec::new();
        let mut events = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for obl in st.offline_obligations.values() {
                if obl.domain != domain
                    || matches!(obl.state, OfflineDeliveryState::RecipientDelivered)
                    || !obl.object_in_scope(shared_objects)
                {
                    continue;
                }
                let mut updated = obl.clone();
                let mut dirty = false;
                if updated.expected_recipients.contains(&verified.peer().user) {
                    if updated.delivered_recipients.insert(verified.peer().user) {
                        dirty = true;
                    }
                    if updated
                        .expected_recipients
                        .is_subset(&updated.delivered_recipients)
                    {
                        updated.state = OfflineDeliveryState::RecipientDelivered;
                        events.push((updated.obligation_id, updated.state.clone()));
                        dirty = true;
                    }
                } else if verified.caps().storage_class == StorageClass::AlwaysOn {
                    // Only AlwaysOn peers may count toward CustodianCovered, respecting required_custodians
                    // and preserving partial coverages across multiple AlwaysOn peers!
                    let mut covs = updated.active_coverages_reanchored(boot_epoch, now_mono);
                    covs.insert(
                        peer_endpoint,
                        CustodianCoverage {
                            custodian: peer_endpoint,
                            remaining_ttl_ms: clamped_ttl,
                            ack: ack.clone(),
                            anchor_boot_epoch: boot_epoch,
                            anchor_mono_ms: now_mono,
                        },
                    );
                    let next_state = if covs.len() >= usize::from(updated.required_custodians.get())
                    {
                        OfflineDeliveryState::CustodianCovered { coverages: covs }
                    } else {
                        match updated.state {
                            OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                                OfflineDeliveryState::DeliveryWindowExpired {
                                    partial_coverages: covs,
                                }
                            }
                            OfflineDeliveryState::Pending { .. }
                            | OfflineDeliveryState::CustodianCovered { .. } => {
                                OfflineDeliveryState::Pending {
                                    partial_coverages: covs,
                                }
                            }
                            OfflineDeliveryState::RecipientDelivered => {
                                OfflineDeliveryState::RecipientDelivered
                            }
                        }
                    };
                    if next_state != updated.state {
                        updated.state = next_state;
                        events.push((updated.obligation_id, updated.state.clone()));
                        dirty = true;
                    }
                }
                // Note: StorageClass::Durable / Intermittent / Ephemeral non-recipient peer
                // intentionally leaves OfflineDeliveryObligation untouched!
                if dirty {
                    staged_updates.push(updated);
                }
            }
        }

        // Persist-Before-Commit: commit durable KV FIRST!
        if !staged_updates.is_empty() {
            let ops: Vec<FabricKvOp> = staged_updates
                .iter()
                .map(|obl| FabricKvOp::Put {
                    bucket: FabricBucket::OfflineObl as u8,
                    key: obl.obligation_id.as_bytes().to_vec(),
                    value: Bytes::from(obl.to_canonical_bytes()),
                })
                .collect();
            self.node.fabric_kv().commit(ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for obl in staged_updates {
                    st.offline_obligations.insert(obl.obligation_id, obl);
                }
            }
        }
        for (id, state) in events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                    obligation_id: id,
                    state,
                });
        }
        Ok(())
    }

    /// Explicitly marks an expected recipient as having received `obligation_id` (Persist-Before-Commit).
    pub async fn mark_offline_recipient_delivered(
        &self,
        obligation_id: RecordId,
        recipient: UserId,
    ) -> Result<Option<OfflineDeliveryState>, crate::engine::FabricError> {
        let mut updated = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(obl) = st.offline_obligations.get(&obligation_id) else {
                return Ok(None);
            };
            obl.clone()
        };
        if updated.expected_recipients.contains(&recipient) {
            updated.delivered_recipients.insert(recipient);
            if updated
                .expected_recipients
                .is_subset(&updated.delivered_recipients)
            {
                updated.state = OfflineDeliveryState::RecipientDelivered;
            }
        }
        let state = updated.state.clone();
        self.persist_offline_obligation(updated).await?;
        Ok(Some(state))
    }

    async fn persist_offline_obligation(
        &self,
        obl: OfflineDeliveryObligation,
    ) -> Result<(), crate::engine::FabricError> {
        let id = obl.obligation_id;
        let state = obl.state.clone();
        // Persist-Before-Commit: commit durable KV FIRST!
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Put {
                bucket: FabricBucket::OfflineObl as u8,
                key: id.as_bytes().to_vec(),
                value: Bytes::from(obl.to_canonical_bytes()),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.offline_obligations.insert(id, obl);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self
            .events_tx
            .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                obligation_id: id,
                state,
            });
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU64;
    use std::sync::Arc;
    use std::time::Duration;

    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity,
        DomainVisibility, EndpointId, GrantableRole, InlinePayload, LocalNode, ObjectFlags,
        ObjectGenesisV1, RecordPayloadV1, TypeId, UserControlOp, UserControlRecordV1, UserIdentity,
        WritePolicy,
    };

    use super::{DropEnvelopeV1, derive_domain_drop_bucket};
    use crate::engine::FabricNode;
    use crate::facade::{AppendRecordRequest, DomainGenesisSpec, FabricEvent, FabricFacade};
    use crate::wire::PeerCaps;

    /// Regression test for `drop_recv_gate` reentrant self-deadlock on live `seq > expected_seq`
    /// gap recovery: receiving `seq = 2` (out-of-order `rec2` depending on missing `rec1`) when
    /// `last_seq = 0` with a mapped domain & online peer MUST NOT deadlock, MUST emit
    /// `DropGapDetected`, and MUST recover `rec1` via fallback `Sync` + drain `rec2`.
    #[tokio::test]
    async fn live_seq_gap_recovery_does_not_deadlock_on_drop_recv_gate() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(901, 1_700_000_000_000));

        let alice_user = UserIdentity::from_seed([1; 32]);
        let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [11; 32]);
        let alice_ep = EndpointId::from_bytes([1; 32]);
        let alice_local = LocalNode::boot_from_store(
            alice_dev.clone(),
            hub.register_endpoint(alice_ep),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([101; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("alice local");

        let bob_user = UserIdentity::from_seed([2; 32]);
        let bob_dev = DeviceIdentity::from_seed(bob_user.user_id(), [22; 32]);
        let bob_ep = EndpointId::from_bytes([2; 32]);
        let bob_local = LocalNode::boot_from_store(
            bob_dev.clone(),
            hub.register_endpoint(bob_ep),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([102; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("bob local");

        let alice_uc = UserControlRecordV1::sign(
            &alice_user,
            0,
            UserControlOp::AuthorizeDevice {
                device: alice_dev.device_id(),
                hpke_pubkey: alice_dev.hpke_public_key(),
            },
        );
        let bob_uc = UserControlRecordV1::sign(
            &bob_user,
            0,
            UserControlOp::AuthorizeDevice {
                device: bob_dev.device_id(),
                hpke_pubkey: bob_dev.hpke_public_key(),
            },
        );
        for local in [&alice_local, &bob_local] {
            local.apply_user_control(alice_uc.clone()).await.expect("a");
            local.apply_user_control(bob_uc.clone()).await.expect("b");
        }

        let caps = PeerCaps::default();
        let alice_fab = FabricNode::boot(Arc::clone(&alice_local), caps)
            .await
            .expect("alice fab");
        let bob_fab = FabricNode::boot(Arc::clone(&bob_local), caps)
            .await
            .expect("bob fab");
        let alice_tasks = alice_fab.spawn_handlers();
        let bob_tasks = bob_fab.spawn_handlers();

        let domain = AccessDomainId::from_bytes([0x99; 32]);
        alice_fab
            .create_domain(DomainGenesisSpec {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                parent_domain: None,
                initial_members: BTreeMap::from([(bob_user.user_id(), GrantableRole::Editor)]),
            })
            .await
            .expect("create domain");
        let dom = alice_local.domain_state(domain).expect("s").expect("e");
        for dc in dom.control_records() {
            bob_local
                .apply_domain_control(dc.clone())
                .await
                .expect("dc");
            let cid = dc.control_id();
            if let Some(sec) = alice_local.domain_phase_secret(domain, cid).expect("sec") {
                bob_local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg");
            }
        }

        // Partition temporarily while Alice writes rec1 -> rec2 so Gossip does not deliver them.
        hub.set_partition(alice_ep, bob_ep, true);
        let p1 = RecordPayloadV1::Inline(InlinePayload::new(b"gap-rec1".to_vec()).expect("p1"));
        let (obj_id, rec1_id) = alice_fab
            .create_object(
                domain,
                ObjectGenesisV1 {
                    type_id: TypeId::new("core.file@1").expect("tid"),
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::mergeable(16).expect("cap"),
                    flags: ObjectFlags::NONE,
                    creator_user: alice_user.user_id(),
                    creation_nonce: [42; 32],
                    initial_content_root: Some(p1.content_root()),
                },
                Some(p1),
                BoundedCanonicalSet::default(),
            )
            .await
            .expect("rec1");
        let rec2_id = alice_fab
            .append_record(AppendRecordRequest {
                domain,
                object: obj_id,
                parents: BoundedCanonicalSet::singleton(rec1_id).expect("singleton"),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new(b"gap-rec2".to_vec()).expect("p2"),
                ),
                retained_refs: BoundedCanonicalSet::default(),
            })
            .await
            .expect("rec2");
        let rec2 = alice_local
            .get_record(domain, rec2_id)
            .expect("r2")
            .expect("ex")
            .0;

        // Reconnect Alice <-> Bob and map bucket -> domain on Bob; simulate live seq=2 gap!
        hub.set_partition(alice_ep, bob_ep, false);
        let bucket = derive_domain_drop_bucket(domain, dom.head());
        let custodian = EndpointId::from_bytes([0xCC; 32]);
        bob_fab.add_peer(alice_ep);
        bob_fab.register_drop_bucket_domain(bucket, domain);

        let mut events = bob_fab.watch();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            bob_fab.handle_inbound_drop_item(
                custodian,
                NonZeroU64::MIN,
                bucket,
                NonZeroU64::new(2).expect("nz"), // seq=2 > expected_seq=1 triggers live gap fallback Sync!
                DropEnvelopeV1::DomainRecord(rec2),
            ),
        )
        .await
        .expect("MUST NOT deadlock on drop_recv_gate during live seq gap fallback Sync");
        res.expect("handle_inbound_drop_item succeeds");

        let mut saw_gap = false;
        while let Ok(ev) = events.try_recv() {
            if matches!(
                ev,
                FabricEvent::DropGapDetected {
                    expected_seq,
                    observed_seq: 2,
                    ..
                } if expected_seq.get() == 1
            ) {
                saw_gap = true;
            }
        }
        assert!(saw_gap, "Must emit DropGapDetected on live seq=2 gap");
        assert!(
            bob_local.get_record(domain, rec1_id).expect("r1").is_some(),
            "Fallback Sync must pull missing rec1"
        );
        assert!(
            bob_local.get_record(domain, rec2_id).expect("r2").is_some(),
            "Staged rec2 must automatically drain and admit after fallback Sync pulls rec1"
        );
        assert!(bob_fab.pending_drop_dependencies().is_empty());

        for h in alice_tasks.into_iter().chain(bob_tasks) {
            h.abort();
        }
    }
}
