use std::collections::BTreeMap;

use node_substrate::{
    AccessDomainId, AeadBox, CoreError, DecodeError, Decoder, DeviceEndpointBeaconV1, DeviceId,
    DeviceIdentity, DeviceRef, DomainControlId, DomainControlRecordV1, Ed25519PublicKey,
    Ed25519Signature, Encoder, HpkeBox, HpkePublicKey, InvitationId, InvitationWireReq, ObjectId,
    ObjectNonce, PhaseSecret, RecordId, SchemaVersion, SignedRecordV1, SymmetricKey,
    UserControlRecordV1, UserId, WireValue, aead_decrypt, aead_encrypt, derive_content_hash,
    domain_separated_hash, hpke_seal, verify_ed25519,
};
use zeroize::Zeroizing;

use super::{
    BlindMailboxKeys, DropBucketId, MAX_BLIND_NOTIFY_HINT_BYTES, MAX_DEK_SLOT_CIPHERTEXT_BYTES,
    MAX_DROP_ENVELOPE_BYTES, MAX_USER_DROP_DEVICE_SLOTS, PURPOSE_BLIND_ENVELOPE_AAD,
    PURPOSE_BLIND_ENVELOPE_NONCE, PURPOSE_BLIND_ENVELOPE_SIG, PURPOSE_DROP_USER_BODY_AAD,
    PURPOSE_DROP_USER_SIG, PURPOSE_DROP_USER_SLOT_AAD, PURPOSE_DROP_USER_SLOT_INFO,
    derive_blind_mailbox_id,
};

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
    /// Offline management approval proposal or signed decision.
    GovernanceProposal {
        domain: AccessDomainId,
        proposal_id: RecordId,
        payload: Vec<u8>,
    },
    /// Rotated `PhaseSecret` distribution for active members after revocation / rotation.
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
            Self::GovernanceProposal {
                domain,
                proposal_id,
                payload,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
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
                encoder.unsigned(2);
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
            (1, 5) => Ok(Self::GovernanceProposal {
                domain: AccessDomainId::decode(decoder)?,
                proposal_id: RecordId::decode(decoder)?,
                payload: decoder.bounded_bytes(MAX_DROP_ENVELOPE_BYTES)?,
            }),
            (2, 5) => {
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

/// Offline invitation claim deposited by an invitee into the inviter's BlindDrop claim mailbox.
/// Carries the signed `InvitationWireReq` plus one-shot reply mailbox credentials so the inviter
/// can return the admission payload asynchronously even when the invitee goes offline.
#[derive(Clone, Eq, PartialEq)]
pub struct OfflineInviteClaimV1 {
    pub claim: InvitationWireReq,
    pub reply_write_seed: Zeroizing<[u8; 32]>,
    pub reply_read_vk: Ed25519PublicKey,
    pub reply_secret: SymmetricKey,
}

impl std::fmt::Debug for OfflineInviteClaimV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineInviteClaimV1")
            .field("grant_id", &self.claim.invitation.grant.grant_id)
            .field("claimer", &self.claim.claimer_device)
            .field("reply_read_vk", &self.reply_read_vk)
            .finish()
    }
}

impl WireValue for OfflineInviteClaimV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.claim.encode(encoder);
        encoder.bytes(self.reply_write_seed.as_slice());
        self.reply_read_vk.encode(encoder);
        encoder.bytes(self.reply_secret.expose_secret());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            claim: InvitationWireReq::decode(decoder)?,
            reply_write_seed: Zeroizing::new(decoder.fixed_bytes()?),
            reply_read_vk: Ed25519PublicKey::decode(decoder)?,
            reply_secret: SymmetricKey::from_bytes(decoder.fixed_bytes()?),
        })
    }
}

/// Maximum number of paginated frames an offline invitation admission can span.
pub const MAX_OFFLINE_INVITE_PAGES: u16 = 64;

/// Asynchronous invitation admission or rejection deposited by the inviter into the invitee's
/// one-shot BlindDrop reply mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OfflineInviteAdmissionV1 {
    AdmittedPage {
        invitation_id: InvitationId,
        page_index: u16,
        total_pages: u16,
        member_user_controls: Vec<UserControlRecordV1>,
        member_endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
    },
    Rejected {
        invitation_id: InvitationId,
        reason: String,
    },
}

impl WireValue for OfflineInviteAdmissionV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AdmittedPage {
                invitation_id,
                page_index,
                total_pages,
                member_user_controls,
                member_endpoint_beacons,
                domain_controls,
                phase_secrets,
            } => {
                encoder.array(9);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                invitation_id.encode(encoder);
                encoder.unsigned(u64::from(*page_index));
                encoder.unsigned(u64::from(*total_pages));
                encoder.array(member_user_controls.len() as u64);
                for uc in member_user_controls {
                    uc.encode(encoder);
                }
                encoder.array(member_endpoint_beacons.len() as u64);
                for beacon in member_endpoint_beacons {
                    beacon.encode(encoder);
                }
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
            Self::Rejected {
                invitation_id,
                reason,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                invitation_id.encode(encoder);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(9)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 9) => {
                let invitation_id = InvitationId::decode(decoder)?;
                let page_index =
                    u16::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let total_pages =
                    u16::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                if total_pages == 0
                    || total_pages > MAX_OFFLINE_INVITE_PAGES
                    || page_index >= total_pages
                {
                    return Err(DecodeError::InvalidValue);
                }
                let nu = decoder.bounded_array_len_max(512)?;
                let mut member_user_controls = Vec::with_capacity(nu);
                for _ in 0..nu {
                    member_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let nb = decoder.bounded_array_len_max(512)?;
                let mut member_endpoint_beacons = Vec::with_capacity(nb);
                for _ in 0..nb {
                    member_endpoint_beacons.push(DeviceEndpointBeaconV1::decode(decoder)?);
                }
                let nd = decoder.bounded_array_len_max(512)?;
                let mut domain_controls = Vec::with_capacity(nd);
                for _ in 0..nd {
                    domain_controls.push(DomainControlRecordV1::decode(decoder)?);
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
                Ok(Self::AdmittedPage {
                    invitation_id,
                    page_index,
                    total_pages,
                    member_user_controls,
                    member_endpoint_beacons,
                    domain_controls,
                    phase_secrets,
                })
            }
            (1, 4) => Ok(Self::Rejected {
                invitation_id: InvitationId::decode(decoder)?,
                reason: decoder.text(512)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Plaintext payload sealed inside [`BlindCipherEnvelopeV1`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindPayloadV1 {
    DropEnvelope(Box<DropEnvelopeV1>),
    InviteClaim(Box<OfflineInviteClaimV1>),
    InviteAdmission(Box<OfflineInviteAdmissionV1>),
    /// Compact opaque notification hint payload (`1..=MAX_BLIND_NOTIFY_HINT_BYTES`) deposited
    /// into a per-recipient notification mailbox.
    NotifyHint(Vec<u8>),
}

impl WireValue for BlindPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::DropEnvelope(env) => {
                encoder.unsigned(0);
                env.encode(encoder);
            }
            Self::InviteClaim(claim) => {
                encoder.unsigned(1);
                claim.encode(encoder);
            }
            Self::InviteAdmission(adm) => {
                encoder.unsigned(2);
                adm.encode(encoder);
            }
            Self::NotifyHint(bytes) => {
                encoder.unsigned(3);
                encoder.bytes(bytes);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::DropEnvelope(Box::new(DropEnvelopeV1::decode(
                decoder,
            )?))),
            1 => Ok(Self::InviteClaim(Box::new(OfflineInviteClaimV1::decode(
                decoder,
            )?))),
            2 => Ok(Self::InviteAdmission(Box::new(
                OfflineInviteAdmissionV1::decode(decoder)?,
            ))),
            3 => {
                let bytes = decoder.bounded_bytes(MAX_BLIND_NOTIFY_HINT_BYTES)?;
                if bytes.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::NotifyHint(bytes))
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Self-certifying opaque outer envelope stored verbatim by blind custodians.
///
/// Custodians verify ONLY:
/// 1. `derive_blind_mailbox_id(write_vk, read_vk) == mailbox_id`
/// 2. `write_sig` under `write_vk` over `(mailbox_id, write_vk, read_vk, pow_nonce, ciphertext)`
/// 3. Optional first-write BLAKE3 PoW on `pow_nonce` when the mailbox is empty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindCipherEnvelopeV1 {
    pub mailbox_id: DropBucketId,
    pub write_vk: Ed25519PublicKey,
    pub read_vk: Ed25519PublicKey,
    pub pow_nonce: u64,
    pub ciphertext: AeadBox,
    pub write_sig: Ed25519Signature,
}

impl BlindCipherEnvelopeV1 {
    pub fn aead_aad(
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
    ) -> [u8; 32] {
        domain_separated_hash(
            PURPOSE_BLIND_ENVELOPE_AAD,
            &[
                mailbox_id.as_bytes(),
                write_vk.as_bytes(),
                read_vk.as_bytes(),
            ],
        )
    }

    /// Decrypts a stripped outer [`AeadBox`] into a compact `NotifyHint` payload under the narrow
    /// symmetric `notify_aead_key` and precomputed `(mailbox_id, write_vk, read_vk)` AAD.
    ///
    /// Security boundary:
    /// - Authenticity is provided symmetrically by XChaCha20-Poly1305 under `notify_aead_key`
    ///   (derived exclusively for `(domain, phase_secret, recipient)` notification hints) rather
    ///   than asymmetric `write_sig` verification.
    /// - Rejects any decrypted payload variant other than [`BlindPayloadV1::NotifyHint`] so
    ///   non-hint envelopes (`DropEnvelope`, `InviteClaim`, `InviteAdmission`) can never bypass
    ///   full [`Self::open`] signature verification.
    pub fn open_notify_hint_ciphertext_with_key(
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
        notify_aead_key: &SymmetricKey,
        ciphertext: &AeadBox,
    ) -> Result<Vec<u8>, CoreError> {
        if derive_blind_mailbox_id(write_vk, read_vk) != mailbox_id {
            return Err(CoreError::InvalidSignature);
        }
        let aad = Self::aead_aad(mailbox_id, write_vk, read_vk);
        let plain = aead_decrypt(notify_aead_key, ciphertext, &aad)?;
        match BlindPayloadV1::from_canonical_bytes(&plain) {
            Ok(BlindPayloadV1::NotifyHint(bytes)) => Ok(bytes),
            Ok(_) | Err(_) => Err(CoreError::AeadDecryptFailed),
        }
    }

    fn signable_bytes(
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        read_vk: Ed25519PublicKey,
        pow_nonce: u64,
        ciphertext: &AeadBox,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        mailbox_id.encode(&mut enc);
        write_vk.encode(&mut enc);
        read_vk.encode(&mut enc);
        encoder_u64(&mut enc, pow_nonce);
        ciphertext.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn seal(
        keys: &BlindMailboxKeys,
        payload: &BlindPayloadV1,
        pow_nonce: u64,
    ) -> Result<Self, CoreError> {
        if let BlindPayloadV1::NotifyHint(bytes) = payload {
            if bytes.is_empty() {
                return Err(CoreError::Decode(DecodeError::InvalidValue));
            }
            if bytes.len() > MAX_BLIND_NOTIFY_HINT_BYTES {
                return Err(CoreError::Decode(DecodeError::LimitExceeded));
            }
        }
        let write_sk = keys
            .write_sk
            .as_ref()
            .ok_or(CoreError::InvalidKeyMaterial)?;
        let payload_bytes = payload.to_canonical_bytes();
        // Keyed 192-bit synthetic IV: distinct plaintexts yield independent nonces, while
        // retries / TTL renewals of the exact same payload stay idempotent for custodian dedup.
        let nonce_hash = domain_separated_hash(
            PURPOSE_BLIND_ENVELOPE_NONCE,
            &[
                keys.mailbox_secret.expose_secret(),
                keys.mailbox_id.as_bytes(),
                &payload_bytes,
            ],
        );
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_hash[..24]);
        let aad = Self::aead_aad(keys.mailbox_id, keys.write_vk, keys.read_vk);
        let ciphertext = aead_encrypt(
            &keys.mailbox_secret,
            ObjectNonce::from_bytes(nonce),
            &aad,
            &payload_bytes,
        )?;
        let signable = Self::signable_bytes(
            keys.mailbox_id,
            keys.write_vk,
            keys.read_vk,
            pow_nonce,
            &ciphertext,
        );
        let write_sig = write_sk.sign(PURPOSE_BLIND_ENVELOPE_SIG, &signable);
        Ok(Self {
            mailbox_id: keys.mailbox_id,
            write_vk: keys.write_vk,
            read_vk: keys.read_vk,
            pow_nonce,
            ciphertext,
            write_sig,
        })
    }

    /// Custodian-side Space-agnostic authenticity check: enforces self-certifying mailbox binding
    /// and valid Ed25519 `write_sig` without any decryption key or Space state.
    pub fn verify_self_certifying(&self) -> bool {
        if derive_blind_mailbox_id(self.write_vk, self.read_vk) != self.mailbox_id {
            return false;
        }
        let signable = Self::signable_bytes(
            self.mailbox_id,
            self.write_vk,
            self.read_vk,
            self.pow_nonce,
            &self.ciphertext,
        );
        verify_ed25519(
            &self.write_vk,
            PURPOSE_BLIND_ENVELOPE_SIG,
            &signable,
            &self.write_sig,
        )
        .is_ok()
    }

    /// Subscriber-side verification and outer AEAD decryption into [`BlindPayloadV1`].
    pub fn open(&self, keys: &BlindMailboxKeys) -> Result<BlindPayloadV1, CoreError> {
        if self.mailbox_id != keys.mailbox_id
            || self.write_vk != keys.write_vk
            || self.read_vk != keys.read_vk
            || !self.verify_self_certifying()
        {
            return Err(CoreError::InvalidSignature);
        }
        let aad = Self::aead_aad(self.mailbox_id, self.write_vk, self.read_vk);
        let plain = aead_decrypt(&keys.mailbox_secret, &self.ciphertext, &aad)?;
        BlindPayloadV1::from_canonical_bytes(&plain).map_err(|_| CoreError::AeadDecryptFailed)
    }
}

fn encoder_u64(enc: &mut Encoder, v: u64) {
    enc.unsigned(v);
}

impl WireValue for BlindCipherEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.mailbox_id.encode(encoder);
        self.write_vk.encode(encoder);
        self.read_vk.encode(encoder);
        encoder.unsigned(self.pow_nonce);
        self.ciphertext.encode(encoder);
        self.write_sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            mailbox_id: DropBucketId::decode(decoder)?,
            write_vk: Ed25519PublicKey::decode(decoder)?,
            read_vk: Ed25519PublicKey::decode(decoder)?,
            pow_nonce: decoder.unsigned()?,
            ciphertext: AeadBox::decode(decoder)?,
            write_sig: Ed25519Signature::decode(decoder)?,
        })
    }
}
