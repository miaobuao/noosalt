use std::collections::BTreeMap;

use node_substrate::{
    AccessDomainId, AeadBox, CoreError, DecodeError, Decoder, DeviceId, DeviceIdentity, DeviceRef,
    DomainControlId, DomainControlRecordV1, Ed25519Signature, Encoder, HpkeBox, HpkePublicKey,
    ObjectId, ObjectNonce, PhaseSecret, RecordId, SchemaVersion, SignedRecordV1, SymmetricKey,
    UserId, WireValue, aead_decrypt, aead_encrypt, derive_content_hash, domain_separated_hash,
    hpke_seal, verify_ed25519,
};
use zeroize::Zeroizing;

use super::{
    MAX_DEK_SLOT_CIPHERTEXT_BYTES, MAX_DROP_ENVELOPE_BYTES, MAX_USER_DROP_DEVICE_SLOTS,
    PURPOSE_DROP_USER_BODY_AAD, PURPOSE_DROP_USER_SIG, PURPOSE_DROP_USER_SLOT_AAD,
    PURPOSE_DROP_USER_SLOT_INFO,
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
