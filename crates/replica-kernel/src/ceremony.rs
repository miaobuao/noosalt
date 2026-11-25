//! Pure synchronous bootstrap ceremonies: device pairing, Space invitations/grants,
//! and cold recovery assist bundles & wire frames.
//! Zero async, zero IO, zero clocks.

use protocol_core::{
    AccessDomainId, DecodeError, Decoder, DeviceId, DeviceRef, Ed25519Signature, Encoder,
    EndpointId, HpkeBox, HpkePublicKey, InvitationId, PairingCeremonyId, PhaseSecret,
    SchemaVersion, SpaceId, UserId, WireValue, domain_separated_hash, hpke_seal, verify_ed25519,
};

use crate::domain::{DomainControlRecordV1, Role};
use crate::error::KernelError;
use crate::identity::{DeviceIdentity, UserControlRecordV1};

pub const PAIRING_ALPN: &[u8] = b"noosalt/pairing/1";
pub const INVITATION_ALPN: &[u8] = b"noosalt/invitation/1";
pub const RECOVERY_ALPN: &[u8] = b"noosalt/recovery/1";
pub const PUBLIC_READ_ALPN: &[u8] = b"noosalt/public-read/1";

const PURPOSE_PAIRING_OFFER: &[u8] = b"noosalt/pairing-offer/v1";
const PURPOSE_PAIRING_JOIN: &[u8] = b"noosalt/pairing-join/v1";
const PURPOSE_PAIRING_POLL: &[u8] = b"noosalt/pairing-poll/v1";
const PURPOSE_PAIRING_BOOTSTRAP_INFO: &[u8] = b"noosalt/pairing-bootstrap-info/v1";
const PURPOSE_PAIRING_BOOTSTRAP_AAD: &[u8] = b"noosalt/pairing-bootstrap-aad/v1";
const PURPOSE_DOMAIN_INVITATION: &[u8] = b"noosalt/domain-invitation/v1";
const PURPOSE_RECOVERY_ASSIST: &[u8] = b"noosalt-recovery-assist-v1";
const PURPOSE_RECOVERY_CHALLENGE: &[u8] = b"noosalt/recovery-challenge/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantAudience {
    Targeted(UserId),
    Open { max_uses: Option<u32> },
}

impl WireValue for GrantAudience {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Targeted(user) => {
                encoder.array(2);
                encoder.unsigned(0);
                user.encode(encoder);
            }
            Self::Open { max_uses } => {
                encoder.array(2);
                encoder.unsigned(1);
                encode_optional_u32(encoder, *max_uses);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Targeted(UserId::decode(decoder)?)),
            1 => decode_optional_u32(decoder).map(|max_uses| Self::Open { max_uses }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

fn encode_optional_u32(encoder: &mut Encoder, v: Option<u32>) {
    match v {
        Some(n) => {
            encoder.array(1);
            encoder.unsigned(u64::from(n));
        }
        None => encoder.array(0),
    }
}

fn decode_optional_u32(decoder: &mut Decoder<'_>) -> Result<Option<u32>, DecodeError> {
    match decoder.bounded_array_len_max(1)? {
        0 => Ok(None),
        1 => {
            let v = u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
            Ok(Some(v))
        }
        _ => Err(DecodeError::InvalidValue),
    }
}

fn encode_optional_u64(encoder: &mut Encoder, v: Option<u64>) {
    match v {
        Some(n) => {
            encoder.array(1);
            encoder.unsigned(n);
        }
        None => encoder.array(0),
    }
}

fn decode_optional_u64(decoder: &mut Decoder<'_>) -> Result<Option<u64>, DecodeError> {
    match decoder.bounded_array_len_max(1)? {
        0 => Ok(None),
        1 => Ok(Some(decoder.unsigned()?)),
        _ => Err(DecodeError::InvalidValue),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JoinGrantSpec {
    pub grant_id: InvitationId,
    pub issuer: DeviceRef,
    pub role: Role,
    pub include_history: bool,
    pub audience: GrantAudience,
    pub expires_at_unix_secs: Option<u64>,
}

impl WireValue for JoinGrantSpec {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        self.grant_id.encode(encoder);
        self.issuer.encode(encoder);
        self.role.encode(encoder);
        encoder.boolean(self.include_history);
        match self.audience {
            GrantAudience::Targeted(u) => {
                encoder.array(2);
                encoder.unsigned(0);
                u.encode(encoder);
            }
            GrantAudience::Open { max_uses } => {
                encoder.array(2);
                encoder.unsigned(1);
                encode_optional_u32(encoder, max_uses);
            }
        }
        encode_optional_u64(encoder, self.expires_at_unix_secs);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        let grant_id = InvitationId::decode(decoder)?;
        let issuer = DeviceRef::decode(decoder)?;
        let role = Role::decode(decoder)?;
        let include_history = decoder.boolean()?;
        decoder.array(2)?;
        let audience = match decoder.unsigned()? {
            0 => GrantAudience::Targeted(UserId::decode(decoder)?),
            1 => GrantAudience::Open {
                max_uses: decode_optional_u32(decoder)?,
            },
            _ => return Err(DecodeError::InvalidValue),
        };
        let expires_at_unix_secs = decode_optional_u64(decoder)?;
        Ok(Self {
            grant_id,
            issuer,
            role,
            include_history,
            audience,
            expires_at_unix_secs,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JoinGrantState {
    pub spec: JoinGrantSpec,
    pub uses: u32,
    pub revoked: bool,
}

// ==================== 1. Pairing Offer & Bundle ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOfferV1 {
    pub ceremony: PairingCeremonyId,
    pub secret: [u8; 32],
    pub user: UserId,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
    pub signature: Ed25519Signature,
}

impl PairingOfferV1 {
    fn signable_bytes(
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        user: UserId,
        approver: DeviceRef,
        approver_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        enc.bytes(secret);
        user.encode(&mut enc);
        approver.encode(&mut enc);
        approver_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(
        ceremony: PairingCeremonyId,
        secret: [u8; 32],
        approver: &DeviceIdentity,
        approver_endpoint: EndpointId,
    ) -> Self {
        let approver_ref = approver.device_ref();
        let msg = Self::signable_bytes(
            ceremony,
            &secret,
            approver.user_id,
            approver_ref,
            approver_endpoint,
        );
        let signature = approver.signing_key.sign(PURPOSE_PAIRING_OFFER, &msg);
        Self {
            ceremony,
            secret,
            user: approver.user_id,
            approver: approver_ref,
            approver_endpoint,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        if self.approver.user != self.user {
            return Err(KernelError::Unauthorized);
        }
        let msg = Self::signable_bytes(
            self.ceremony,
            &self.secret,
            self.user,
            self.approver,
            self.approver_endpoint,
        );
        verify_ed25519(
            self.approver.device.as_bytes(),
            PURPOSE_PAIRING_OFFER,
            &msg,
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for PairingOfferV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        encoder.bytes(&self.secret);
        self.user.encode(encoder);
        self.approver.encode(encoder);
        self.approver_endpoint.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            ceremony: PairingCeremonyId::decode(decoder)?,
            secret: decoder.fixed_bytes()?,
            user: UserId::decode(decoder)?,
            approver: DeviceRef::decode(decoder)?,
            approver_endpoint: EndpointId::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingBundleV1 {
    pub offer: PairingOfferV1,
    pub addrs: Vec<String>,
}

impl PairingBundleV1 {
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for PairingBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.offer.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for a in &self.addrs {
            encoder.text(a);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let offer = PairingOfferV1::decode(decoder)?;
        let len = decoder.bounded_array_len_max(32)?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text(256)?);
        }
        Ok(Self { offer, addrs })
    }
}

// ==================== 2. Domain Invitation & Bundle ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationEntrypoint {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
}

impl WireValue for InvitationEntrypoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for a in &self.addrs {
            encoder.text(a);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let endpoint = EndpointId::decode(decoder)?;
        let len = decoder.bounded_array_len_max(32)?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text(256)?);
        }
        Ok(Self { endpoint, addrs })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainInvitationV1 {
    pub grant: JoinGrantSpec,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub secret: [u8; 32],
    pub issuer_endpoint: EndpointId,
    pub signature: Ed25519Signature,
}

impl DomainInvitationV1 {
    fn signable_bytes(
        grant: &JoinGrantSpec,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        secret: &[u8; 32],
        issuer_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        grant.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(space.as_ref());
        enc.bytes(secret);
        issuer_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(
        grant: JoinGrantSpec,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        secret: [u8; 32],
        issuer: &DeviceIdentity,
        issuer_endpoint: EndpointId,
    ) -> Self {
        let msg = Self::signable_bytes(&grant, domain, space, &secret, issuer_endpoint);
        let signature = issuer.signing_key.sign(PURPOSE_DOMAIN_INVITATION, &msg);
        Self {
            grant,
            domain,
            space,
            secret,
            issuer_endpoint,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let msg = Self::signable_bytes(
            &self.grant,
            self.domain,
            self.space,
            &self.secret,
            self.issuer_endpoint,
        );
        verify_ed25519(
            self.grant.issuer.device.as_bytes(),
            PURPOSE_DOMAIN_INVITATION,
            &msg,
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for DomainInvitationV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.space.as_ref());
        encoder.bytes(&self.secret);
        self.issuer_endpoint.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            grant: JoinGrantSpec::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            space: decoder.option()?,
            secret: decoder.fixed_bytes()?,
            issuer_endpoint: EndpointId::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationBundleV1 {
    pub invitation: DomainInvitationV1,
    pub entrypoints: Vec<InvitationEntrypoint>,
    pub hint_space_name: Option<String>,
}

impl InvitationBundleV1 {
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for InvitationBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.entrypoints.len() as u64);
        for ep in &self.entrypoints {
            ep.encode(encoder);
        }
        match &self.hint_space_name {
            Some(name) => encoder.text(name),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let len = decoder.bounded_array_len_max(16)?;
        let mut entrypoints = Vec::new();
        for _ in 0..len {
            entrypoints.push(InvitationEntrypoint::decode(decoder)?);
        }
        let hint_space_name = decoder.optional_text(256)?;
        Ok(Self {
            invitation,
            entrypoints,
            hint_space_name,
        })
    }
}

// ==================== 3. Recovery Assist Bundle ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryAssistBundleV1 {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub assist_secret: [u8; 32],
}

impl RecoveryAssistBundleV1 {
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for RecoveryAssistBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.bytes(PURPOSE_RECOVERY_ASSIST);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for a in &self.addrs {
            encoder.text(a);
        }
        encoder.bytes(&self.assist_secret);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != PURPOSE_RECOVERY_ASSIST {
            return Err(DecodeError::InvalidValue);
        }
        let endpoint = EndpointId::decode(decoder)?;
        let len = decoder.bounded_array_len_max(32)?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text(256)?);
        }
        let assist_secret: [u8; 32] = decoder.fixed_bytes()?;
        Ok(Self {
            endpoint,
            addrs,
            assist_secret,
        })
    }
}

// ==================== 4. Ceremony Stream Wire Frames ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingWireReq {
    Join {
        ceremony: PairingCeremonyId,
        secret: [u8; 32],
        candidate_device: DeviceId,
        candidate_hpke: HpkePublicKey,
        candidate_endpoint: EndpointId,
        candidate_sig: Ed25519Signature,
    },
    Poll {
        ceremony: PairingCeremonyId,
        secret: [u8; 32],
        candidate_device: DeviceId,
        poll_nonce: [u8; 32],
        candidate_sig: Ed25519Signature,
    },
}

impl PairingWireReq {
    fn join_signable(
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        candidate_device: DeviceId,
        candidate_hpke: HpkePublicKey,
        candidate_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        enc.bytes(secret);
        candidate_device.encode(&mut enc);
        candidate_hpke.encode(&mut enc);
        candidate_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign_join(
        candidate: &DeviceIdentity,
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        candidate_endpoint: EndpointId,
    ) -> Ed25519Signature {
        let msg = Self::join_signable(
            ceremony,
            secret,
            candidate.device_id,
            candidate.hpke_public_key(),
            candidate_endpoint,
        );
        candidate.signing_key.sign(PURPOSE_PAIRING_JOIN, &msg)
    }

    pub fn verify_join(
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        candidate_device: DeviceId,
        candidate_hpke: HpkePublicKey,
        candidate_endpoint: EndpointId,
        sig: &Ed25519Signature,
    ) -> Result<(), KernelError> {
        let msg = Self::join_signable(
            ceremony,
            secret,
            candidate_device,
            candidate_hpke,
            candidate_endpoint,
        );
        verify_ed25519(candidate_device.as_bytes(), PURPOSE_PAIRING_JOIN, &msg, sig)?;
        Ok(())
    }

    fn poll_signable(
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        candidate_device: DeviceId,
        poll_nonce: &[u8; 32],
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        enc.bytes(secret);
        candidate_device.encode(&mut enc);
        enc.bytes(poll_nonce);
        enc.into_bytes()
    }

    pub fn sign_poll(
        candidate: &DeviceIdentity,
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        poll_nonce: &[u8; 32],
    ) -> Ed25519Signature {
        let msg = Self::poll_signable(ceremony, secret, candidate.device_id, poll_nonce);
        candidate.signing_key.sign(PURPOSE_PAIRING_POLL, &msg)
    }

    pub fn verify_poll(
        ceremony: PairingCeremonyId,
        secret: &[u8; 32],
        candidate_device: DeviceId,
        poll_nonce: &[u8; 32],
        sig: &Ed25519Signature,
    ) -> Result<(), KernelError> {
        let msg = Self::poll_signable(ceremony, secret, candidate_device, poll_nonce);
        verify_ed25519(candidate_device.as_bytes(), PURPOSE_PAIRING_POLL, &msg, sig)?;
        Ok(())
    }
}

impl WireValue for PairingWireReq {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Join {
                ceremony,
                secret,
                candidate_device,
                candidate_hpke,
                candidate_endpoint,
                candidate_sig,
            } => {
                encoder.array(8);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                ceremony.encode(encoder);
                encoder.bytes(secret);
                candidate_device.encode(encoder);
                candidate_hpke.encode(encoder);
                candidate_endpoint.encode(encoder);
                candidate_sig.encode(encoder);
            }
            Self::Poll {
                ceremony,
                secret,
                candidate_device,
                poll_nonce,
                candidate_sig,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                ceremony.encode(encoder);
                encoder.bytes(secret);
                candidate_device.encode(encoder);
                encoder.bytes(poll_nonce);
                candidate_sig.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(8)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 8) => Ok(Self::Join {
                ceremony: PairingCeremonyId::decode(decoder)?,
                secret: decoder.fixed_bytes()?,
                candidate_device: DeviceId::decode(decoder)?,
                candidate_hpke: HpkePublicKey::decode(decoder)?,
                candidate_endpoint: EndpointId::decode(decoder)?,
                candidate_sig: Ed25519Signature::decode(decoder)?,
            }),
            (1, 7) => Ok(Self::Poll {
                ceremony: PairingCeremonyId::decode(decoder)?,
                secret: decoder.fixed_bytes()?,
                candidate_device: DeviceId::decode(decoder)?,
                poll_nonce: decoder.fixed_bytes()?,
                candidate_sig: Ed25519Signature::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Domain control history + phase secrets bundle transferred on device pairing/recovery.
pub type DomainBootstrapBundle = (
    Vec<DomainControlRecordV1>,
    Vec<(crate::DomainControlId, [u8; 32])>,
);

fn pairing_bootstrap_aad(ceremony: PairingCeremonyId, candidate_device: DeviceId) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_PAIRING_BOOTSTRAP_AAD,
        &[ceremony.as_bytes(), candidate_device.as_bytes()],
    )
}

/// HPKE-seals pairing bootstrap bundles exclusively to the approved candidate device's `HpkePublicKey` (S4).
pub fn seal_pairing_bootstrap(
    ceremony: PairingCeremonyId,
    candidate_device: DeviceId,
    candidate_hpke: &HpkePublicKey,
    user_controls: &[UserControlRecordV1],
    domains: &[DomainBootstrapBundle],
    ephemeral_seed: [u8; 32],
) -> Result<HpkeBox, KernelError> {
    let mut enc = Encoder::default();
    enc.array(3);
    SchemaVersion.encode(&mut enc);
    enc.array(user_controls.len() as u64);
    for uc in user_controls {
        uc.encode(&mut enc);
    }
    enc.array(domains.len() as u64);
    for (ctrls, secrets) in domains {
        enc.array(2);
        enc.array(ctrls.len() as u64);
        for dc in ctrls {
            dc.encode(&mut enc);
        }
        enc.array(secrets.len() as u64);
        for (cid, key) in secrets {
            enc.array(2);
            cid.encode(&mut enc);
            enc.bytes(key);
        }
    }
    let aad = pairing_bootstrap_aad(ceremony, candidate_device);
    let boxed = hpke_seal(
        candidate_hpke,
        PURPOSE_PAIRING_BOOTSTRAP_INFO,
        &aad,
        &enc.into_bytes(),
        ephemeral_seed,
    )?;
    Ok(boxed)
}

/// Opens an HPKE-sealed pairing bootstrap payload on the exact approved candidate device (S4).
pub fn open_pairing_bootstrap(
    ceremony: PairingCeremonyId,
    candidate: &DeviceIdentity,
    sealed_bootstrap: &HpkeBox,
) -> Result<(Vec<UserControlRecordV1>, Vec<DomainBootstrapBundle>), KernelError> {
    let aad = pairing_bootstrap_aad(ceremony, candidate.device_id);
    let plain = candidate
        .hpke_key
        .open(sealed_bootstrap, PURPOSE_PAIRING_BOOTSTRAP_INFO, &aad)?;
    let mut decoder = Decoder::new(&plain);
    decoder.array(3)?;
    SchemaVersion::decode(&mut decoder)?;
    let ulen = decoder.bounded_array_len_max(512)?;
    let mut user_controls = Vec::new();
    for _ in 0..ulen {
        user_controls.push(UserControlRecordV1::decode(&mut decoder)?);
    }
    let dlen = decoder.bounded_array_len_max(512)?;
    let mut domains = Vec::new();
    for _ in 0..dlen {
        decoder.array(2)?;
        let clen = decoder.bounded_array_len_max(2048)?;
        let mut ctrls = Vec::new();
        for _ in 0..clen {
            ctrls.push(DomainControlRecordV1::decode(&mut decoder)?);
        }
        let slen = decoder.bounded_array_len_max(512)?;
        let mut secrets = Vec::new();
        for _ in 0..slen {
            decoder.array(2)?;
            let cid = crate::DomainControlId::decode(&mut decoder)?;
            let key: [u8; 32] = decoder.fixed_bytes()?;
            secrets.push((cid, key));
        }
        domains.push((ctrls, secrets));
    }
    decoder.finish()?;
    Ok((user_controls, domains))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingWireResp {
    Pending,
    Approved { sealed_bootstrap: HpkeBox },
    Rejected { reason: String },
}

impl WireValue for PairingWireResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Pending => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Approved { sealed_bootstrap } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                sealed_bootstrap.encode(encoder);
            }
            Self::Rejected { reason } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 2) => Ok(Self::Pending),
            (1, 3) => Ok(Self::Approved {
                sealed_bootstrap: HpkeBox::decode(decoder)?,
            }),
            (2, 3) => Ok(Self::Rejected {
                reason: decoder.text(512)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

const PURPOSE_INVITATION_CLAIM: &[u8] = b"noosalt.invitation.claim.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationWireReq {
    pub invitation: DomainInvitationV1,
    pub claimer_user_controls: Vec<UserControlRecordV1>,
    pub claimer_device: DeviceRef,
    pub claimer_endpoint: EndpointId,
    pub claimer_sig: Ed25519Signature,
}

impl InvitationWireReq {
    fn claim_signing_payload(
        invitation: &DomainInvitationV1,
        claimer_device: DeviceRef,
        claimer_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        invitation.grant.grant_id.encode(&mut enc);
        invitation.domain.encode(&mut enc);
        enc.bytes(&invitation.secret);
        claimer_device.encode(&mut enc);
        claimer_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign_claim(
        claimer: &crate::DeviceIdentity,
        invitation: &DomainInvitationV1,
        claimer_endpoint: EndpointId,
    ) -> Ed25519Signature {
        let msg = Self::claim_signing_payload(invitation, claimer.device_ref(), claimer_endpoint);
        claimer.signing_key.sign(PURPOSE_INVITATION_CLAIM, &msg)
    }

    pub fn verify_claim(&self) -> Result<(), KernelError> {
        let msg = Self::claim_signing_payload(
            &self.invitation,
            self.claimer_device,
            self.claimer_endpoint,
        );
        verify_ed25519(
            self.claimer_device.device.as_bytes(),
            PURPOSE_INVITATION_CLAIM,
            &msg,
            &self.claimer_sig,
        )?;
        Ok(())
    }
}

impl WireValue for InvitationWireReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.claimer_user_controls.len() as u64);
        for uc in &self.claimer_user_controls {
            uc.encode(encoder);
        }
        self.claimer_device.encode(encoder);
        self.claimer_endpoint.encode(encoder);
        self.claimer_sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let ulen = decoder.bounded_array_len_max(512)?;
        let mut claimer_user_controls = Vec::new();
        for _ in 0..ulen {
            claimer_user_controls.push(UserControlRecordV1::decode(decoder)?);
        }
        let claimer_device = DeviceRef::decode(decoder)?;
        let claimer_endpoint = EndpointId::decode(decoder)?;
        let claimer_sig = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            invitation,
            claimer_user_controls,
            claimer_device,
            claimer_endpoint,
            claimer_sig,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvitationWireResp {
    Admitted {
        member_user_controls: Vec<UserControlRecordV1>,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: Vec<(crate::DomainControlId, [u8; 32])>,
    },
    Rejected {
        reason: String,
    },
}

impl WireValue for InvitationWireResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Admitted {
                member_user_controls,
                domain_controls,
                phase_secrets,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.array(member_user_controls.len() as u64);
                for uc in member_user_controls {
                    uc.encode(encoder);
                }
                encoder.array(domain_controls.len() as u64);
                for dc in domain_controls {
                    dc.encode(encoder);
                }
                encoder.array(phase_secrets.len() as u64);
                for (cid, key) in phase_secrets {
                    encoder.array(2);
                    cid.encode(encoder);
                    encoder.bytes(key);
                }
            }
            Self::Rejected { reason } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(5)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 5) => {
                let ulen = decoder.bounded_array_len_max(512)?;
                let mut member_user_controls = Vec::new();
                for _ in 0..ulen {
                    member_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let clen = decoder.bounded_array_len_max(2048)?;
                let mut domain_controls = Vec::new();
                for _ in 0..clen {
                    domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let slen = decoder.bounded_array_len_max(512)?;
                let mut phase_secrets = Vec::new();
                for _ in 0..slen {
                    decoder.array(2)?;
                    let cid = crate::DomainControlId::decode(decoder)?;
                    let key: [u8; 32] = decoder.fixed_bytes()?;
                    phase_secrets.push((cid, key));
                }
                Ok(Self::Admitted {
                    member_user_controls,
                    domain_controls,
                    phase_secrets,
                })
            }
            (1, 3) => Ok(Self::Rejected {
                reason: decoder.text(512)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryWireReq {
    Start {
        user: UserId,
        assist_secret: [u8; 32],
    },
    Prove {
        user: UserId,
        nonce: [u8; 32],
        root_signature: Ed25519Signature,
        new_controls: Vec<UserControlRecordV1>,
    },
}

impl RecoveryWireReq {
    pub fn sign_challenge(
        user_identity: &crate::identity::UserIdentity,
        nonce: &[u8; 32],
    ) -> Ed25519Signature {
        let mut enc = Encoder::default();
        enc.array(3);
        SchemaVersion.encode(&mut enc);
        user_identity.user_id.encode(&mut enc);
        enc.bytes(nonce);
        user_identity
            .root_key
            .sign(PURPOSE_RECOVERY_CHALLENGE, &enc.into_bytes())
    }

    pub fn verify_challenge(
        user: UserId,
        nonce: &[u8; 32],
        signature: &Ed25519Signature,
    ) -> Result<(), KernelError> {
        let mut enc = Encoder::default();
        enc.array(3);
        SchemaVersion.encode(&mut enc);
        user.encode(&mut enc);
        enc.bytes(nonce);
        verify_ed25519(
            user.as_bytes(),
            PURPOSE_RECOVERY_CHALLENGE,
            &enc.into_bytes(),
            signature,
        )?;
        Ok(())
    }
}

impl WireValue for RecoveryWireReq {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Start {
                user,
                assist_secret,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                user.encode(encoder);
                encoder.bytes(assist_secret);
            }
            Self::Prove {
                user,
                nonce,
                root_signature,
                new_controls,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                user.encode(encoder);
                encoder.bytes(nonce);
                root_signature.encode(encoder);
                encoder.array(new_controls.len() as u64);
                for uc in new_controls {
                    uc.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(6)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 4) => Ok(Self::Start {
                user: UserId::decode(decoder)?,
                assist_secret: decoder.fixed_bytes()?,
            }),
            (1, 6) => {
                let user = UserId::decode(decoder)?;
                let nonce: [u8; 32] = decoder.fixed_bytes()?;
                let root_signature = Ed25519Signature::decode(decoder)?;
                let n = decoder.bounded_array_len_max(32)?;
                let mut new_controls = Vec::new();
                for _ in 0..n {
                    new_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                Ok(Self::Prove {
                    user,
                    nonce,
                    root_signature,
                    new_controls,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryWireResp {
    Challenge {
        nonce: [u8; 32],
        existing_user_controls: Vec<UserControlRecordV1>,
    },
    Recovered {
        user_controls: Vec<UserControlRecordV1>,
        domains: Vec<DomainBootstrapBundle>,
    },
    Rejected {
        reason: String,
    },
}

impl WireValue for RecoveryWireResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Challenge {
                nonce,
                existing_user_controls,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.bytes(nonce);
                encoder.array(existing_user_controls.len() as u64);
                for uc in existing_user_controls {
                    uc.encode(encoder);
                }
            }
            Self::Recovered {
                user_controls,
                domains,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(user_controls.len() as u64);
                for uc in user_controls {
                    uc.encode(encoder);
                }
                encoder.array(domains.len() as u64);
                for (ctrls, secrets) in domains {
                    encoder.array(2);
                    encoder.array(ctrls.len() as u64);
                    for dc in ctrls {
                        dc.encode(encoder);
                    }
                    encoder.array(secrets.len() as u64);
                    for (cid, key) in secrets {
                        encoder.array(2);
                        cid.encode(encoder);
                        encoder.bytes(key);
                    }
                }
            }
            Self::Rejected { reason } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(4)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 4) => {
                let nonce: [u8; 32] = decoder.fixed_bytes()?;
                let n = decoder.bounded_array_len_max(512)?;
                let mut existing_user_controls = Vec::new();
                for _ in 0..n {
                    existing_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                Ok(Self::Challenge {
                    nonce,
                    existing_user_controls,
                })
            }
            (1, 4) => {
                let ulen = decoder.bounded_array_len_max(512)?;
                let mut user_controls = Vec::new();
                for _ in 0..ulen {
                    user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let dlen = decoder.bounded_array_len_max(512)?;
                let mut domains = Vec::new();
                for _ in 0..dlen {
                    decoder.array(2)?;
                    let clen = decoder.bounded_array_len_max(2048)?;
                    let mut ctrls = Vec::new();
                    for _ in 0..clen {
                        ctrls.push(DomainControlRecordV1::decode(decoder)?);
                    }
                    let slen = decoder.bounded_array_len_max(512)?;
                    let mut secrets = Vec::new();
                    for _ in 0..slen {
                        decoder.array(2)?;
                        let cid = crate::DomainControlId::decode(decoder)?;
                        let key: [u8; 32] = decoder.fixed_bytes()?;
                        secrets.push((cid, key));
                    }
                    domains.push((ctrls, secrets));
                }
                Ok(Self::Recovered {
                    user_controls,
                    domains,
                })
            }
            (2, 3) => Ok(Self::Rejected {
                reason: decoder.text(512)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

pub fn phase_secret_to_bytes(secret: &PhaseSecret) -> [u8; 32] {
    *secret.expose_secret()
}
