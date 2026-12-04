//! Pure synchronous bootstrap ceremonies: device pairing, Space invitations/grants,
//! and cold recovery assist bundles & wire frames.
//! Zero async, zero IO, zero clocks.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;

use protocol_core::{
    AccessDomainId, DecodeError, Decoder, DeviceId, DeviceRef, DomainControlId, Ed25519PublicKey,
    Ed25519Signature, Encoder, EndpointId, HpkeBox, HpkePublicKey, InvitationId, PairingCeremonyId,
    PhaseSecret, SchemaVersion, SpaceId, SymmetricKey, UserId, WireValue, domain_separated_hash,
    hpke_seal, verify_ed25519,
};
use zeroize::Zeroizing;

use crate::authority::{DomainControlRecordV1, GrantableRole, Role};
use crate::error::KernelError;
use crate::identity::{DeviceEndpointBeaconV1, DeviceIdentity, UserControlRecordV1};

const PURPOSE_PAIRING_OFFER: &[u8] = b"spacekernel/pairing-offer/v1";
const PURPOSE_PAIRING_JOIN: &[u8] = b"spacekernel/pairing-join/v1";
const PURPOSE_PAIRING_POLL: &[u8] = b"spacekernel/pairing-poll/v1";
const PURPOSE_PAIRING_BOOTSTRAP_INFO: &[u8] = b"spacekernel/pairing-bootstrap-info/v1";
const PURPOSE_PAIRING_BOOTSTRAP_AAD: &[u8] = b"spacekernel/pairing-bootstrap-aad/v1";
const PURPOSE_DOMAIN_INVITATION: &[u8] = b"spacekernel/domain-invitation/v1";
const PURPOSE_RECOVERY_ASSIST: &[u8] = b"spacekernel/recovery-assist/v1";
const PURPOSE_RECOVERY_CHALLENGE: &[u8] = b"spacekernel/recovery-challenge/v1";
const PURPOSE_EXCHANGE_CODE_CHECKSUM: &[u8] = b"spacekernel/exchange-code-checksum/v1";

pub const PAIRING_CODE_PREFIX: &str = "sk-pair-v1-";
pub const INVITATION_CODE_PREFIX: &str = "sk-invite-v1-";
pub const RECOVERY_CODE_PREFIX: &str = "sk-recover-v1-";

fn exchange_code_checksum(prefix: &str, payload: &[u8]) -> [u8; 4] {
    let digest = domain_separated_hash(
        PURPOSE_EXCHANGE_CODE_CHECKSUM,
        &[prefix.as_bytes(), payload],
    );
    [digest[0], digest[1], digest[2], digest[3]]
}

fn encode_exchange_code(prefix: &str, payload: &[u8]) -> String {
    let checksum = exchange_code_checksum(prefix, payload);
    format!("{prefix}{}-{}", hex::encode(payload), hex::encode(checksum))
}

fn decode_exchange_code(prefix: &str, raw: &str) -> Result<Vec<u8>, DecodeError> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix(prefix)
        .ok_or(DecodeError::InvalidValue)?;
    let (payload_hex, chk_hex) = body.rsplit_once('-').ok_or(DecodeError::InvalidValue)?;
    if payload_hex.is_empty() || chk_hex.len() != 8 {
        return Err(DecodeError::InvalidValue);
    }
    let payload = hex::decode(payload_hex).map_err(|_| DecodeError::InvalidValue)?;
    let got_chk = hex::decode(chk_hex).map_err(|_| DecodeError::InvalidValue)?;
    if got_chk.len() != 4 {
        return Err(DecodeError::InvalidValue);
    }
    let expected = exchange_code_checksum(prefix, &payload);
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= got_chk[i] ^ expected[i];
    }
    if core::hint::black_box(diff) != 0 {
        return Err(DecodeError::InvalidValue);
    }
    Ok(payload)
}

/// 32-byte ceremony shared secret (pairing / invitation / recovery assist):
/// zeroized on drop, redacted in `Debug`, and constant-time equality compared.
#[derive(Clone, Eq, PartialEq)]
pub struct CeremonySecret(SymmetricKey);

impl CeremonySecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SymmetricKey::from_bytes(bytes))
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for CeremonySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CeremonySecret([REDACTED])")
    }
}

impl WireValue for CeremonySecret {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(self.0.expose_secret());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self::from_bytes(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantAudience {
    Targeted(UserId),
    Open { max_uses: Option<NonZeroU32> },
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
                encode_optional_nonzero_u32(encoder, *max_uses);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Targeted(UserId::decode(decoder)?)),
            1 => decode_optional_nonzero_u32(decoder).map(|max_uses| Self::Open { max_uses }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

fn encode_optional_nonzero_u32(encoder: &mut Encoder, v: Option<NonZeroU32>) {
    match v {
        Some(n) => {
            encoder.array(1);
            encoder.unsigned(u64::from(n.get()));
        }
        None => encoder.array(0),
    }
}

fn decode_optional_nonzero_u32(
    decoder: &mut Decoder<'_>,
) -> Result<Option<NonZeroU32>, DecodeError> {
    match decoder.bounded_array_len_max(1)? {
        0 => Ok(None),
        1 => {
            let v = u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
            let nz = NonZeroU32::new(v).ok_or(DecodeError::InvalidValue)?;
            Ok(Some(nz))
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
    pub role: GrantableRole,
    pub audience: GrantAudience,
    pub expires_at_unix_secs: Option<u64>,
}

impl JoinGrantSpec {
    pub const fn role_as_role(&self) -> Role {
        self.role.as_role()
    }
}

impl WireValue for JoinGrantSpec {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        self.grant_id.encode(encoder);
        self.issuer.encode(encoder);
        self.role.encode(encoder);
        self.audience.encode(encoder);
        encode_optional_u64(encoder, self.expires_at_unix_secs);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        let grant_id = InvitationId::decode(decoder)?;
        let issuer = DeviceRef::decode(decoder)?;
        let role = GrantableRole::decode(decoder)?;
        let audience = GrantAudience::decode(decoder)?;
        let expires_at_unix_secs = decode_optional_u64(decoder)?;
        Ok(Self {
            grant_id,
            issuer,
            role,
            audience,
            expires_at_unix_secs,
        })
    }
}

/// Lifecycle state of an issued `JoinGrantSpec`.
/// Prevents revoked grants from being un-revoked or usage counts from exceeding audience caps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinGrantLifecycle {
    Active,
    Exhausted,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JoinGrantState {
    spec: JoinGrantSpec,
    uses: u32,
    lifecycle: JoinGrantLifecycle,
}

impl JoinGrantState {
    pub fn new(spec: JoinGrantSpec) -> Self {
        Self {
            spec,
            uses: 0,
            lifecycle: JoinGrantLifecycle::Active,
        }
    }

    pub const fn spec(&self) -> &JoinGrantSpec {
        &self.spec
    }

    pub const fn uses(&self) -> u32 {
        self.uses
    }

    pub const fn lifecycle(&self) -> JoinGrantLifecycle {
        self.lifecycle
    }

    pub const fn is_revoked(&self) -> bool {
        matches!(self.lifecycle, JoinGrantLifecycle::Revoked)
    }

    pub const fn is_exhausted(&self) -> bool {
        matches!(self.lifecycle, JoinGrantLifecycle::Exhausted)
    }

    pub fn revoke(&mut self) {
        self.lifecycle = JoinGrantLifecycle::Revoked;
    }

    pub fn check_can_admit(&self, user: UserId) -> Result<(), KernelError> {
        if self.lifecycle != JoinGrantLifecycle::Active {
            return Err(KernelError::Unauthorized);
        }
        match self.spec.audience {
            GrantAudience::Targeted(expected) if expected != user || self.uses >= 1 => {
                Err(KernelError::Unauthorized)
            }
            GrantAudience::Open {
                max_uses: Some(cap),
            } if self.uses >= cap.get() => Err(KernelError::Unauthorized),
            _ => Ok(()),
        }
    }

    pub fn record_admission(&mut self, user: UserId) -> Result<(), KernelError> {
        self.check_can_admit(user)?;
        self.uses = self.uses.saturating_add(1);
        let now_exhausted = match self.spec.audience {
            GrantAudience::Targeted(_) => self.uses >= 1,
            GrantAudience::Open {
                max_uses: Some(cap),
            } => self.uses >= cap.get(),
            GrantAudience::Open { max_uses: None } => false,
        };
        if now_exhausted {
            self.lifecycle = JoinGrantLifecycle::Exhausted;
        }
        Ok(())
    }
}

// ==================== 1. Pairing Offer & Bundle ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOfferV1 {
    pub ceremony: PairingCeremonyId,
    pub secret: CeremonySecret,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
    pub signature: Ed25519Signature,
}

impl PairingOfferV1 {
    pub const fn user(&self) -> UserId {
        self.approver.user
    }

    fn signable_bytes(
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        approver: DeviceRef,
        approver_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        secret.encode(&mut enc);
        approver.user.encode(&mut enc);
        approver.encode(&mut enc);
        approver_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(
        ceremony: PairingCeremonyId,
        secret: CeremonySecret,
        approver: &DeviceIdentity,
        approver_endpoint: EndpointId,
    ) -> Self {
        let approver_ref = approver.device_ref();
        let msg = Self::signable_bytes(ceremony, &secret, approver_ref, approver_endpoint);
        let signature = approver.signing_key().sign(PURPOSE_PAIRING_OFFER, &msg);
        Self {
            ceremony,
            secret,
            approver: approver_ref,
            approver_endpoint,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let msg = Self::signable_bytes(
            self.ceremony,
            &self.secret,
            self.approver,
            self.approver_endpoint,
        );
        verify_ed25519(
            &self.approver.device,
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
        self.secret.encode(encoder);
        self.approver.user.encode(encoder);
        self.approver.encode(encoder);
        self.approver_endpoint.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let ceremony = PairingCeremonyId::decode(decoder)?;
        let secret = CeremonySecret::decode(decoder)?;
        let user = UserId::decode(decoder)?;
        let approver = DeviceRef::decode(decoder)?;
        if user != approver.user {
            return Err(DecodeError::InvalidValue);
        }
        let approver_endpoint = EndpointId::decode(decoder)?;
        let signature = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            ceremony,
            secret,
            approver,
            approver_endpoint,
            signature,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingBundleV1 {
    pub offer: PairingOfferV1,
    pub addrs: Vec<String>,
}

impl PairingBundleV1 {
    pub fn to_exchange_code(&self) -> String {
        encode_exchange_code(PAIRING_CODE_PREFIX, &self.to_canonical_bytes())
    }

    pub fn from_exchange_code(s: &str) -> Result<Self, DecodeError> {
        let bytes = decode_exchange_code(PAIRING_CODE_PREFIX, s)?;
        Self::from_canonical_bytes(&bytes)
    }

    pub fn to_hex(&self) -> String {
        self.to_exchange_code()
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        Self::from_exchange_code(s)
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
    pub secret: CeremonySecret,
    pub issuer_endpoint: EndpointId,
    /// Optional Ed25519 verifying key for the inviter-only BlindDrop claim mailbox
    /// (`mailbox_id = BLAKE3("blind-mailbox/v1" || claim_write_vk || claim_read_vk)`),
    /// authenticated by `signature` so intermediaries cannot hijack offline invite claims.
    pub claim_read_vk: Option<Ed25519PublicKey>,
    pub signature: Ed25519Signature,
}

impl DomainInvitationV1 {
    fn signable_bytes(
        grant: &JoinGrantSpec,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        secret: &CeremonySecret,
        issuer_endpoint: EndpointId,
        claim_read_vk: Option<Ed25519PublicKey>,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(7);
        SchemaVersion.encode(&mut enc);
        grant.encode(&mut enc);
        domain.encode(&mut enc);
        enc.option(space.as_ref());
        secret.encode(&mut enc);
        issuer_endpoint.encode(&mut enc);
        enc.option(claim_read_vk.as_ref());
        enc.into_bytes()
    }

    pub fn sign(
        grant: JoinGrantSpec,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        secret: CeremonySecret,
        issuer: &DeviceIdentity,
        issuer_endpoint: EndpointId,
    ) -> Result<Self, KernelError> {
        Self::sign_with_claim_read_vk(grant, domain, space, secret, issuer, issuer_endpoint, None)
    }

    pub fn sign_with_claim_read_vk(
        grant: JoinGrantSpec,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        secret: CeremonySecret,
        issuer: &DeviceIdentity,
        issuer_endpoint: EndpointId,
        claim_read_vk: Option<Ed25519PublicKey>,
    ) -> Result<Self, KernelError> {
        if grant.issuer != issuer.device_ref() {
            return Err(KernelError::Unauthorized);
        }
        let msg = Self::signable_bytes(
            &grant,
            domain,
            space,
            &secret,
            issuer_endpoint,
            claim_read_vk,
        );
        let signature = issuer.signing_key().sign(PURPOSE_DOMAIN_INVITATION, &msg);
        Ok(Self {
            grant,
            domain,
            space,
            secret,
            issuer_endpoint,
            claim_read_vk,
            signature,
        })
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let msg = Self::signable_bytes(
            &self.grant,
            self.domain,
            self.space,
            &self.secret,
            self.issuer_endpoint,
            self.claim_read_vk,
        );
        verify_ed25519(
            &self.grant.issuer.device,
            PURPOSE_DOMAIN_INVITATION,
            &msg,
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for DomainInvitationV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
        self.domain.encode(encoder);
        encoder.option(self.space.as_ref());
        self.secret.encode(encoder);
        self.issuer_endpoint.encode(encoder);
        encoder.option(self.claim_read_vk.as_ref());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            grant: JoinGrantSpec::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            space: decoder.option()?,
            secret: CeremonySecret::decode(decoder)?,
            issuer_endpoint: EndpointId::decode(decoder)?,
            claim_read_vk: decoder.option()?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationBundleV1 {
    pub invitation: DomainInvitationV1,
    pub entrypoints: Vec<InvitationEntrypoint>,
    pub hint_space_name: Option<String>,
    /// BlindDrop custodian/anchor endpoints where the inviter listens for offline invite claims.
    pub blind_anchors: Vec<InvitationEntrypoint>,
}

impl InvitationBundleV1 {
    pub fn to_exchange_code(&self) -> String {
        encode_exchange_code(INVITATION_CODE_PREFIX, &self.to_canonical_bytes())
    }

    pub fn from_exchange_code(s: &str) -> Result<Self, DecodeError> {
        let bytes = decode_exchange_code(INVITATION_CODE_PREFIX, s)?;
        Self::from_canonical_bytes(&bytes)
    }

    pub fn to_hex(&self) -> String {
        self.to_exchange_code()
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        Self::from_exchange_code(s)
    }
}

impl WireValue for InvitationBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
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
        encoder.array(self.blind_anchors.len() as u64);
        for ep in &self.blind_anchors {
            ep.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let len = decoder.bounded_array_len_max(16)?;
        let mut entrypoints = Vec::new();
        for _ in 0..len {
            entrypoints.push(InvitationEntrypoint::decode(decoder)?);
        }
        let hint_space_name = decoder.optional_text(256)?;
        let blen = decoder.bounded_array_len_max(8)?;
        let mut blind_anchors = Vec::new();
        for _ in 0..blen {
            blind_anchors.push(InvitationEntrypoint::decode(decoder)?);
        }
        Ok(Self {
            invitation,
            entrypoints,
            hint_space_name,
            blind_anchors,
        })
    }
}

// ==================== 3. Recovery Assist Bundle ====================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryAssistBundleV1 {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub assist_secret: CeremonySecret,
}

impl RecoveryAssistBundleV1 {
    pub fn to_exchange_code(&self) -> String {
        encode_exchange_code(RECOVERY_CODE_PREFIX, &self.to_canonical_bytes())
    }

    pub fn from_exchange_code(s: &str) -> Result<Self, DecodeError> {
        let bytes = decode_exchange_code(RECOVERY_CODE_PREFIX, s)?;
        Self::from_canonical_bytes(&bytes)
    }

    pub fn to_hex(&self) -> String {
        self.to_exchange_code()
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        Self::from_exchange_code(s)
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
        self.assist_secret.encode(encoder);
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
        let assist_secret = CeremonySecret::decode(decoder)?;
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
        secret: CeremonySecret,
        candidate_device: DeviceId,
        candidate_hpke: HpkePublicKey,
        candidate_endpoint: EndpointId,
        candidate_beacon: Box<DeviceEndpointBeaconV1>,
        candidate_sig: Ed25519Signature,
    },
    Poll {
        ceremony: PairingCeremonyId,
        secret: CeremonySecret,
        candidate_device: DeviceId,
        poll_nonce: [u8; 32],
        candidate_sig: Ed25519Signature,
    },
}

impl PairingWireReq {
    fn join_signable(
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        candidate_device: DeviceId,
        candidate_hpke: HpkePublicKey,
        candidate_endpoint: EndpointId,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        secret.encode(&mut enc);
        candidate_device.encode(&mut enc);
        candidate_hpke.encode(&mut enc);
        candidate_endpoint.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign_join(
        candidate: &DeviceIdentity,
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        candidate_endpoint: EndpointId,
    ) -> Ed25519Signature {
        let msg = Self::join_signable(
            ceremony,
            secret,
            candidate.device_id(),
            candidate.hpke_public_key(),
            candidate_endpoint,
        );
        candidate.signing_key().sign(PURPOSE_PAIRING_JOIN, &msg)
    }

    pub fn verify_join(
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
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
        verify_ed25519(&candidate_device, PURPOSE_PAIRING_JOIN, &msg, sig)?;
        Ok(())
    }

    fn poll_signable(
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        candidate_device: DeviceId,
        poll_nonce: &[u8; 32],
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        ceremony.encode(&mut enc);
        secret.encode(&mut enc);
        candidate_device.encode(&mut enc);
        enc.bytes(poll_nonce);
        enc.into_bytes()
    }

    pub fn sign_poll(
        candidate: &DeviceIdentity,
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        poll_nonce: &[u8; 32],
    ) -> Ed25519Signature {
        let msg = Self::poll_signable(ceremony, secret, candidate.device_id(), poll_nonce);
        candidate.signing_key().sign(PURPOSE_PAIRING_POLL, &msg)
    }

    pub fn verify_poll(
        ceremony: PairingCeremonyId,
        secret: &CeremonySecret,
        candidate_device: DeviceId,
        poll_nonce: &[u8; 32],
        sig: &Ed25519Signature,
    ) -> Result<(), KernelError> {
        let msg = Self::poll_signable(ceremony, secret, candidate_device, poll_nonce);
        verify_ed25519(&candidate_device, PURPOSE_PAIRING_POLL, &msg, sig)?;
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
                candidate_beacon,
                candidate_sig,
            } => {
                encoder.array(9);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                ceremony.encode(encoder);
                secret.encode(encoder);
                candidate_device.encode(encoder);
                candidate_hpke.encode(encoder);
                candidate_endpoint.encode(encoder);
                candidate_beacon.encode(encoder);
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
                secret.encode(encoder);
                candidate_device.encode(encoder);
                encoder.bytes(poll_nonce);
                candidate_sig.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(9)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 9) => Ok(Self::Join {
                ceremony: PairingCeremonyId::decode(decoder)?,
                secret: CeremonySecret::decode(decoder)?,
                candidate_device: DeviceId::decode(decoder)?,
                candidate_hpke: HpkePublicKey::decode(decoder)?,
                candidate_endpoint: EndpointId::decode(decoder)?,
                candidate_beacon: Box::new(DeviceEndpointBeaconV1::decode(decoder)?),
                candidate_sig: Ed25519Signature::decode(decoder)?,
            }),
            (1, 7) => Ok(Self::Poll {
                ceremony: PairingCeremonyId::decode(decoder)?,
                secret: CeremonySecret::decode(decoder)?,
                candidate_device: DeviceId::decode(decoder)?,
                poll_nonce: decoder.fixed_bytes()?,
                candidate_sig: Ed25519Signature::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Domain control history + zeroizing phase secrets bundle transferred on device pairing/recovery.
/// Enforces non-empty single-domain controls and duplicate-free `PhaseSecret` entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainBootstrapBundle {
    controls: Vec<DomainControlRecordV1>,
    phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
}

impl DomainBootstrapBundle {
    pub fn new(
        controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
    ) -> Result<Self, DecodeError> {
        let Some(first) = controls.first() else {
            return Err(DecodeError::InvalidValue);
        };
        let domain = first.domain;
        if controls.iter().any(|c| c.domain != domain) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            controls,
            phase_secrets,
        })
    }

    pub fn controls(&self) -> &[DomainControlRecordV1] {
        &self.controls
    }

    pub fn phase_secrets(&self) -> &BTreeMap<DomainControlId, PhaseSecret> {
        &self.phase_secrets
    }

    pub fn into_parts(
        self,
    ) -> (
        Vec<DomainControlRecordV1>,
        BTreeMap<DomainControlId, PhaseSecret>,
    ) {
        (self.controls, self.phase_secrets)
    }
}

impl WireValue for DomainBootstrapBundle {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.array(self.controls.len() as u64);
        for dc in &self.controls {
            dc.encode(encoder);
        }
        encoder.array(self.phase_secrets.len() as u64);
        for (cid, secret) in &self.phase_secrets {
            encoder.array(2);
            cid.encode(encoder);
            encoder.bytes(secret.expose_secret());
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let clen = decoder.bounded_array_len_max(2048)?;
        let mut ctrls = Vec::new();
        for _ in 0..clen {
            ctrls.push(DomainControlRecordV1::decode(decoder)?);
        }
        let slen = decoder.bounded_array_len_max(512)?;
        let mut secrets = BTreeMap::new();
        for _ in 0..slen {
            decoder.array(2)?;
            let cid = DomainControlId::decode(decoder)?;
            let key: [u8; 32] = decoder.fixed_bytes()?;
            if secrets.insert(cid, PhaseSecret::from_bytes(key)).is_some() {
                return Err(DecodeError::NonCanonical);
            }
        }
        Self::new(ctrls, secrets)
    }
}

fn pairing_bootstrap_aad(ceremony: PairingCeremonyId, candidate_device: DeviceId) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_PAIRING_BOOTSTRAP_AAD,
        &[ceremony.as_bytes(), candidate_device.as_bytes()],
    )
}

/// HPKE-seals pairing bootstrap bundles exclusively to the approved candidate device's `HpkePublicKey`.
pub fn seal_pairing_bootstrap(
    ceremony: PairingCeremonyId,
    candidate_device: DeviceId,
    candidate_hpke: &HpkePublicKey,
    user_controls: &[UserControlRecordV1],
    endpoint_beacons: &[DeviceEndpointBeaconV1],
    domains: &[DomainBootstrapBundle],
    ephemeral_seed: [u8; 32],
) -> Result<HpkeBox, KernelError> {
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    enc.array(user_controls.len() as u64);
    for uc in user_controls {
        uc.encode(&mut enc);
    }
    enc.array(endpoint_beacons.len() as u64);
    for beacon in endpoint_beacons {
        beacon.encode(&mut enc);
    }
    enc.array(domains.len() as u64);
    for bundle in domains {
        bundle.encode(&mut enc);
    }
    let plain = Zeroizing::new(enc.into_bytes());
    let aad = pairing_bootstrap_aad(ceremony, candidate_device);
    let boxed = hpke_seal(
        candidate_hpke,
        PURPOSE_PAIRING_BOOTSTRAP_INFO,
        &aad,
        &plain,
        ephemeral_seed,
    )?;
    Ok(boxed)
}

/// Decoded pairing bootstrap bundle components for an approved candidate device.
pub type PairingBootstrapPayload = (
    Vec<UserControlRecordV1>,
    Vec<DeviceEndpointBeaconV1>,
    Vec<DomainBootstrapBundle>,
);

/// Opens an HPKE-sealed pairing bootstrap payload on the exact approved candidate device.
pub fn open_pairing_bootstrap(
    ceremony: PairingCeremonyId,
    candidate: &DeviceIdentity,
    sealed_bootstrap: &HpkeBox,
) -> Result<PairingBootstrapPayload, KernelError> {
    let aad = pairing_bootstrap_aad(ceremony, candidate.device_id());
    let plain =
        candidate
            .hpke_key()
            .open(sealed_bootstrap, PURPOSE_PAIRING_BOOTSTRAP_INFO, &aad)?;
    let mut decoder = Decoder::new(&plain);
    decoder.array(4)?;
    SchemaVersion::decode(&mut decoder)?;
    let ulen = decoder.bounded_array_len_max(512)?;
    let mut user_controls = Vec::new();
    for _ in 0..ulen {
        user_controls.push(UserControlRecordV1::decode(&mut decoder)?);
    }
    let blen = decoder.bounded_array_len_max(512)?;
    let mut endpoint_beacons = Vec::new();
    for _ in 0..blen {
        endpoint_beacons.push(DeviceEndpointBeaconV1::decode(&mut decoder)?);
    }
    let dlen = decoder.bounded_array_len_max(512)?;
    let mut domains = Vec::new();
    for _ in 0..dlen {
        domains.push(DomainBootstrapBundle::decode(&mut decoder)?);
    }
    decoder.finish()?;
    Ok((user_controls, endpoint_beacons, domains))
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

const PURPOSE_INVITATION_CLAIM: &[u8] = b"spacekernel/invitation-claim/v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationWireReq {
    pub invitation: DomainInvitationV1,
    pub claimer_user_controls: Vec<UserControlRecordV1>,
    pub claimer_device: DeviceRef,
    pub claimer_endpoint: EndpointId,
    pub claimer_beacon: DeviceEndpointBeaconV1,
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
        invitation.secret.encode(&mut enc);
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
        claimer.signing_key().sign(PURPOSE_INVITATION_CLAIM, &msg)
    }

    pub fn verify_claim(&self) -> Result<(), KernelError> {
        let msg = Self::claim_signing_payload(
            &self.invitation,
            self.claimer_device,
            self.claimer_endpoint,
        );
        verify_ed25519(
            &self.claimer_device.device,
            PURPOSE_INVITATION_CLAIM,
            &msg,
            &self.claimer_sig,
        )?;
        Ok(())
    }
}

impl WireValue for InvitationWireReq {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.claimer_user_controls.len() as u64);
        for uc in &self.claimer_user_controls {
            uc.encode(encoder);
        }
        self.claimer_device.encode(encoder);
        self.claimer_endpoint.encode(encoder);
        self.claimer_beacon.encode(encoder);
        self.claimer_sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let ulen = decoder.bounded_array_len_max(512)?;
        let mut claimer_user_controls = Vec::new();
        for _ in 0..ulen {
            claimer_user_controls.push(UserControlRecordV1::decode(decoder)?);
        }
        let claimer_device = DeviceRef::decode(decoder)?;
        let claimer_endpoint = EndpointId::decode(decoder)?;
        let claimer_beacon = DeviceEndpointBeaconV1::decode(decoder)?;
        let claimer_sig = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            invitation,
            claimer_user_controls,
            claimer_device,
            claimer_endpoint,
            claimer_beacon,
            claimer_sig,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvitationWireResp {
    Admitted {
        member_user_controls: Vec<UserControlRecordV1>,
        member_endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
        domain_controls: Vec<DomainControlRecordV1>,
        phase_secrets: BTreeMap<DomainControlId, PhaseSecret>,
        has_more: bool,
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
                member_endpoint_beacons,
                domain_controls,
                phase_secrets,
                has_more,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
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
                for (cid, secret) in phase_secrets {
                    encoder.array(2);
                    cid.encode(encoder);
                    encoder.bytes(secret.expose_secret());
                }
                encoder.boolean(*has_more);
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
        let len = decoder.bounded_array_len_max(7)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 7) => {
                let ulen = decoder.bounded_array_len_max(512)?;
                let mut member_user_controls = Vec::new();
                for _ in 0..ulen {
                    member_user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let blen = decoder.bounded_array_len_max(512)?;
                let mut member_endpoint_beacons = Vec::new();
                for _ in 0..blen {
                    member_endpoint_beacons.push(DeviceEndpointBeaconV1::decode(decoder)?);
                }
                let clen = decoder.bounded_array_len_max(2048)?;
                let mut domain_controls = Vec::new();
                for _ in 0..clen {
                    domain_controls.push(DomainControlRecordV1::decode(decoder)?);
                }
                let slen = decoder.bounded_array_len_max(512)?;
                let mut phase_secrets = BTreeMap::new();
                for _ in 0..slen {
                    decoder.array(2)?;
                    let cid = DomainControlId::decode(decoder)?;
                    let key: [u8; 32] = decoder.fixed_bytes()?;
                    if phase_secrets
                        .insert(cid, PhaseSecret::from_bytes(key))
                        .is_some()
                    {
                        return Err(DecodeError::NonCanonical);
                    }
                }
                let has_more = decoder.boolean()?;
                Ok(Self::Admitted {
                    member_user_controls,
                    member_endpoint_beacons,
                    domain_controls,
                    phase_secrets,
                    has_more,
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
        assist_secret: CeremonySecret,
    },
    Prove {
        user: UserId,
        nonce: [u8; 32],
        root_signature: Ed25519Signature,
        new_controls: Vec<UserControlRecordV1>,
        new_beacon: Box<DeviceEndpointBeaconV1>,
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
        user_identity.user_id().encode(&mut enc);
        enc.bytes(nonce);
        user_identity
            .root_key()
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
            &user,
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
                assist_secret.encode(encoder);
            }
            Self::Prove {
                user,
                nonce,
                root_signature,
                new_controls,
                new_beacon,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                user.encode(encoder);
                encoder.bytes(nonce);
                root_signature.encode(encoder);
                encoder.array(new_controls.len() as u64);
                for uc in new_controls {
                    uc.encode(encoder);
                }
                new_beacon.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(7)?;
        SchemaVersion::decode(decoder)?;
        match (decoder.unsigned()?, len) {
            (0, 4) => Ok(Self::Start {
                user: UserId::decode(decoder)?,
                assist_secret: CeremonySecret::decode(decoder)?,
            }),
            (1, 7) => {
                let user = UserId::decode(decoder)?;
                let nonce: [u8; 32] = decoder.fixed_bytes()?;
                let root_signature = Ed25519Signature::decode(decoder)?;
                let n = decoder.bounded_array_len_max(32)?;
                let mut new_controls = Vec::new();
                for _ in 0..n {
                    new_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let new_beacon = Box::new(DeviceEndpointBeaconV1::decode(decoder)?);
                Ok(Self::Prove {
                    user,
                    nonce,
                    root_signature,
                    new_controls,
                    new_beacon,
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
        endpoint_beacons: Vec<DeviceEndpointBeaconV1>,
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
                endpoint_beacons,
                domains,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.array(user_controls.len() as u64);
                for uc in user_controls {
                    uc.encode(encoder);
                }
                encoder.array(endpoint_beacons.len() as u64);
                for beacon in endpoint_beacons {
                    beacon.encode(encoder);
                }
                encoder.array(domains.len() as u64);
                for bundle in domains {
                    bundle.encode(encoder);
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
        let len = decoder.bounded_array_len_max(5)?;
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
            (1, 5) => {
                let ulen = decoder.bounded_array_len_max(512)?;
                let mut user_controls = Vec::new();
                for _ in 0..ulen {
                    user_controls.push(UserControlRecordV1::decode(decoder)?);
                }
                let blen = decoder.bounded_array_len_max(512)?;
                let mut endpoint_beacons = Vec::new();
                for _ in 0..blen {
                    endpoint_beacons.push(DeviceEndpointBeaconV1::decode(decoder)?);
                }
                let dlen = decoder.bounded_array_len_max(512)?;
                let mut domains = Vec::new();
                for _ in 0..dlen {
                    domains.push(DomainBootstrapBundle::decode(decoder)?);
                }
                Ok(Self::Recovered {
                    user_controls,
                    endpoint_beacons,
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

#[cfg(test)]
mod tests {
    use protocol_core::SigningKeyPair;

    use super::*;
    use crate::identity::UserIdentity;

    #[test]
    fn domain_invitation_authenticates_claim_read_vk_and_bundle_blind_anchors() {
        let user = UserIdentity::from_seed([0x11; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [0x22; 32]);
        let read_kp = SigningKeyPair::from_seed([0x33; 32]);
        let grant = JoinGrantSpec {
            grant_id: InvitationId::from_bytes([0x44; 32]),
            issuer: dev.device_ref(),
            role: GrantableRole::Editor,
            audience: GrantAudience::Open {
                max_uses: NonZeroU32::new(1),
            },
            expires_at_unix_secs: Some(1_900_000_000),
        };
        let inv = DomainInvitationV1::sign_with_claim_read_vk(
            grant,
            AccessDomainId::from_bytes([0x55; 32]),
            None,
            CeremonySecret::from_bytes([0x66; 32]),
            &dev,
            EndpointId::from_bytes([0x77; 32]),
            Some(read_kp.verifying_key()),
        )
        .expect("sign invitation");
        inv.verify().expect("verify valid invitation");

        // Tampering with claim_read_vk MUST invalidate the issuer signature!
        let mut tampered_vk = inv.clone();
        tampered_vk.claim_read_vk = Some(Ed25519PublicKey::from_bytes([0x88; 32]));
        assert!(tampered_vk.verify().is_err());
        let mut stripped_vk = inv.clone();
        stripped_vk.claim_read_vk = None;
        assert!(stripped_vk.verify().is_err());

        let bundle = InvitationBundleV1 {
            invitation: inv,
            entrypoints: vec![InvitationEntrypoint {
                endpoint: EndpointId::from_bytes([0x77; 32]),
                addrs: vec!["https://relay.example".to_owned()],
            }],
            hint_space_name: Some("Team Space".to_owned()),
            blind_anchors: vec![InvitationEntrypoint {
                endpoint: EndpointId::from_bytes([0x99; 32]),
                addrs: vec!["https://anchor.example".to_owned()],
            }],
        };
        let encoded = bundle.to_exchange_code();
        let decoded = InvitationBundleV1::from_exchange_code(&encoded).expect("decode code");
        assert_eq!(decoded, bundle);
    }
}
