//! L1 Identity primitive & pure synchronous bidirectional Ed25519 device handshake state machine.

use std::collections::BTreeMap;

use protocol_core::{
    DecodeError, Decoder, DeviceId, DeviceRef, Ed25519Signature, Encoder, EndpointId, HpkeKeyPair,
    HpkePublicKey, SchemaVersion, SigningKeyPair, UserId, WireValue, domain_separated_hash,
    verify_ed25519,
};
use zeroize::Zeroizing;

use crate::error::KernelError;

const PURPOSE_USER_CONTROL: &[u8] = b"noosalt/user-control/v1";
const PURPOSE_PEER_HANDSHAKE: &[u8] = b"noosalt/peer-handshake/v1";

#[derive(Clone, Debug)]
pub struct UserIdentity {
    user_id: UserId,
    root_key: SigningKeyPair,
}

impl UserIdentity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let root_key = SigningKeyPair::from_seed(seed);
        let user_id = UserId::from_bytes(root_key.verifying_bytes());
        Self { user_id, root_key }
    }

    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub const fn root_key(&self) -> &SigningKeyPair {
        &self.root_key
    }
}

#[derive(Clone, Debug)]
pub struct DeviceIdentity {
    user_id: UserId,
    device_id: DeviceId,
    signing_key: SigningKeyPair,
    hpke_key: HpkeKeyPair,
}

impl DeviceIdentity {
    pub fn from_seed(user_id: UserId, seed: [u8; 32]) -> Self {
        let signing_key = SigningKeyPair::from_seed(seed);
        let device_id = DeviceId::from_bytes(signing_key.verifying_bytes());
        let hpke_seed = Zeroizing::new(domain_separated_hash(
            b"noosalt/device-hpke-seed/v1",
            &[&seed],
        ));
        let hpke_key = HpkeKeyPair::from_seed(*hpke_seed);
        Self {
            user_id,
            device_id,
            signing_key,
            hpke_key,
        }
    }

    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub const fn signing_key(&self) -> &SigningKeyPair {
        &self.signing_key
    }

    pub const fn hpke_key(&self) -> &HpkeKeyPair {
        &self.hpke_key
    }

    pub const fn device_ref(&self) -> DeviceRef {
        DeviceRef {
            user: self.user_id,
            device: self.device_id,
        }
    }

    pub const fn hpke_public_key(&self) -> HpkePublicKey {
        self.hpke_key.public_key()
    }

    pub fn sign(&self, purpose: &[u8], payload: &[u8]) -> Ed25519Signature {
        self.signing_key.sign(purpose, payload)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserControlOp {
    AuthorizeDevice {
        device: DeviceId,
        hpke_pubkey: HpkePublicKey,
    },
    RetireDevice {
        device: DeviceId,
    },
    SetDeviceEndpoint {
        device: DeviceId,
        endpoint: EndpointId,
    },
    SetManagementHost {
        device: DeviceId,
    },
}

impl WireValue for UserControlOp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AuthorizeDevice {
                device,
                hpke_pubkey,
            } => {
                encoder.array(3);
                encoder.unsigned(0);
                device.encode(encoder);
                hpke_pubkey.encode(encoder);
            }
            Self::RetireDevice { device } => {
                encoder.array(2);
                encoder.unsigned(1);
                device.encode(encoder);
            }
            Self::SetDeviceEndpoint { device, endpoint } => {
                encoder.array(3);
                encoder.unsigned(2);
                device.encode(encoder);
                endpoint.encode(encoder);
            }
            Self::SetManagementHost { device } => {
                encoder.array(2);
                encoder.unsigned(3);
                device.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        match (decoder.unsigned()?, len) {
            (0, 3) => Ok(Self::AuthorizeDevice {
                device: DeviceId::decode(decoder)?,
                hpke_pubkey: HpkePublicKey::decode(decoder)?,
            }),
            (1, 2) => Ok(Self::RetireDevice {
                device: DeviceId::decode(decoder)?,
            }),
            (2, 3) => Ok(Self::SetDeviceEndpoint {
                device: DeviceId::decode(decoder)?,
                endpoint: EndpointId::decode(decoder)?,
            }),
            (3, 2) => Ok(Self::SetManagementHost {
                device: DeviceId::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UserControlSigner {
    #[default]
    RootKey,
    ManagementDevice(DeviceId),
}

impl WireValue for UserControlSigner {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::RootKey => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::ManagementDevice(device) => {
                encoder.array(2);
                encoder.unsigned(1);
                device.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(2)?;
        match (decoder.unsigned()?, len) {
            (0, 1) => Ok(Self::RootKey),
            (1, 2) => Ok(Self::ManagementDevice(DeviceId::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserControlRecordV1 {
    pub user: UserId,
    pub seq: u64,
    pub op: UserControlOp,
    pub signer: UserControlSigner,
    pub signature: Ed25519Signature,
}

impl UserControlRecordV1 {
    fn payload_bytes(
        user: UserId,
        seq: u64,
        op: UserControlOp,
        signer: UserControlSigner,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        user.encode(&mut enc);
        enc.unsigned(seq);
        op.encode(&mut enc);
        signer.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(identity: &UserIdentity, seq: u64, op: UserControlOp) -> Self {
        let signer = UserControlSigner::RootKey;
        let payload = Self::payload_bytes(identity.user_id, seq, op, signer);
        let signature = identity.root_key.sign(PURPOSE_USER_CONTROL, &payload);
        Self {
            user: identity.user_id,
            seq,
            op,
            signer,
            signature,
        }
    }

    pub fn sign_by_device(device: &DeviceIdentity, seq: u64, op: UserControlOp) -> Self {
        let signer = UserControlSigner::ManagementDevice(device.device_id);
        let payload = Self::payload_bytes(device.user_id, seq, op, signer);
        let signature = device.signing_key.sign(PURPOSE_USER_CONTROL, &payload);
        Self {
            user: device.user_id,
            seq,
            op,
            signer,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let payload = Self::payload_bytes(self.user, self.seq, self.op, self.signer);
        match &self.signer {
            UserControlSigner::RootKey => {
                verify_ed25519(&self.user, PURPOSE_USER_CONTROL, &payload, &self.signature)?;
            }
            UserControlSigner::ManagementDevice(dev) => {
                verify_ed25519(dev, PURPOSE_USER_CONTROL, &payload, &self.signature)?;
            }
        }
        Ok(())
    }
}

impl WireValue for UserControlRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.user.encode(encoder);
        encoder.unsigned(self.seq);
        self.op.encode(encoder);
        self.signer.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            seq: decoder.unsigned()?,
            op: UserControlOp::decode(decoder)?,
            signer: UserControlSigner::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Lifecycle state of an authorized device in a user's `UserControlState`.
/// Active devices ALWAYS carry their `HpkePublicKey`; retired devices automatically drop both
/// `hpke_pubkey` and `endpoint` so stale endpoints or HPKE-less active devices are unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceStatus {
    Active {
        hpke_pubkey: HpkePublicKey,
        endpoint: Option<EndpointId>,
    },
    Retired,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserControlState {
    user: Option<UserId>,
    records: Vec<UserControlRecordV1>,
    devices: BTreeMap<DeviceId, DeviceStatus>,
    management_host: Option<DeviceId>,
}

impl UserControlState {
    #[cfg(test)]
    pub(crate) fn from_test_active_devices(user: UserId, devices: &[DeviceId]) -> Self {
        let mut map = BTreeMap::new();
        for &dev in devices {
            map.insert(
                dev,
                DeviceStatus::Active {
                    hpke_pubkey: HpkePublicKey::from_bytes(*dev.as_bytes()),
                    endpoint: None,
                },
            );
        }
        Self {
            user: Some(user),
            records: Vec::new(),
            management_host: devices.first().copied(),
            devices: map,
        }
    }

    pub const fn user(&self) -> Option<UserId> {
        self.user
    }

    pub fn records(&self) -> &[UserControlRecordV1] {
        &self.records
    }

    pub fn devices(&self) -> &BTreeMap<DeviceId, DeviceStatus> {
        &self.devices
    }

    pub const fn management_host(&self) -> Option<DeviceId> {
        self.management_host
    }

    pub fn device_endpoint(&self, device: DeviceId) -> Option<EndpointId> {
        match self.devices.get(&device) {
            Some(DeviceStatus::Active { endpoint, .. }) => *endpoint,
            _ => None,
        }
    }

    pub fn device_endpoints(&self) -> impl Iterator<Item = (DeviceId, EndpointId)> + '_ {
        self.devices.iter().filter_map(|(&dev, st)| match st {
            DeviceStatus::Active {
                endpoint: Some(ep), ..
            } => Some((dev, *ep)),
            _ => None,
        })
    }

    fn signer_authority_rank(signer: UserControlSigner, management_host: Option<DeviceId>) -> u8 {
        match signer {
            UserControlSigner::RootKey => 3,
            UserControlSigner::ManagementDevice(dev) if management_host == Some(dev) => 2,
            UserControlSigner::ManagementDevice(_) => 1,
        }
    }

    pub fn apply(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        if let Some(bound_user) = self.user
            && bound_user != record.user
        {
            return Err(KernelError::InvalidControlChain);
        }
        let expected_seq = self.records.len() as u64;
        if record.seq < expected_seq {
            // Fast idempotent duplicate check before Ed25519 verification: exact equality
            // against an already-verified historical record needs no signature re-check.
            let idx = usize::try_from(record.seq).map_err(|_| KernelError::InvalidControlChain)?;
            if self.records.get(idx) == Some(&record) {
                return Ok(());
            }
            record.verify()?;
            // Deterministic authority preemption: higher-authority signers
            // (`RootKey > management_host > non-management device`) preempt lower-authority
            // conflicting tails at the same `seq` so a compromised device cannot fork-block
            // its own retirement.
            let mut prefix = Self::default();
            for prev_rec in &self.records[..idx] {
                prefix.apply(prev_rec.clone())?;
            }
            let incoming_rank = Self::signer_authority_rank(record.signer, prefix.management_host);
            let mut probe = prefix.clone();
            let mut all_tail_strictly_lower = true;
            for tail_rec in &self.records[idx..] {
                let tail_rank = Self::signer_authority_rank(tail_rec.signer, probe.management_host);
                if tail_rank >= incoming_rank {
                    all_tail_strictly_lower = false;
                    break;
                }
                if probe.apply(tail_rec.clone()).is_err() {
                    all_tail_strictly_lower = false;
                    break;
                }
            }
            if all_tail_strictly_lower {
                prefix.apply(record)?;
                *self = prefix;
                return Ok(());
            }
            return Err(KernelError::InvalidControlChain);
        }
        record.verify()?;
        if record.seq != expected_seq {
            return Err(KernelError::InvalidControlChain);
        }
        if let UserControlSigner::ManagementDevice(dev) = record.signer {
            if !self.is_device_active(dev) {
                return Err(KernelError::DeviceRetired);
            }
            let allowed_for_device = match record.op {
                UserControlOp::SetDeviceEndpoint { device, .. } => {
                    device == dev || self.management_host == Some(dev)
                }
                UserControlOp::SetManagementHost { .. } => self.management_host == Some(dev),
                UserControlOp::AuthorizeDevice { .. } | UserControlOp::RetireDevice { .. } => {
                    self.management_host == Some(dev)
                }
            };
            if !allowed_for_device {
                return Err(KernelError::Unauthorized);
            }
        }
        match record.op {
            UserControlOp::AuthorizeDevice {
                device,
                hpke_pubkey,
            } => {
                // Once retired, a device key can never be re-authorized.
                match self.devices.get(&device) {
                    Some(DeviceStatus::Retired) => return Err(KernelError::DeviceRetired),
                    Some(DeviceStatus::Active { endpoint, .. }) => {
                        let ep = *endpoint;
                        self.devices.insert(
                            device,
                            DeviceStatus::Active {
                                hpke_pubkey,
                                endpoint: ep,
                            },
                        );
                    }
                    None => {
                        self.devices.insert(
                            device,
                            DeviceStatus::Active {
                                hpke_pubkey,
                                endpoint: None,
                            },
                        );
                    }
                }
                if self.management_host.is_none() {
                    self.management_host = Some(device);
                }
            }
            UserControlOp::RetireDevice { device } => {
                // Only legitimately authorized devices may be retired; never insert an unknown
                // device as `Retired` (which would poison `was_device_ever_authorized`).
                if !self.devices.contains_key(&device) {
                    return Err(KernelError::Unauthorized);
                }
                self.devices.insert(device, DeviceStatus::Retired);
                if self.management_host == Some(device) {
                    self.management_host = self.devices.iter().find_map(|(&d, st)| {
                        matches!(st, DeviceStatus::Active { .. }).then_some(d)
                    });
                }
            }
            UserControlOp::SetDeviceEndpoint { device, endpoint } => {
                let Some(DeviceStatus::Active { endpoint: slot, .. }) =
                    self.devices.get_mut(&device)
                else {
                    return Err(KernelError::DeviceRetired);
                };
                *slot = Some(endpoint);
            }
            UserControlOp::SetManagementHost { device } => {
                if !self.is_device_active(device) {
                    return Err(KernelError::DeviceRetired);
                }
                self.management_host = Some(device);
            }
        }
        self.user = Some(record.user);
        self.records.push(record);
        Ok(())
    }

    pub fn is_device_active(&self, device: DeviceId) -> bool {
        matches!(self.devices.get(&device), Some(DeviceStatus::Active { .. }))
    }

    /// Returns `true` iff `device` was legitimately authorized in this user's control chain
    /// (whether currently active or subsequently retired). Used to admit historical records
    /// explicitly covered by an authoritative `HistorySeal` even after device retirement (D6).
    pub fn was_device_ever_authorized(&self, device: DeviceId) -> bool {
        self.devices.contains_key(&device)
    }

    pub fn active_device_hpke_keys(&self) -> Vec<(DeviceId, HpkePublicKey)> {
        self.devices
            .iter()
            .filter_map(|(&dev, st)| match st {
                DeviceStatus::Active { hpke_pubkey, .. } => Some((dev, *hpke_pubkey)),
                DeviceStatus::Retired => None,
            })
            .collect()
    }

    pub fn active_device_hpke_key(&self, device: DeviceId) -> Option<HpkePublicKey> {
        match self.devices.get(&device) {
            Some(DeviceStatus::Active { hpke_pubkey, .. }) => Some(*hpke_pubkey),
            Some(DeviceStatus::Retired) | None => None,
        }
    }
}

// ==================== Pure Synchronous PeerLink Handshake State Machine ====================

pub const MAX_HANDSHAKE_META_BYTES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandshakeHello {
    pub device: DeviceRef,
    /// Authenticated transport endpoint bound into the signed handshake transcript
    /// to prevent cross-stream MitM handshake relay.
    pub endpoint: EndpointId,
    pub nonce: [u8; 32],
    /// Opaque upper-layer capability metadata (e.g. `PeerCaps` canonical CBOR),
    /// cryptographically bound inside the signed handshake transcript.
    peer_meta: Vec<u8>,
}

impl HandshakeHello {
    pub fn new(
        device: DeviceRef,
        endpoint: EndpointId,
        nonce: [u8; 32],
        peer_meta: Vec<u8>,
    ) -> Result<Self, DecodeError> {
        if peer_meta.len() > MAX_HANDSHAKE_META_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self {
            device,
            endpoint,
            nonce,
            peer_meta,
        })
    }

    pub fn peer_meta(&self) -> &[u8] {
        &self.peer_meta
    }
}

impl WireValue for HandshakeHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.device.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.bytes(&self.nonce);
        encoder.bytes(&self.peer_meta);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let device = DeviceRef::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let nonce: [u8; 32] = decoder.fixed_bytes()?;
        let peer_meta = decoder.bounded_bytes(MAX_HANDSHAKE_META_BYTES)?;
        Self::new(device, endpoint, nonce, peer_meta)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandshakeAuth {
    pub hello: HandshakeHello,
    pub signature: Ed25519Signature,
}

impl WireValue for HandshakeAuth {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.hello.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            hello: HandshakeHello::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Cryptographically verified peer link witness, constructible ONLY by completing
/// `PeerHandshakeInitiator::verify_server_and_finish` or `PeerHandshakeResponder::verify_client_finish`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPeerLink {
    peer: DeviceRef,
    peer_endpoint: EndpointId,
    peer_meta: Vec<u8>,
}

impl VerifiedPeerLink {
    pub const fn peer(&self) -> DeviceRef {
        self.peer
    }

    pub const fn peer_endpoint(&self) -> EndpointId {
        self.peer_endpoint
    }

    pub fn peer_meta(&self) -> &[u8] {
        &self.peer_meta
    }
}

fn handshake_transcript(
    role_tag: &[u8],
    client: &HandshakeHello,
    server: &HandshakeHello,
) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(3);
    enc.bytes(role_tag);
    client.encode(&mut enc);
    server.encode(&mut enc);
    enc.into_bytes()
}

pub struct PeerHandshakeInitiator {
    client_hello: HandshakeHello,
    expected_server_endpoint: EndpointId,
}

impl PeerHandshakeInitiator {
    pub fn start(
        local: &DeviceIdentity,
        local_endpoint: EndpointId,
        expected_server_endpoint: EndpointId,
        nonce: [u8; 32],
        peer_meta: Vec<u8>,
    ) -> Result<(Self, HandshakeHello), KernelError> {
        let hello = HandshakeHello::new(local.device_ref(), local_endpoint, nonce, peer_meta)?;
        Ok((
            Self {
                client_hello: hello.clone(),
                expected_server_endpoint,
            },
            hello,
        ))
    }

    pub fn verify_server_and_finish(
        self,
        local: &DeviceIdentity,
        server_auth: &HandshakeAuth,
        users: &BTreeMap<UserId, UserControlState>,
    ) -> Result<(VerifiedPeerLink, Ed25519Signature), KernelError> {
        let user_state = users
            .get(&server_auth.hello.device.user)
            .ok_or(KernelError::UnknownUser)?;
        let device_active = user_state.is_device_active(server_auth.hello.device.device);
        self.verify_server_and_finish_checked(server_auth, true, device_active, |transcript| {
            local.signing_key.sign(PURPOSE_PEER_HANDSHAKE, transcript)
        })
    }

    fn verify_server_and_finish_checked(
        self,
        server_auth: &HandshakeAuth,
        user_known: bool,
        device_active: bool,
        sign_client: impl FnOnce(&[u8]) -> Ed25519Signature,
    ) -> Result<(VerifiedPeerLink, Ed25519Signature), KernelError> {
        if server_auth.hello.endpoint != self.expected_server_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        if !user_known {
            return Err(KernelError::UnknownUser);
        }
        if !device_active {
            return Err(KernelError::DeviceRetired);
        }
        let server_transcript =
            handshake_transcript(b"server", &self.client_hello, &server_auth.hello);
        verify_ed25519(
            &server_auth.hello.device.device,
            PURPOSE_PEER_HANDSHAKE,
            &server_transcript,
            &server_auth.signature,
        )
        .map_err(|_| KernelError::InvalidHandshake)?;

        let client_transcript =
            handshake_transcript(b"client", &self.client_hello, &server_auth.hello);
        let client_sig = sign_client(&client_transcript);
        Ok((
            VerifiedPeerLink {
                peer: server_auth.hello.device,
                peer_endpoint: server_auth.hello.endpoint,
                peer_meta: server_auth.hello.peer_meta.clone(),
            },
            client_sig,
        ))
    }
}

pub struct PeerHandshakeResponder {
    client_hello: HandshakeHello,
    server_hello: HandshakeHello,
    expected_client_endpoint: EndpointId,
}

impl PeerHandshakeResponder {
    pub fn respond(
        local: &DeviceIdentity,
        local_endpoint: EndpointId,
        expected_client_endpoint: EndpointId,
        server_nonce: [u8; 32],
        server_meta: Vec<u8>,
        client_hello: HandshakeHello,
    ) -> Result<(Self, HandshakeAuth), KernelError> {
        if client_hello.endpoint != expected_client_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        let server_hello = HandshakeHello::new(
            local.device_ref(),
            local_endpoint,
            server_nonce,
            server_meta,
        )?;
        let transcript = handshake_transcript(b"server", &client_hello, &server_hello);
        let signature = local.signing_key.sign(PURPOSE_PEER_HANDSHAKE, &transcript);
        Ok((
            Self {
                client_hello,
                server_hello: server_hello.clone(),
                expected_client_endpoint,
            },
            HandshakeAuth {
                hello: server_hello,
                signature,
            },
        ))
    }

    pub fn verify_client_finish(
        self,
        client_sig: &Ed25519Signature,
        users: &BTreeMap<UserId, UserControlState>,
    ) -> Result<VerifiedPeerLink, KernelError> {
        let user_state = users
            .get(&self.client_hello.device.user)
            .ok_or(KernelError::UnknownUser)?;
        let device_active = user_state.is_device_active(self.client_hello.device.device);
        self.verify_client_finish_checked(client_sig, true, device_active)
    }

    fn verify_client_finish_checked(
        self,
        client_sig: &Ed25519Signature,
        user_known: bool,
        device_active: bool,
    ) -> Result<VerifiedPeerLink, KernelError> {
        if self.client_hello.endpoint != self.expected_client_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        if !user_known {
            return Err(KernelError::UnknownUser);
        }
        if !device_active {
            return Err(KernelError::DeviceRetired);
        }
        let transcript = handshake_transcript(b"client", &self.client_hello, &self.server_hello);
        verify_ed25519(
            &self.client_hello.device.device,
            PURPOSE_PEER_HANDSHAKE,
            &transcript,
            client_sig,
        )
        .map_err(|_| KernelError::InvalidHandshake)?;
        Ok(VerifiedPeerLink {
            peer: self.client_hello.device,
            peer_endpoint: self.client_hello.endpoint,
            peer_meta: self.client_hello.peer_meta,
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use protocol_core::CoreError;

    /// Sound Dolev-Yao symbolic signature verification:
    /// A signature over `(device, purpose, transcript)` verifies ONLY if the 64-byte signature
    /// encodes the exact `(device_tag, role_tag_byte, transcript_len)` — modeling unforgeability
    /// and strict role-tag separation without expanding Curve25519 scalar multiplication.
    #[allow(
        dead_code,
        reason = "invoked via #[kani::stub] during Kani verification"
    )]
    fn symbolic_verify_ed25519<V: protocol_core::Ed25519VerifyingId>(
        verifying_id: &V,
        purpose: &[u8],
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), CoreError> {
        let sig = signature.as_bytes();
        // `handshake_transcript` encodes CBOR array [role_tag, client_hello, server_hello].
        // Byte 0 is 0x83 (array len 3), byte 1 is 0x46 (6-byte bstr), byte 2 is b'c' or b's'.
        let role_byte = message.get(2).copied().unwrap_or(0);
        if purpose == PURPOSE_PEER_HANDSHAKE
            && sig[0] == verifying_id.verifying_bytes()[0]
            && sig[1] == role_byte
            && sig[2] == (message.len() as u8)
        {
            Ok(())
        } else {
            Err(CoreError::InvalidSignature)
        }
    }

    /// Proves that `handshake_transcript` strictly separates `"server"` vs `"client"` roles
    /// (preventing reflection attacks) and that `PeerHandshakeResponder::verify_client_finish_checked`
    /// rejects unknown users, retired devices, and reflected server signatures!
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::stub(protocol_core::verify_ed25519, symbolic_verify_ed25519)]
    fn peer_handshake_role_separation_and_auth_enforcement() {
        let client_user = UserId::from_bytes([kani::any::<u8>(); 32]);
        let client_dev = DeviceId::from_bytes([kani::any::<u8>(); 32]);
        let server_user = UserId::from_bytes([kani::any::<u8>(); 32]);
        let server_dev = DeviceId::from_bytes([kani::any::<u8>(); 32]);
        let client_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);
        let expected_client_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);
        let server_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);

        let Ok(client_hello) = HandshakeHello::new(
            DeviceRef {
                user: client_user,
                device: client_dev,
            },
            client_ep,
            [kani::any::<u8>(); 32],
            vec![kani::any::<u8>()],
        ) else {
            return;
        };
        let Ok(server_hello) = HandshakeHello::new(
            DeviceRef {
                user: server_user,
                device: server_dev,
            },
            server_ep,
            [kani::any::<u8>(); 32],
            vec![kani::any::<u8>()],
        ) else {
            return;
        };

        // 1. Transcript role separation: server & client transcripts MUST NEVER collide.
        let t_server = handshake_transcript(b"server", &client_hello, &server_hello);
        let t_client = handshake_transcript(b"client", &client_hello, &server_hello);
        assert_ne!(t_server, t_client);

        let known_user: bool = kani::any();
        let device_active: bool = kani::any();

        // 2. Symbolic client signature (including attacker reflecting server signature b's'!).
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0] = kani::any();
        sig_bytes[1] = kani::any();
        sig_bytes[2] = kani::any();
        let client_sig = Ed25519Signature::from_bytes(sig_bytes);

        let responder = PeerHandshakeResponder {
            client_hello: client_hello.clone(),
            server_hello,
            expected_client_endpoint: expected_client_ep,
        };
        match responder.verify_client_finish_checked(&client_sig, known_user, device_active) {
            Ok(verified) => {
                assert_eq!(client_ep, expected_client_ep);
                assert!(known_user);
                assert!(device_active);
                // Reflected server role ('s') can NEVER pass client verification ('c')!
                assert_eq!(sig_bytes[1], b'c');
                assert_eq!(sig_bytes[0], client_dev.as_bytes()[0]);
                assert_eq!(verified.peer(), client_hello.device);
                assert_eq!(verified.peer_endpoint(), expected_client_ep);
                assert_eq!(verified.peer_meta(), client_hello.peer_meta());
            }
            Err(KernelError::UnknownUser) => {
                assert_eq!(client_ep, expected_client_ep);
                assert!(!known_user);
            }
            Err(KernelError::DeviceRetired) => {
                assert_eq!(client_ep, expected_client_ep);
                assert!(known_user && !device_active);
            }
            Err(KernelError::InvalidHandshake) => {
                assert!(client_ep != expected_client_ep || (known_user && device_active));
            }
            Err(_) => unreachable!(),
        }
    }

    /// Proves client-side `PeerHandshakeInitiator::verify_server_and_finish_checked` enforces:
    /// - mismatched transport server endpoint -> `InvalidHandshake`;
    /// - unknown server user -> `UnknownUser`, retired server device -> `DeviceRetired`;
    /// - reflected client signature (`b'c'`) or mismatched server device -> `InvalidHandshake`;
    /// - client signing oracle is MATHEMATICALLY UNREACHABLE unless server auth succeeds;
    /// - client transcript passed to signing oracle strictly carries role `'c'`.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::stub(protocol_core::verify_ed25519, symbolic_verify_ed25519)]
    fn peer_handshake_initiator_server_auth_and_role_separation() {
        let client_user = UserId::from_bytes([kani::any::<u8>(); 32]);
        let client_dev = DeviceId::from_bytes([kani::any::<u8>(); 32]);
        let server_user = UserId::from_bytes([kani::any::<u8>(); 32]);
        let server_dev = DeviceId::from_bytes([kani::any::<u8>(); 32]);
        let client_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);
        let server_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);
        let expected_server_ep = EndpointId::from_bytes([kani::any::<u8>(); 32]);

        let Ok(client_hello) = HandshakeHello::new(
            DeviceRef {
                user: client_user,
                device: client_dev,
            },
            client_ep,
            [kani::any::<u8>(); 32],
            vec![kani::any::<u8>()],
        ) else {
            return;
        };
        let Ok(server_hello) = HandshakeHello::new(
            DeviceRef {
                user: server_user,
                device: server_dev,
            },
            server_ep,
            [kani::any::<u8>(); 32],
            vec![kani::any::<u8>()],
        ) else {
            return;
        };

        let known_user: bool = kani::any();
        let device_active: bool = kani::any();

        let mut sig_bytes = [0u8; 64];
        sig_bytes[0] = kani::any();
        sig_bytes[1] = kani::any();
        sig_bytes[2] = kani::any();
        let server_auth = HandshakeAuth {
            hello: server_hello.clone(),
            signature: Ed25519Signature::from_bytes(sig_bytes),
        };

        let initiator = PeerHandshakeInitiator {
            client_hello,
            expected_server_endpoint: expected_server_ep,
        };
        let mut client_signed = false;
        let res = initiator.verify_server_and_finish_checked(
            &server_auth,
            known_user,
            device_active,
            |client_transcript| {
                client_signed = true;
                assert_eq!(client_transcript.get(2).copied(), Some(b'c'));
                Ed25519Signature::from_bytes([0xCC; 64])
            },
        );

        match res {
            Ok((verified, sig)) => {
                assert_eq!(server_ep, expected_server_ep);
                assert!(known_user);
                assert!(device_active);
                assert!(client_signed);
                // Reflected client role ('c') can NEVER pass server verification ('s')!
                assert_eq!(sig_bytes[1], b's');
                assert_eq!(sig_bytes[0], server_dev.as_bytes()[0]);
                assert_eq!(verified.peer(), server_hello.device);
                assert_eq!(verified.peer_endpoint(), expected_server_ep);
                assert_eq!(verified.peer_meta(), server_hello.peer_meta());
                assert_eq!(sig.as_bytes()[0], 0xCC);
            }
            Err(KernelError::UnknownUser) => {
                assert_eq!(server_ep, expected_server_ep);
                assert!(!known_user);
                assert!(!client_signed);
            }
            Err(KernelError::DeviceRetired) => {
                assert_eq!(server_ep, expected_server_ep);
                assert!(known_user && !device_active);
                assert!(!client_signed);
            }
            Err(KernelError::InvalidHandshake) => {
                assert!(server_ep != expected_server_ep || (known_user && device_active));
                assert!(!client_signed);
            }
            Err(_) => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_control_rejects_cross_user_merge_and_clears_retired_endpoint() {
        let u1 = UserIdentity::from_seed([1; 32]);
        let u2 = UserIdentity::from_seed([2; 32]);
        let d1 = DeviceIdentity::from_seed(u1.user_id(), [11; 32]);
        let d2 = DeviceIdentity::from_seed(u2.user_id(), [22; 32]);
        let ep = EndpointId::from_bytes([9; 32]);

        let mut st = UserControlState::default();
        st.apply(UserControlRecordV1::sign(
            &u1,
            0,
            UserControlOp::AuthorizeDevice {
                device: d1.device_id(),
                hpke_pubkey: d1.hpke_public_key(),
            },
        ))
        .unwrap();
        // Cross-user record at seq 1 MUST be rejected!
        assert_eq!(
            st.apply(UserControlRecordV1::sign(
                &u2,
                1,
                UserControlOp::AuthorizeDevice {
                    device: d2.device_id(),
                    hpke_pubkey: d2.hpke_public_key(),
                },
            )),
            Err(KernelError::InvalidControlChain)
        );
        // Set endpoint, then retire device -> endpoint MUST be dropped automatically.
        st.apply(UserControlRecordV1::sign(
            &u1,
            1,
            UserControlOp::SetDeviceEndpoint {
                device: d1.device_id(),
                endpoint: ep,
            },
        ))
        .unwrap();
        assert_eq!(st.device_endpoint(d1.device_id()), Some(ep));
        st.apply(UserControlRecordV1::sign(
            &u1,
            2,
            UserControlOp::RetireDevice {
                device: d1.device_id(),
            },
        ))
        .unwrap();
        assert_eq!(st.device_endpoint(d1.device_id()), None);
        assert!(st.was_device_ever_authorized(d1.device_id()));
        assert!(!st.is_device_active(d1.device_id()));
    }
}
