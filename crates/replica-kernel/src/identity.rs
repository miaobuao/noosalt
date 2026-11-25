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

#[derive(Clone)]
pub struct UserIdentity {
    pub user_id: UserId,
    pub root_key: SigningKeyPair,
}

impl UserIdentity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let root_key = SigningKeyPair::from_seed(seed);
        let user_id = UserId::from_bytes(root_key.verifying_bytes());
        Self { user_id, root_key }
    }
}

#[derive(Clone)]
pub struct DeviceIdentity {
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub signing_key: SigningKeyPair,
    pub hpke_key: HpkeKeyPair,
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

    pub const fn device_ref(&self) -> DeviceRef {
        DeviceRef {
            user: self.user_id,
            device: self.device_id,
        }
    }

    pub const fn hpke_public_key(&self) -> HpkePublicKey {
        self.hpke_key.public_key()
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
        let pk_bytes = match &self.signer {
            UserControlSigner::RootKey => self.user.as_bytes(),
            UserControlSigner::ManagementDevice(dev) => dev.as_bytes(),
        };
        verify_ed25519(pk_bytes, PURPOSE_USER_CONTROL, &payload, &self.signature)?;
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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserControlState {
    pub records: Vec<UserControlRecordV1>,
    pub active_devices: BTreeMap<DeviceId, bool>,
    pub device_hpke_keys: BTreeMap<DeviceId, HpkePublicKey>,
    pub device_endpoints: BTreeMap<DeviceId, EndpointId>,
    pub management_host: Option<DeviceId>,
}

impl UserControlState {
    pub fn apply(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        record.verify()?;
        let expected_seq = self.records.len() as u64;
        if record.seq < expected_seq {
            // Idempotent duplicate check.
            let idx = usize::try_from(record.seq).map_err(|_| KernelError::InvalidControlChain)?;
            if self.records.get(idx) == Some(&record) {
                return Ok(());
            }
            return Err(KernelError::InvalidControlChain);
        }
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
                if self.active_devices.get(&device) == Some(&false) {
                    return Err(KernelError::DeviceRetired);
                }
                self.active_devices.insert(device, true);
                self.device_hpke_keys.insert(device, hpke_pubkey);
                if self.management_host.is_none() {
                    self.management_host = Some(device);
                }
            }
            UserControlOp::RetireDevice { device } => {
                // Only legitimately authorized devices may be retired; never insert an unknown
                // device as `false` (which would poison `was_device_ever_authorized`).
                if !self.active_devices.contains_key(&device) {
                    return Err(KernelError::Unauthorized);
                }
                self.active_devices.insert(device, false);
                self.device_hpke_keys.remove(&device);
                if self.management_host == Some(device) {
                    self.management_host = self
                        .active_devices
                        .iter()
                        .find_map(|(d, active)| (*active).then_some(*d));
                }
            }
            UserControlOp::SetDeviceEndpoint { device, endpoint } => {
                if !self.is_device_active(device) {
                    return Err(KernelError::DeviceRetired);
                }
                self.device_endpoints.insert(device, endpoint);
            }
            UserControlOp::SetManagementHost { device } => {
                if !self.is_device_active(device) {
                    return Err(KernelError::DeviceRetired);
                }
                self.management_host = Some(device);
            }
        }
        self.records.push(record);
        Ok(())
    }

    pub fn is_device_active(&self, device: DeviceId) -> bool {
        self.active_devices.get(&device).copied().unwrap_or(false)
    }

    /// Returns `true` iff `device` was legitimately authorized in this user's control chain
    /// (whether currently active or subsequently retired). Used to admit historical records
    /// explicitly covered by an authoritative `HistorySeal` even after device retirement (D6).
    pub fn was_device_ever_authorized(&self, device: DeviceId) -> bool {
        self.active_devices.contains_key(&device)
    }

    pub fn active_device_hpke_keys(&self) -> Vec<(DeviceId, HpkePublicKey)> {
        self.active_devices
            .iter()
            .filter_map(|(dev, active)| {
                if *active {
                    self.device_hpke_keys.get(dev).map(|pk| (*dev, *pk))
                } else {
                    None
                }
            })
            .collect()
    }
}

// ==================== Pure Synchronous PeerLink Handshake State Machine ====================

pub const MAX_HANDSHAKE_META_BYTES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandshakeHello {
    pub device: DeviceRef,
    pub nonce: [u8; 32],
    /// Opaque upper-layer capability metadata (e.g. L3 `PeerCaps` canonical CBOR),
    /// cryptographically bound inside the signed handshake transcript.
    pub peer_meta: Vec<u8>,
}

impl WireValue for HandshakeHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.device.encode(encoder);
        encoder.bytes(&self.nonce);
        encoder.bytes(&self.peer_meta);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let device = DeviceRef::decode(decoder)?;
        let nonce: [u8; 32] = decoder.fixed_bytes()?;
        let peer_meta = decoder.bytes()?.to_vec();
        if peer_meta.len() > MAX_HANDSHAKE_META_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self {
            device,
            nonce,
            peer_meta,
        })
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPeerLink {
    pub peer: DeviceRef,
    pub peer_meta: Vec<u8>,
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
}

impl PeerHandshakeInitiator {
    pub fn start(
        local: &DeviceIdentity,
        nonce: [u8; 32],
        peer_meta: Vec<u8>,
    ) -> (Self, HandshakeHello) {
        let hello = HandshakeHello {
            device: local.device_ref(),
            nonce,
            peer_meta,
        };
        (
            Self {
                client_hello: hello.clone(),
            },
            hello,
        )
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
        if !user_state.is_device_active(server_auth.hello.device.device) {
            return Err(KernelError::DeviceRetired);
        }
        let server_transcript =
            handshake_transcript(b"server", &self.client_hello, &server_auth.hello);
        verify_ed25519(
            server_auth.hello.device.device.as_bytes(),
            PURPOSE_PEER_HANDSHAKE,
            &server_transcript,
            &server_auth.signature,
        )
        .map_err(|_| KernelError::InvalidHandshake)?;

        let client_transcript =
            handshake_transcript(b"client", &self.client_hello, &server_auth.hello);
        let client_sig = local
            .signing_key
            .sign(PURPOSE_PEER_HANDSHAKE, &client_transcript);
        Ok((
            VerifiedPeerLink {
                peer: server_auth.hello.device,
                peer_meta: server_auth.hello.peer_meta.clone(),
            },
            client_sig,
        ))
    }
}

pub struct PeerHandshakeResponder {
    client_hello: HandshakeHello,
    server_hello: HandshakeHello,
}

impl PeerHandshakeResponder {
    pub fn respond(
        local: &DeviceIdentity,
        server_nonce: [u8; 32],
        server_meta: Vec<u8>,
        client_hello: HandshakeHello,
    ) -> (Self, HandshakeAuth) {
        let server_hello = HandshakeHello {
            device: local.device_ref(),
            nonce: server_nonce,
            peer_meta: server_meta,
        };
        let transcript = handshake_transcript(b"server", &client_hello, &server_hello);
        let signature = local.signing_key.sign(PURPOSE_PEER_HANDSHAKE, &transcript);
        (
            Self {
                client_hello,
                server_hello: server_hello.clone(),
            },
            HandshakeAuth {
                hello: server_hello,
                signature,
            },
        )
    }

    pub fn verify_client_finish(
        self,
        client_sig: &Ed25519Signature,
        users: &BTreeMap<UserId, UserControlState>,
    ) -> Result<VerifiedPeerLink, KernelError> {
        let user_state = users
            .get(&self.client_hello.device.user)
            .ok_or(KernelError::UnknownUser)?;
        if !user_state.is_device_active(self.client_hello.device.device) {
            return Err(KernelError::DeviceRetired);
        }
        let transcript = handshake_transcript(b"client", &self.client_hello, &self.server_hello);
        verify_ed25519(
            self.client_hello.device.device.as_bytes(),
            PURPOSE_PEER_HANDSHAKE,
            &transcript,
            client_sig,
        )
        .map_err(|_| KernelError::InvalidHandshake)?;
        Ok(VerifiedPeerLink {
            peer: self.client_hello.device,
            peer_meta: self.client_hello.peer_meta,
        })
    }
}
