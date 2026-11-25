//! L1 Identity primitive & pure synchronous bidirectional Ed25519 device handshake state machine.

use std::collections::BTreeMap;

use protocol_core::{
    DecodeError, Decoder, DeviceId, DeviceRef, Ed25519Signature, Encoder, HpkeKeyPair,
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
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserControlRecordV1 {
    pub user: UserId,
    pub seq: u64,
    pub op: UserControlOp,
    pub signature: Ed25519Signature,
}

impl UserControlRecordV1 {
    fn payload_bytes(user: UserId, seq: u64, op: UserControlOp) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(4);
        SchemaVersion.encode(&mut enc);
        user.encode(&mut enc);
        enc.unsigned(seq);
        op.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn sign(identity: &UserIdentity, seq: u64, op: UserControlOp) -> Self {
        let payload = Self::payload_bytes(identity.user_id, seq, op);
        let signature = identity.root_key.sign(PURPOSE_USER_CONTROL, &payload);
        Self {
            user: identity.user_id,
            seq,
            op,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let payload = Self::payload_bytes(self.user, self.seq, self.op);
        verify_ed25519(
            self.user.as_bytes(),
            PURPOSE_USER_CONTROL,
            &payload,
            &self.signature,
        )?;
        Ok(())
    }
}

impl WireValue for UserControlRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.user.encode(encoder);
        encoder.unsigned(self.seq);
        self.op.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            seq: decoder.unsigned()?,
            op: UserControlOp::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserControlState {
    pub records: Vec<UserControlRecordV1>,
    pub active_devices: BTreeMap<DeviceId, bool>,
    pub device_hpke_keys: BTreeMap<DeviceId, HpkePublicKey>,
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
            }
            UserControlOp::RetireDevice { device } => {
                self.active_devices.insert(device, false);
                self.device_hpke_keys.remove(&device);
            }
        }
        self.records.push(record);
        Ok(())
    }

    pub fn is_device_active(&self, device: DeviceId) -> bool {
        self.active_devices.get(&device).copied().unwrap_or(false)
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

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum StorageClass {
    Ephemeral = 0,
    Intermittent = 1,
    #[default]
    Durable = 2,
    AlwaysOn = 3,
}

impl WireValue for StorageClass {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Ephemeral),
            1 => Ok(Self::Intermittent),
            2 => Ok(Self::Durable),
            3 => Ok(Self::AlwaysOn),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCaps {
    pub storage_class: StorageClass,
    pub max_frame_bytes: u32,
    pub protocol_flags: u32,
}

impl Default for PeerCaps {
    fn default() -> Self {
        Self {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 48 * 1024,
            protocol_flags: 1,
        }
    }
}

impl WireValue for PeerCaps {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.storage_class.encode(encoder);
        encoder.unsigned(u64::from(self.max_frame_bytes));
        encoder.unsigned(u64::from(self.protocol_flags));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let storage_class = StorageClass::decode(decoder)?;
        let max_frame_bytes =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let protocol_flags =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self {
            storage_class,
            max_frame_bytes,
            protocol_flags,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandshakeHello {
    pub device: DeviceRef,
    pub nonce: [u8; 32],
    pub caps: PeerCaps,
}

impl WireValue for HandshakeHello {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.device.encode(encoder);
        encoder.bytes(&self.nonce);
        self.caps.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            device: DeviceRef::decode(decoder)?,
            nonce: decoder.fixed_bytes()?,
            caps: PeerCaps::decode(decoder)?,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedPeerLink {
    pub peer: DeviceRef,
    pub caps: PeerCaps,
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
        caps: PeerCaps,
    ) -> (Self, HandshakeHello) {
        let hello = HandshakeHello {
            device: local.device_ref(),
            nonce,
            caps,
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
                caps: server_auth.hello.caps,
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
        server_caps: PeerCaps,
        client_hello: HandshakeHello,
    ) -> (Self, HandshakeAuth) {
        let server_hello = HandshakeHello {
            device: local.device_ref(),
            nonce: server_nonce,
            caps: server_caps,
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
            caps: self.client_hello.caps,
        })
    }
}
