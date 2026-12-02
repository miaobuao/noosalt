//! L1 Identity primitive & pure synchronous bidirectional Ed25519 device handshake state machine.

use std::collections::BTreeMap;

use protocol_core::{
    ContentHash, DecodeError, Decoder, DeviceId, DeviceRef, Ed25519Signature, Encoder, EndpointId,
    HpkeKeyPair, HpkePublicKey, SchemaVersion, SigningKeyPair, UserId, WireValue,
    domain_separated_hash, verify_ed25519,
};
use zeroize::Zeroizing;

use crate::error::KernelError;

const PURPOSE_USER_CONTROL: &[u8] = b"spacekernel/user-control/v1";
const PURPOSE_USER_CONTROL_HASH: &[u8] = b"spacekernel/user-control-hash/v1";
const PURPOSE_PEER_HANDSHAKE: &[u8] = b"spacekernel/peer-handshake/v1";

/// Fixed previous-record anchor hash required for genesis (`seq == 0`) user control records.
pub const USER_CONTROL_GENESIS_PREV_HASH: ContentHash = ContentHash::from_bytes([0_u8; 32]);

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
            b"spacekernel/device-hpke-seed/v1",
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
    pub prev_hash: ContentHash,
    pub op: UserControlOp,
    pub signer: UserControlSigner,
    pub signature: Ed25519Signature,
}

impl UserControlRecordV1 {
    fn payload_bytes(
        user: UserId,
        seq: u64,
        prev_hash: ContentHash,
        op: UserControlOp,
        signer: UserControlSigner,
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        user.encode(&mut enc);
        enc.unsigned(seq);
        prev_hash.encode(&mut enc);
        op.encode(&mut enc);
        signer.encode(&mut enc);
        enc.into_bytes()
    }

    /// Canonical domain-separated digest of this signed user control record.
    pub fn record_hash(&self) -> ContentHash {
        ContentHash::from_bytes(domain_separated_hash(
            PURPOSE_USER_CONTROL_HASH,
            &[&self.to_canonical_bytes()],
        ))
    }

    pub fn sign_genesis(identity: &UserIdentity, op: UserControlOp) -> Self {
        Self::sign_with_prev(identity, 0, USER_CONTROL_GENESIS_PREV_HASH, op)
    }

    pub fn sign_next(identity: &UserIdentity, prev: &Self, op: UserControlOp) -> Self {
        Self::sign_with_prev(identity, prev.seq.saturating_add(1), prev.record_hash(), op)
    }

    pub fn sign_with_prev(
        identity: &UserIdentity,
        seq: u64,
        prev_hash: ContentHash,
        op: UserControlOp,
    ) -> Self {
        let signer = UserControlSigner::RootKey;
        let payload = Self::payload_bytes(identity.user_id, seq, prev_hash, op, signer);
        let signature = identity.root_key.sign(PURPOSE_USER_CONTROL, &payload);
        Self {
            user: identity.user_id,
            seq,
            prev_hash,
            op,
            signer,
            signature,
        }
    }

    pub fn sign_by_device_with_prev(
        device: &DeviceIdentity,
        seq: u64,
        prev_hash: ContentHash,
        op: UserControlOp,
    ) -> Self {
        let signer = UserControlSigner::ManagementDevice(device.device_id);
        let payload = Self::payload_bytes(device.user_id, seq, prev_hash, op, signer);
        let signature = device.signing_key.sign(PURPOSE_USER_CONTROL, &payload);
        Self {
            user: device.user_id,
            seq,
            prev_hash,
            op,
            signer,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        let payload =
            Self::payload_bytes(self.user, self.seq, self.prev_hash, self.op, self.signer);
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
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.user.encode(encoder);
        encoder.unsigned(self.seq);
        self.prev_hash.encode(encoder);
        self.op.encode(encoder);
        self.signer.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            seq: decoder.unsigned()?,
            prev_hash: ContentHash::decode(decoder)?,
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

/// Compact sorted device table with exact-capacity small-N growth.
/// Avoids allocating an 11-entry `BTreeMap` leaf node per user when users typically own 1–3 devices.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserDeviceTable(Vec<(DeviceId, DeviceStatus)>);

impl UserDeviceTable {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, device: &DeviceId) -> Option<&DeviceStatus> {
        let idx = self.0.binary_search_by_key(device, |(d, _)| *d).ok()?;
        Some(&self.0[idx].1)
    }

    pub fn get_mut(&mut self, device: &DeviceId) -> Option<&mut DeviceStatus> {
        let idx = self.0.binary_search_by_key(device, |(d, _)| *d).ok()?;
        Some(&mut self.0[idx].1)
    }

    pub fn contains_key(&self, device: &DeviceId) -> bool {
        self.0.binary_search_by_key(device, |(d, _)| *d).is_ok()
    }

    pub fn insert(&mut self, device: DeviceId, status: DeviceStatus) -> Option<DeviceStatus> {
        match self.0.binary_search_by_key(&device, |(d, _)| *d) {
            Ok(idx) => Some(std::mem::replace(&mut self.0[idx].1, status)),
            Err(idx) => {
                if self.0.len() == self.0.capacity() && self.0.len() < 4 {
                    self.0.reserve_exact(1);
                }
                self.0.insert(idx, (device, status));
                None
            }
        }
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&DeviceId, &DeviceStatus)> {
        self.0.iter().map(|(d, s)| (d, s))
    }

    pub fn values(&self) -> impl ExactSizeIterator<Item = &DeviceStatus> {
        self.0.iter().map(|(_, s)| s)
    }
}

impl<'a> IntoIterator for &'a UserDeviceTable {
    type Item = (&'a DeviceId, &'a DeviceStatus);
    type IntoIter = std::iter::Map<
        std::slice::Iter<'a, (DeviceId, DeviceStatus)>,
        fn(&'a (DeviceId, DeviceStatus)) -> (&'a DeviceId, &'a DeviceStatus),
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn unpack(pair: &(DeviceId, DeviceStatus)) -> (&DeviceId, &DeviceStatus) {
            (&pair.0, &pair.1)
        }
        self.0.iter().map(unpack)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserControlState {
    user: Option<UserId>,
    records: Vec<UserControlRecordV1>,
    devices: UserDeviceTable,
    management_host: Option<DeviceId>,
}

impl UserControlState {
    #[cfg(test)]
    pub(crate) fn from_test_active_devices(user: UserId, devices: &[DeviceId]) -> Self {
        let mut map = UserDeviceTable::default();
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

    pub fn next_seq(&self) -> u64 {
        self.records.len() as u64
    }

    pub fn head_hash(&self) -> ContentHash {
        self.records.last().map_or(
            USER_CONTROL_GENESIS_PREV_HASH,
            UserControlRecordV1::record_hash,
        )
    }

    pub const fn devices(&self) -> &UserDeviceTable {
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
            let Some(existing_at_idx) = self.records.get(idx) else {
                return Err(KernelError::InvalidControlChain);
            };
            if existing_at_idx == &record {
                return Ok(());
            }
            let expected_prev_hash = if idx == 0 {
                USER_CONTROL_GENESIS_PREV_HASH
            } else {
                self.records[idx - 1].record_hash()
            };
            if record.prev_hash != expected_prev_hash {
                return Err(KernelError::InvalidControlChain);
            }
            record.verify()?;
            // Deterministic authority preemption and same-rank tie-break:
            // 1. Higher-authority signers (`RootKey > management_host > non-management device`)
            //    strictly preempt lower-authority conflicting tails at `seq`.
            // 2. Concurrent same-rank records at the exact same `(seq, prev_hash)` resolve by
            //    strictly smaller canonical `record_hash()` when no strictly higher-rank signer
            //    ratified the existing tail, guaranteeing arrival-order-independent convergence.
            let mut prefix = Self::default();
            for prev_rec in &self.records[..idx] {
                prefix.apply(prev_rec.clone())?;
            }
            let incoming_rank = Self::signer_authority_rank(record.signer, prefix.management_host);
            let existing_rank =
                Self::signer_authority_rank(existing_at_idx.signer, prefix.management_host);
            let mut probe = prefix.clone();
            let mut max_tail_rank = 0_u8;
            for tail_rec in &self.records[idx..] {
                let tail_rank = Self::signer_authority_rank(tail_rec.signer, probe.management_host);
                max_tail_rank = max_tail_rank.max(tail_rank);
                if probe.apply(tail_rec.clone()).is_err() {
                    return Err(KernelError::InvalidControlChain);
                }
            }
            let strict_preempt = incoming_rank > max_tail_rank;
            let same_rank_wins = incoming_rank == existing_rank
                && max_tail_rank <= incoming_rank
                && record.record_hash() < existing_at_idx.record_hash();
            if strict_preempt || same_rank_wins {
                let mut candidate = prefix;
                candidate.apply(record)?;
                *self = candidate;
                return Ok(());
            }
            return Err(KernelError::InvalidControlChain);
        }
        record.verify()?;
        if record.seq != expected_seq || record.prev_hash != self.head_hash() {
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
        if self.records.len() == self.records.capacity() && self.records.len() < 4 {
            self.records.reserve_exact(1);
        }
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

fn client_hello_transcript(
    expected_server_endpoint: EndpointId,
    client_hello: &HandshakeHello,
) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(3);
    enc.bytes(b"hello");
    expected_server_endpoint.encode(&mut enc);
    client_hello.encode(&mut enc);
    enc.into_bytes()
}

impl HandshakeAuth {
    /// Cryptographically verifies a client's signed `HandshakeHello` against the transport
    /// `expected_client_endpoint` and this server's `local_server_endpoint`, proving key ownership
    /// BEFORE the responder emits `VersionMismatch` or `ServerAuth`.
    pub fn verify_client_hello(
        &self,
        expected_client_endpoint: EndpointId,
        local_server_endpoint: EndpointId,
    ) -> Result<(), KernelError> {
        if self.hello.endpoint != expected_client_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        let transcript = client_hello_transcript(local_server_endpoint, &self.hello);
        verify_ed25519(
            &self.hello.device.device,
            PURPOSE_PEER_HANDSHAKE,
            &transcript,
            &self.signature,
        )
        .map_err(|_| KernelError::InvalidHandshake)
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
    ) -> Result<(Self, HandshakeAuth), KernelError> {
        let hello = HandshakeHello::new(local.device_ref(), local_endpoint, nonce, peer_meta)?;
        let hello_transcript = client_hello_transcript(expected_server_endpoint, &hello);
        let hello_sig = local
            .signing_key
            .sign(PURPOSE_PEER_HANDSHAKE, &hello_transcript);
        Ok((
            Self {
                client_hello: hello.clone(),
                expected_server_endpoint,
            },
            HandshakeAuth {
                hello,
                signature: hello_sig,
            },
        ))
    }

    pub fn verify_server_and_finish(
        self,
        local: &DeviceIdentity,
        server_auth: &HandshakeAuth,
        users: &BTreeMap<UserId, UserControlState>,
    ) -> Result<(VerifiedPeerLink, Ed25519Signature), KernelError> {
        if server_auth.hello.endpoint != self.expected_server_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        let user_state = users
            .get(&server_auth.hello.device.user)
            .ok_or(KernelError::UnknownUser)?;
        if !user_state.is_device_active(server_auth.hello.device.device) {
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
        let client_sig = local
            .signing_key
            .sign(PURPOSE_PEER_HANDSHAKE, &client_transcript);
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
        client_auth: HandshakeAuth,
    ) -> Result<(Self, HandshakeAuth), KernelError> {
        client_auth.verify_client_hello(expected_client_endpoint, local_endpoint)?;
        let client_hello = client_auth.hello;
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
        let u1_uc0 = UserControlRecordV1::sign_genesis(
            &u1,
            UserControlOp::AuthorizeDevice {
                device: d1.device_id(),
                hpke_pubkey: d1.hpke_public_key(),
            },
        );
        st.apply(u1_uc0.clone()).unwrap();
        // Cross-user record at seq 1 MUST be rejected!
        assert_eq!(
            st.apply(UserControlRecordV1::sign_with_prev(
                &u2,
                1,
                u1_uc0.record_hash(),
                UserControlOp::AuthorizeDevice {
                    device: d2.device_id(),
                    hpke_pubkey: d2.hpke_public_key(),
                },
            )),
            Err(KernelError::InvalidControlChain)
        );
        // Set endpoint, then retire device -> endpoint MUST be dropped automatically.
        let u1_uc1 = UserControlRecordV1::sign_next(
            &u1,
            &u1_uc0,
            UserControlOp::SetDeviceEndpoint {
                device: d1.device_id(),
                endpoint: ep,
            },
        );
        st.apply(u1_uc1.clone()).unwrap();
        assert_eq!(st.device_endpoint(d1.device_id()), Some(ep));
        st.apply(UserControlRecordV1::sign_next(
            &u1,
            &u1_uc1,
            UserControlOp::RetireDevice {
                device: d1.device_id(),
            },
        ))
        .unwrap();
        assert_eq!(st.device_endpoint(d1.device_id()), None);
        assert!(st.was_device_ever_authorized(d1.device_id()));
        assert!(!st.is_device_active(d1.device_id()));
    }

    #[test]
    fn root_key_retirement_deterministically_preempts_compromised_device_endpoint_fork() {
        let u1 = UserIdentity::from_seed([0x21; 32]);
        let d_mgmt = DeviceIdentity::from_seed(u1.user_id(), [0x22; 32]);
        let d_stolen = DeviceIdentity::from_seed(u1.user_id(), [0x23; 32]);

        let uc0 = UserControlRecordV1::sign_genesis(
            &u1,
            UserControlOp::AuthorizeDevice {
                device: d_mgmt.device_id(),
                hpke_pubkey: d_mgmt.hpke_public_key(),
            },
        );
        let uc1 = UserControlRecordV1::sign_next(
            &u1,
            &uc0,
            UserControlOp::AuthorizeDevice {
                device: d_stolen.device_id(),
                hpke_pubkey: d_stolen.hpke_public_key(),
            },
        );
        let stolen_ep = UserControlRecordV1::sign_by_device_with_prev(
            &d_stolen,
            2,
            uc1.record_hash(),
            UserControlOp::SetDeviceEndpoint {
                device: d_stolen.device_id(),
                endpoint: EndpointId::from_bytes([0xEE; 32]),
            },
        );
        let root_retire = UserControlRecordV1::sign_next(
            &u1,
            &uc1,
            UserControlOp::RetireDevice {
                device: d_stolen.device_id(),
            },
        );

        // Order A: stolen device races seq=2 first, then RootKey retires it at seq=2.
        let mut st_a = UserControlState::default();
        st_a.apply(uc0.clone()).unwrap();
        st_a.apply(uc1.clone()).unwrap();
        st_a.apply(stolen_ep.clone()).unwrap();
        st_a.apply(root_retire.clone()).unwrap();

        // Order B: RootKey retires at seq=2 first, then stolen device arrives at seq=2.
        let mut st_b = UserControlState::default();
        st_b.apply(uc0.clone()).unwrap();
        st_b.apply(uc1.clone()).unwrap();
        st_b.apply(root_retire.clone()).unwrap();
        assert_eq!(
            st_b.apply(stolen_ep.clone()),
            Err(KernelError::InvalidControlChain)
        );

        assert_eq!(st_a, st_b);
        assert!(!st_a.is_device_active(d_stolen.device_id()));

        // Splicing attack: attacker cannot graft a legitimate RootKey seq=3 record signed on top
        // of `root_retire` onto `stolen_ep` to block RootKey preemption!
        let root_seq3_on_retire = UserControlRecordV1::sign_next(
            &u1,
            &root_retire,
            UserControlOp::SetManagementHost {
                device: d_mgmt.device_id(),
            },
        );
        let mut st_splice = UserControlState::default();
        st_splice.apply(uc0).unwrap();
        st_splice.apply(uc1).unwrap();
        st_splice.apply(stolen_ep).unwrap();
        assert_eq!(
            st_splice.apply(root_seq3_on_retire),
            Err(KernelError::InvalidControlChain)
        );
        // RootKey preemption at seq=2 still succeeds cleanly.
        st_splice.apply(root_retire).unwrap();
        assert!(!st_splice.is_device_active(d_stolen.device_id()));
    }

    #[test]
    fn same_rank_concurrent_user_control_forks_converge_order_independently() {
        let u1 = UserIdentity::from_seed([0x41; 32]);
        let d_mgmt = DeviceIdentity::from_seed(u1.user_id(), [0x42; 32]);
        let d_sub1 = DeviceIdentity::from_seed(u1.user_id(), [0x43; 32]);
        let d_sub2 = DeviceIdentity::from_seed(u1.user_id(), [0x44; 32]);

        let uc0 = UserControlRecordV1::sign_genesis(
            &u1,
            UserControlOp::AuthorizeDevice {
                device: d_mgmt.device_id(),
                hpke_pubkey: d_mgmt.hpke_public_key(),
            },
        );
        let uc1 = UserControlRecordV1::sign_next(
            &u1,
            &uc0,
            UserControlOp::AuthorizeDevice {
                device: d_sub1.device_id(),
                hpke_pubkey: d_sub1.hpke_public_key(),
            },
        );
        let uc2 = UserControlRecordV1::sign_next(
            &u1,
            &uc1,
            UserControlOp::AuthorizeDevice {
                device: d_sub2.device_id(),
                hpke_pubkey: d_sub2.hpke_public_key(),
            },
        );
        // Two same-rank (non-management, rank=1) concurrent endpoint updates at seq=3 on uc2.
        let fork_a = UserControlRecordV1::sign_by_device_with_prev(
            &d_sub1,
            3,
            uc2.record_hash(),
            UserControlOp::SetDeviceEndpoint {
                device: d_sub1.device_id(),
                endpoint: EndpointId::from_bytes([0xAA; 32]),
            },
        );
        let fork_b = UserControlRecordV1::sign_by_device_with_prev(
            &d_sub2,
            3,
            uc2.record_hash(),
            UserControlOp::SetDeviceEndpoint {
                device: d_sub2.device_id(),
                endpoint: EndpointId::from_bytes([0xBB; 32]),
            },
        );
        // Same-rank successor on top of whichever fork loses the tie-break.
        let (winner, loser) = if fork_a.record_hash() < fork_b.record_hash() {
            (fork_a, fork_b)
        } else {
            (fork_b, fork_a)
        };
        let loser_child = UserControlRecordV1::sign_by_device_with_prev(
            &d_sub1,
            4,
            loser.record_hash(),
            UserControlOp::SetDeviceEndpoint {
                device: d_sub1.device_id(),
                endpoint: EndpointId::from_bytes([0xCC; 32]),
            },
        );

        // Order 1: loser + loser_child arrive first, then winner arrives and deterministically preempts.
        let mut st1 = UserControlState::default();
        st1.apply(uc0.clone()).unwrap();
        st1.apply(uc1.clone()).unwrap();
        st1.apply(uc2.clone()).unwrap();
        st1.apply(loser.clone()).unwrap();
        st1.apply(loser_child.clone()).unwrap();
        st1.apply(winner.clone()).unwrap();

        // Order 2: winner arrives first, then loser and loser_child are rejected.
        let mut st2 = UserControlState::default();
        st2.apply(uc0).unwrap();
        st2.apply(uc1).unwrap();
        st2.apply(uc2).unwrap();
        st2.apply(winner.clone()).unwrap();
        assert_eq!(st2.apply(loser), Err(KernelError::InvalidControlChain));
        assert_eq!(
            st2.apply(loser_child),
            Err(KernelError::InvalidControlChain)
        );

        assert_eq!(st1, st2);
        assert_eq!(st1.records().len(), 4);
        assert_eq!(st1.records()[3], winner);
    }

    #[test]
    fn peer_handshake_rejects_mismatched_transport_endpoints() {
        let u_c = UserIdentity::from_seed([0x31; 32]);
        let d_c = DeviceIdentity::from_seed(u_c.user_id(), [0x32; 32]);
        let u_s = UserIdentity::from_seed([0x33; 32]);
        let d_s = DeviceIdentity::from_seed(u_s.user_id(), [0x34; 32]);
        let ep_c = EndpointId::from_bytes([0xC1; 32]);
        let ep_s = EndpointId::from_bytes([0x51; 32]);
        let ep_mitm = EndpointId::from_bytes([0x6D; 32]);

        let mut users = BTreeMap::new();
        let mut st_c = UserControlState::default();
        st_c.apply(UserControlRecordV1::sign_genesis(
            &u_c,
            UserControlOp::AuthorizeDevice {
                device: d_c.device_id(),
                hpke_pubkey: d_c.hpke_public_key(),
            },
        ))
        .unwrap();
        users.insert(u_c.user_id(), st_c);
        let mut st_s = UserControlState::default();
        st_s.apply(UserControlRecordV1::sign_genesis(
            &u_s,
            UserControlOp::AuthorizeDevice {
                device: d_s.device_id(),
                hpke_pubkey: d_s.hpke_public_key(),
            },
        ))
        .unwrap();
        users.insert(u_s.user_id(), st_s);

        // Client dials MitM endpoint, MitM relays ClientHello to real server -> responder MUST reject!
        let (init, client_hello) =
            PeerHandshakeInitiator::start(&d_c, ep_c, ep_mitm, [1u8; 32], vec![]).unwrap();
        assert_eq!(
            PeerHandshakeResponder::respond(&d_s, ep_s, ep_mitm, [2u8; 32], vec![], client_hello)
                .err(),
            Some(KernelError::InvalidHandshake)
        );

        // Legitimate direct handshake between ep_c and ep_s succeeds.
        let (init_ok, hello_ok) =
            PeerHandshakeInitiator::start(&d_c, ep_c, ep_s, [3u8; 32], vec![]).unwrap();
        let (resp_ok, auth_ok) =
            PeerHandshakeResponder::respond(&d_s, ep_s, ep_c, [4u8; 32], vec![], hello_ok).unwrap();
        // Initiator expecting MitM endpoint rejects ServerAuth bound to ep_s.
        assert_eq!(
            init.verify_server_and_finish(&d_c, &auth_ok, &users).err(),
            Some(KernelError::InvalidHandshake)
        );
        let (verified_s, client_sig) = init_ok
            .verify_server_and_finish(&d_c, &auth_ok, &users)
            .unwrap();
        let verified_c = resp_ok.verify_client_finish(&client_sig, &users).unwrap();
        assert_eq!(verified_s.peer(), d_s.device_ref());
        assert_eq!(verified_c.peer(), d_c.device_ref());
    }

    #[test]
    fn user_device_table_capacity_ordering_retirement_and_permutation_laws() {
        let user = UserIdentity::from_seed([0x41; 32]);
        // Authorize 12 devices in reverse DeviceId order to stress exact-capacity growth (1..=4 -> 12)
        // and verify strict sorted order, endpoint preservation on HPKE update, retirement rejection,
        // and deterministic `management_host` fallback to smallest active `DeviceId`.
        let mut devs: Vec<DeviceIdentity> = (0u8..12)
            .map(|i| DeviceIdentity::from_seed(user.user_id(), [0x50 + i; 32]))
            .collect();
        devs.sort_by_key(DeviceIdentity::device_id);

        let mut st = UserControlState::default();
        let mut prev_rec: Option<UserControlRecordV1> = None;
        for dev in devs.iter().rev() {
            let rec = match &prev_rec {
                None => UserControlRecordV1::sign_genesis(
                    &user,
                    UserControlOp::AuthorizeDevice {
                        device: dev.device_id(),
                        hpke_pubkey: dev.hpke_public_key(),
                    },
                ),
                Some(prev) => UserControlRecordV1::sign_next(
                    &user,
                    prev,
                    UserControlOp::AuthorizeDevice {
                        device: dev.device_id(),
                        hpke_pubkey: dev.hpke_public_key(),
                    },
                ),
            };
            st.apply(rec.clone()).expect("authorize device");
            prev_rec = Some(rec);
        }

        let active_ids: Vec<DeviceId> = st
            .active_device_hpke_keys()
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        let expected_ids: Vec<DeviceId> = devs.iter().map(DeviceIdentity::device_id).collect();
        assert_eq!(
            active_ids, expected_ids,
            "UserDeviceTable MUST preserve strict sorted order matching BTreeMap"
        );

        // Set endpoint on smallest device, then update its HPKE key -> endpoint MUST be preserved!
        let d0 = devs[0].device_id();
        let ep0 = EndpointId::from_bytes([0xE0; 32]);
        let r_ep = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::SetDeviceEndpoint {
                device: d0,
                endpoint: ep0,
            },
        );
        st.apply(r_ep.clone()).expect("set endpoint");
        prev_rec = Some(r_ep);

        let new_pk = HpkePublicKey::from_bytes([0xAA; 32]);
        let r_rekey = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::AuthorizeDevice {
                device: d0,
                hpke_pubkey: new_pk,
            },
        );
        st.apply(r_rekey.clone()).expect("update active hpke");
        prev_rec = Some(r_rekey);
        assert_eq!(
            st.device_endpoints().find(|&(d, _)| d == d0),
            Some((d0, ep0))
        );
        assert_eq!(st.active_device_hpke_key(d0), Some(new_pk));

        // Promote d0 to management_host, then retire d0 -> fallback MUST pick smallest remaining (devs[1]),
        // and re-authorizing retired d0 MUST fail closed!
        let r_host = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::SetManagementHost { device: d0 },
        );
        st.apply(r_host.clone()).expect("set management host");
        prev_rec = Some(r_host);
        assert_eq!(st.management_host(), Some(d0));

        let r_retire = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::RetireDevice { device: d0 },
        );
        st.apply(r_retire.clone()).expect("retire d0");
        prev_rec = Some(r_retire);
        assert!(!st.is_device_active(d0));
        assert!(st.was_device_ever_authorized(d0));
        assert_eq!(st.management_host(), Some(devs[1].device_id()));

        let r_reauth = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::AuthorizeDevice {
                device: d0,
                hpke_pubkey: devs[0].hpke_public_key(),
            },
        );
        assert_eq!(st.apply(r_reauth), Err(KernelError::DeviceRetired));
    }
}
