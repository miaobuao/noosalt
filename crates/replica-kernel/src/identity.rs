//! Identity authority state machine, device-signed endpoint beacons, and pure synchronous
//! bidirectional Ed25519 peer handshake state machine.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use protocol_core::{
    ContentHash, DecodeError, Decoder, DeviceId, DeviceRef, Ed25519Signature, Encoder, EndpointId,
    HpkeKeyPair, HpkePublicKey, SchemaVersion, SigningKeyPair, UserId, WireValue,
    domain_separated_hash, verify_ed25519,
};
use zeroize::Zeroizing;

use crate::error::KernelError;

const PURPOSE_USER_CONTROL: &[u8] = b"spacekernel/user-control/v1";
const PURPOSE_USER_CONTROL_HASH: &[u8] = b"spacekernel/user-control-hash/v1";
const PURPOSE_DEVICE_ENDPOINT_BEACON: &[u8] = b"spacekernel/device-endpoint-beacon/v1";
const PURPOSE_DEVICE_ENDPOINT_BEACON_HASH: &[u8] = b"spacekernel/device-endpoint-beacon-hash/v1";
const PURPOSE_PEER_HANDSHAKE: &[u8] = b"spacekernel/peer-handshake/v1";

/// Fixed previous-record anchor hash required for genesis (`seq == 0`) user control records.
pub const USER_CONTROL_GENESIS_PREV_HASH: ContentHash = ContentHash::from_bytes([0_u8; 32]);

/// Maximum number of direct/relay transport address hints carried by a single `DeviceEndpointBeaconV1`.
pub const MAX_ENDPOINT_BEACON_ADDRS: usize = 16;

/// Maximum UTF-8 byte length of a single address hint inside `DeviceEndpointBeaconV1`.
pub const MAX_ENDPOINT_BEACON_ADDR_BYTES: usize = 256;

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
            Self::SetManagementHost { device } => {
                encoder.array(2);
                encoder.unsigned(2);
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
            (2, 2) => Ok(Self::SetManagementHost {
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

/// Mutable network endpoint advertisement signed directly by an active device's own Ed25519 key.
/// Decoupled from immutable `UserControlState` authority history so IP/relay/endpoint churn never
/// bloats or forks user authority chains; resolved deterministically per device by latest
/// `(monotonic_seq, beacon_hash)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceEndpointBeaconV1 {
    pub user: UserId,
    pub device: DeviceId,
    pub endpoint: EndpointId,
    pub monotonic_seq: u64,
    addrs: Vec<String>,
    pub signature: Ed25519Signature,
}

impl DeviceEndpointBeaconV1 {
    fn validate_addrs(addrs: &[String]) -> Result<(), DecodeError> {
        if addrs.len() > MAX_ENDPOINT_BEACON_ADDRS {
            return Err(DecodeError::LimitExceeded);
        }
        for addr in addrs {
            if addr.len() > MAX_ENDPOINT_BEACON_ADDR_BYTES {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }

    fn signable_bytes(
        user: UserId,
        device: DeviceId,
        endpoint: EndpointId,
        monotonic_seq: u64,
        addrs: &[String],
    ) -> Vec<u8> {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        user.encode(&mut enc);
        device.encode(&mut enc);
        endpoint.encode(&mut enc);
        enc.unsigned(monotonic_seq);
        enc.array(addrs.len() as u64);
        for addr in addrs {
            enc.text(addr);
        }
        enc.into_bytes()
    }

    pub fn sign(
        device: &DeviceIdentity,
        endpoint: EndpointId,
        monotonic_seq: u64,
        addrs: Vec<String>,
    ) -> Result<Self, KernelError> {
        Self::validate_addrs(&addrs)?;
        let payload = Self::signable_bytes(
            device.user_id,
            device.device_id,
            endpoint,
            monotonic_seq,
            &addrs,
        );
        let signature = device
            .signing_key
            .sign(PURPOSE_DEVICE_ENDPOINT_BEACON, &payload);
        Ok(Self {
            user: device.user_id,
            device: device.device_id,
            endpoint,
            monotonic_seq,
            addrs,
            signature,
        })
    }

    pub fn verify(&self) -> Result<(), KernelError> {
        Self::validate_addrs(&self.addrs)?;
        let payload = Self::signable_bytes(
            self.user,
            self.device,
            self.endpoint,
            self.monotonic_seq,
            &self.addrs,
        );
        verify_ed25519(
            &self.device,
            PURPOSE_DEVICE_ENDPOINT_BEACON,
            &payload,
            &self.signature,
        )?;
        Ok(())
    }

    pub fn beacon_hash(&self) -> ContentHash {
        ContentHash::from_bytes(domain_separated_hash(
            PURPOSE_DEVICE_ENDPOINT_BEACON_HASH,
            &[&self.to_canonical_bytes()],
        ))
    }

    pub const fn device_ref(&self) -> DeviceRef {
        DeviceRef {
            user: self.user,
            device: self.device,
        }
    }

    pub fn addrs(&self) -> &[String] {
        &self.addrs
    }
}

impl WireValue for DeviceEndpointBeaconV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.user.encode(encoder);
        self.device.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.unsigned(self.monotonic_seq);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let user = UserId::decode(decoder)?;
        let device = DeviceId::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let monotonic_seq = decoder.unsigned()?;
        let len = decoder.bounded_array_len_max(MAX_ENDPOINT_BEACON_ADDRS)?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text(MAX_ENDPOINT_BEACON_ADDR_BYTES)?);
        }
        let signature = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            user,
            device,
            endpoint,
            monotonic_seq,
            addrs,
            signature,
        })
    }
}

/// Deterministic latest-seq-wins directory of verified `DeviceEndpointBeaconV1` hints.
/// Completely decoupled from `UserControlState`, gated on active device authorization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceEndpointDirectory {
    beacons: BTreeMap<DeviceRef, DeviceEndpointBeaconV1>,
}

impl DeviceEndpointDirectory {
    /// Verifies and merges a device-signed endpoint beacon against `user_state`.
    /// Returns `Ok(true)` if the directory was updated with a newer beacon, `Ok(false)` if
    /// duplicate/stale, or an error if the user is unknown, the device is inactive/retired, or
    /// the signature is invalid.
    pub fn apply(
        &mut self,
        beacon: DeviceEndpointBeaconV1,
        user_state: &UserControlState,
    ) -> Result<bool, KernelError> {
        if user_state.user() != Some(beacon.user) {
            return Err(KernelError::UnknownUser);
        }
        if !user_state.is_device_active(beacon.device) {
            return Err(KernelError::DeviceRetired);
        }
        beacon.verify()?;
        let key = beacon.device_ref();
        if let Some(existing) = self.beacons.get(&key) {
            if existing == &beacon {
                return Ok(false);
            }
            let incoming_rank = (beacon.monotonic_seq, beacon.beacon_hash());
            let existing_rank = (existing.monotonic_seq, existing.beacon_hash());
            if incoming_rank <= existing_rank {
                return Ok(false);
            }
        }
        self.beacons.insert(key, beacon);
        Ok(true)
    }

    /// Removes beacons belonging to devices that are no longer active in `user_state`.
    /// Returns the pruned `DeviceRef`s so persistent stores can delete stale rows.
    pub fn prune_inactive_for_user(&mut self, user_state: &UserControlState) -> Vec<DeviceRef> {
        let Some(user) = user_state.user() else {
            return Vec::new();
        };
        let to_remove: Vec<DeviceRef> = self
            .beacons
            .keys()
            .copied()
            .filter(|k| k.user == user && !user_state.is_device_active(k.device))
            .collect();
        for key in &to_remove {
            self.beacons.remove(key);
        }
        to_remove
    }

    pub fn endpoint_for(
        &self,
        device: DeviceRef,
        user_state: &UserControlState,
    ) -> Option<EndpointId> {
        self.beacon_for(device, user_state).map(|b| b.endpoint)
    }

    pub fn beacon_for(
        &self,
        device: DeviceRef,
        user_state: &UserControlState,
    ) -> Option<&DeviceEndpointBeaconV1> {
        if user_state.user() != Some(device.user) || !user_state.is_device_active(device.device) {
            return None;
        }
        self.beacons.get(&device)
    }

    pub fn endpoints_for_user(&self, user_state: &UserControlState) -> Vec<(DeviceId, EndpointId)> {
        let Some(user) = user_state.user() else {
            return Vec::new();
        };
        self.beacons
            .iter()
            .filter_map(|(k, b)| {
                (k.user == user && user_state.is_device_active(k.device))
                    .then_some((k.device, b.endpoint))
            })
            .collect()
    }

    pub fn beacons_for_user(&self, user_state: &UserControlState) -> Vec<DeviceEndpointBeaconV1> {
        let Some(user) = user_state.user() else {
            return Vec::new();
        };
        self.beacons
            .iter()
            .filter(|(k, _)| k.user == user && user_state.is_device_active(k.device))
            .map(|(_, b)| b.clone())
            .collect()
    }

    pub fn all_beacons(&self) -> impl Iterator<Item = &DeviceEndpointBeaconV1> {
        self.beacons.values()
    }

    pub fn next_seq_for(&self, device: DeviceRef) -> u64 {
        self.beacons
            .get(&device)
            .map_or(0, |b| b.monotonic_seq.saturating_add(1))
    }
}

/// Lifecycle state of an authorized device in a user's `UserControlState`.
/// Active devices ALWAYS carry their `HpkePublicKey`; retired devices drop it irreversibly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceStatus {
    Active { hpke_pubkey: HpkePublicKey },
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
struct LinearUserPrefix {
    devices: UserDeviceTable,
    management_host: Option<DeviceId>,
}

impl LinearUserPrefix {
    fn is_device_active(&self, device: DeviceId) -> bool {
        matches!(self.devices.get(&device), Some(DeviceStatus::Active { .. }))
    }

    fn apply_verified(&mut self, record: &UserControlRecordV1) -> Result<(), KernelError> {
        if let UserControlSigner::ManagementDevice(dev) = record.signer {
            if !self.is_device_active(dev) {
                return Err(KernelError::DeviceRetired);
            }
            if self.management_host != Some(dev) {
                return Err(KernelError::Unauthorized);
            }
        }
        match record.op {
            UserControlOp::AuthorizeDevice {
                device,
                hpke_pubkey,
            } => {
                if matches!(self.devices.get(&device), Some(DeviceStatus::Retired)) {
                    return Err(KernelError::DeviceRetired);
                }
                self.devices
                    .insert(device, DeviceStatus::Active { hpke_pubkey });
                if record.seq == 0 {
                    self.management_host = Some(device);
                }
            }
            UserControlOp::RetireDevice { device } => {
                if !self.devices.contains_key(&device) {
                    return Err(KernelError::Unauthorized);
                }
                self.devices.insert(device, DeviceStatus::Retired);
                if self.management_host == Some(device) {
                    self.management_host = None;
                }
            }
            UserControlOp::SetManagementHost { device } => {
                if !self.is_device_active(device) {
                    return Err(KernelError::DeviceRetired);
                }
                self.management_host = Some(device);
            }
        }
        Ok(())
    }
}

fn is_user_control_ancestor_or_eq(
    nodes: &BTreeMap<ContentHash, UserControlRecordV1>,
    ancestor: ContentHash,
    descendant: ContentHash,
) -> bool {
    let Some(anc_seq) = nodes.get(&ancestor).map(|r| r.seq) else {
        return false;
    };
    let mut cur = descendant;
    loop {
        if cur == ancestor {
            return true;
        }
        let Some(rec) = nodes.get(&cur) else {
            return false;
        };
        if rec.seq <= anc_seq {
            return false;
        }
        cur = rec.prev_hash;
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserControlState {
    user: Option<UserId>,
    /// Arrival-order-independent causal forest of verified user control records keyed by
    /// canonical `record_hash()`. Concurrent branches are never truncated, so every arrival
    /// permutation converges to the exact same state.
    nodes: BTreeMap<ContentHash, UserControlRecordV1>,
    /// Deterministic topological export order sorted by `(seq, record_hash)`.
    ordered_records: Vec<UserControlRecordV1>,
    devices: UserDeviceTable,
    management_host: Option<DeviceId>,
    canonical_tip: Option<ContentHash>,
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
                },
            );
        }
        Self {
            user: Some(user),
            nodes: BTreeMap::new(),
            ordered_records: Vec::new(),
            management_host: devices.first().copied(),
            devices: map,
            canonical_tip: None,
        }
    }

    pub const fn user(&self) -> Option<UserId> {
        self.user
    }

    pub fn records(&self) -> &[UserControlRecordV1] {
        &self.ordered_records
    }

    pub fn has_record(&self, record_hash: ContentHash) -> bool {
        self.nodes.contains_key(&record_hash)
    }

    pub fn next_seq(&self) -> u64 {
        self.canonical_tip
            .and_then(|h| self.nodes.get(&h))
            .map_or(0, |r| r.seq.saturating_add(1))
    }

    pub fn head_hash(&self) -> ContentHash {
        self.canonical_tip.unwrap_or(USER_CONTROL_GENESIS_PREV_HASH)
    }

    pub const fn devices(&self) -> &UserDeviceTable {
        &self.devices
    }

    pub const fn management_host(&self) -> Option<DeviceId> {
        self.management_host
    }

    fn collect_linear_past(
        &self,
        mut cursor: ContentHash,
    ) -> Result<Vec<&UserControlRecordV1>, KernelError> {
        let mut chain = Vec::new();
        loop {
            let Some(rec) = self.nodes.get(&cursor) else {
                return Err(KernelError::InvalidControlChain);
            };
            chain.push(rec);
            if rec.seq == 0 {
                break;
            }
            cursor = rec.prev_hash;
        }
        chain.reverse();
        Ok(chain)
    }

    fn rebuild_derived(&mut self) {
        let mut sorted: Vec<(u64, ContentHash)> =
            self.nodes.iter().map(|(&h, rec)| (rec.seq, h)).collect();
        sorted.sort_unstable();

        self.ordered_records.clear();
        self.ordered_records.reserve(sorted.len());
        for &(_, h) in &sorted {
            if let Some(rec) = self.nodes.get(&h) {
                self.ordered_records.push(rec.clone());
            }
        }

        // 1. Identify Tier-1 (`RootKey`) nodes and compute preempted non-retire Tier-2 nodes.
        //    A Tier-2 `AuthorizeDevice` or `SetManagementHost` signed by `ManagementDevice(dev)`
        //    is preempted when a concurrent `RootKey` record retires `dev` or transfers management
        //    away from `dev`, and preemption propagates down non-RootKey descendants.
        let root_nodes: Vec<(ContentHash, &UserControlRecordV1)> = sorted
            .iter()
            .filter_map(|&(_, h)| {
                let rec = self.nodes.get(&h)?;
                (rec.signer == UserControlSigner::RootKey).then_some((h, rec))
            })
            .collect();

        let mut preempted: BTreeSet<ContentHash> = BTreeSet::new();
        for &(_, h) in &sorted {
            let Some(rec) = self.nodes.get(&h) else {
                continue;
            };
            if rec.seq > 0
                && preempted.contains(&rec.prev_hash)
                && rec.signer != UserControlSigner::RootKey
            {
                preempted.insert(h);
                continue;
            }
            if let UserControlSigner::ManagementDevice(dev) = rec.signer
                && !matches!(rec.op, UserControlOp::RetireDevice { .. })
            {
                let revoked_concurrently = root_nodes.iter().any(|&(rh, rrec)| {
                    let concurrent = !is_user_control_ancestor_or_eq(&self.nodes, h, rh)
                        && !is_user_control_ancestor_or_eq(&self.nodes, rh, h);
                    let revokes_dev = match rrec.op {
                        UserControlOp::RetireDevice { device } => device == dev,
                        UserControlOp::SetManagementHost { device } => device != dev,
                        UserControlOp::AuthorizeDevice { .. } => false,
                    };
                    concurrent && revokes_dev
                });
                if revoked_concurrently {
                    preempted.insert(h);
                }
            }
        }

        // 2. Collect all non-preempted `AuthorizeDevice` records and select causal-maximal
        //    `HpkePublicKey` per device with deterministic `(is_root desc, seq desc, hash asc)` tie-break.
        let mut auth_candidates: BTreeMap<DeviceId, Vec<(ContentHash, u64, bool, HpkePublicKey)>> =
            BTreeMap::new();
        for &(_, h) in &sorted {
            if preempted.contains(&h) {
                continue;
            }
            let Some(rec) = self.nodes.get(&h) else {
                continue;
            };
            if let UserControlOp::AuthorizeDevice {
                device,
                hpke_pubkey,
            } = rec.op
            {
                auth_candidates.entry(device).or_default().push((
                    h,
                    rec.seq,
                    rec.signer == UserControlSigner::RootKey,
                    hpke_pubkey,
                ));
            }
        }

        let mut authorized_devices: BTreeMap<DeviceId, HpkePublicKey> = BTreeMap::new();
        for (device, cands) in &auth_candidates {
            let best = cands
                .iter()
                .filter(|&&(h, _, _, _)| {
                    !cands.iter().any(|&(other_h, _, _, _)| {
                        other_h != h && is_user_control_ancestor_or_eq(&self.nodes, h, other_h)
                    })
                })
                .max_by_key(|&&(h, seq, is_root, _)| (is_root, seq, Reverse(h)));
            if let Some(&(_, _, _, hpke_pubkey)) = best {
                authorized_devices.insert(*device, hpke_pubkey);
            }
        }

        // 3. Monotonic, irreversible `RetireDevice` join across ALL concurrent branches:
        //    any legitimately authorized device retired by `RootKey` or any non-preempted
        //    authorized `ManagementDevice` stays permanently `Retired` regardless of concurrent
        //    RootKey or manager operations on other branches.
        let mut retired_devices: BTreeSet<DeviceId> = BTreeSet::new();
        for &(_, h) in &sorted {
            let Some(rec) = self.nodes.get(&h) else {
                continue;
            };
            if let UserControlOp::RetireDevice { device } = rec.op {
                let signer_authorized = match rec.signer {
                    UserControlSigner::RootKey => true,
                    UserControlSigner::ManagementDevice(dev) => {
                        authorized_devices.contains_key(&dev)
                    }
                };
                if signer_authorized && authorized_devices.contains_key(&device) {
                    retired_devices.insert(device);
                }
            }
        }

        let mut devices = UserDeviceTable::default();
        for (&device, &hpke_pubkey) in &authorized_devices {
            if retired_devices.contains(&device) {
                devices.insert(device, DeviceStatus::Retired);
            } else {
                devices.insert(device, DeviceStatus::Active { hpke_pubkey });
            }
        }

        // 4. Resolve `management_host` strictly from explicit `SetManagementHost` (falling back
        //    only to the initial `seq == 0` genesis device when no explicit transfer exists).
        //    If the designated host is retired, `management_host` becomes `None` — NEVER silently
        //    auto-promoting an arbitrary lexicographically smallest remaining device.
        let explicit_hosts: Vec<(ContentHash, u64, bool, DeviceId)> = sorted
            .iter()
            .filter_map(|&(_, h)| {
                if preempted.contains(&h) {
                    return None;
                }
                let rec = self.nodes.get(&h)?;
                if let UserControlOp::SetManagementHost { device } = rec.op {
                    Some((h, rec.seq, rec.signer == UserControlSigner::RootKey, device))
                } else {
                    None
                }
            })
            .collect();

        let (winning_host_node, designated_host) = if !explicit_hosts.is_empty() {
            let best = explicit_hosts
                .iter()
                .filter(|&&(h, _, _, _)| {
                    !explicit_hosts.iter().any(|&(other_h, _, _, _)| {
                        other_h != h && is_user_control_ancestor_or_eq(&self.nodes, h, other_h)
                    })
                })
                .max_by_key(|&&(h, seq, is_root, _)| (is_root, seq, Reverse(h)));
            match best {
                Some(&(h, _, _, dev)) => (Some(h), Some(dev)),
                None => (None, None),
            }
        } else {
            let genesis_host = sorted.iter().find_map(|&(seq, h)| {
                if seq != 0 {
                    return None;
                }
                let rec = self.nodes.get(&h)?;
                if let UserControlOp::AuthorizeDevice { device, .. } = rec.op {
                    Some((h, device))
                } else {
                    None
                }
            });
            match genesis_host {
                Some((h, dev)) => (Some(h), Some(dev)),
                None => (None, None),
            }
        };

        let management_host = designated_host
            .filter(|dev| matches!(devices.get(dev), Some(DeviceStatus::Active { .. })));

        // 5. Choose canonical tip deterministically among non-preempted nodes, preferring branches
        //    that causally include the winning management host designation so subsequent local
        //    management operations chain cleanly onto the active host authority path.
        let canonical_tip = sorted
            .iter()
            .filter(|&&(_, h)| !preempted.contains(&h))
            .filter_map(|&(seq, h)| {
                let rec = self.nodes.get(&h)?;
                let on_host_branch = winning_host_node
                    .is_some_and(|wh| is_user_control_ancestor_or_eq(&self.nodes, wh, h));
                let is_root = rec.signer == UserControlSigner::RootKey;
                Some((on_host_branch, seq, is_root, Reverse(h), h))
            })
            .max_by_key(|&(on_host, seq, is_root, rev_h, _)| (on_host, seq, is_root, rev_h))
            .map(|(_, _, _, _, h)| h);

        self.devices = devices;
        self.management_host = management_host;
        self.canonical_tip = canonical_tip;
    }

    pub fn apply(&mut self, record: UserControlRecordV1) -> Result<(), KernelError> {
        if let Some(bound_user) = self.user
            && bound_user != record.user
        {
            return Err(KernelError::InvalidControlChain);
        }
        let rec_hash = record.record_hash();
        // Fast idempotent duplicate check before Ed25519 verification: exact content hash equality
        // against an already-verified canonical node needs no signature re-check.
        if self.nodes.contains_key(&rec_hash) {
            return Ok(());
        }
        record.verify()?;

        let mut past_prefix = LinearUserPrefix::default();
        if record.seq == 0 {
            if record.prev_hash != USER_CONTROL_GENESIS_PREV_HASH {
                return Err(KernelError::InvalidControlChain);
            }
            if record.signer != UserControlSigner::RootKey {
                return Err(KernelError::Unauthorized);
            }
            if !matches!(record.op, UserControlOp::AuthorizeDevice { .. }) {
                return Err(KernelError::Unauthorized);
            }
        } else {
            let Some(parent) = self.nodes.get(&record.prev_hash) else {
                return Err(KernelError::InvalidControlChain);
            };
            if record.seq != parent.seq.saturating_add(1) {
                return Err(KernelError::InvalidControlChain);
            }
            let ancestors = self.collect_linear_past(record.prev_hash)?;
            for anc in ancestors {
                past_prefix.apply_verified(anc)?;
            }
        }
        past_prefix.apply_verified(&record)?;

        self.user = Some(record.user);
        self.nodes.insert(rec_hash, record);
        self.rebuild_derived();
        Ok(())
    }

    pub fn is_device_active(&self, device: DeviceId) -> bool {
        matches!(self.devices.get(&device), Some(DeviceStatus::Active { .. }))
    }

    /// Returns `true` iff `device` was legitimately authorized in this user's control state
    /// (whether currently active or subsequently retired). Used to admit historical records
    /// covered by an authoritative `HistorySeal` even after device retirement.
    pub fn was_device_ever_authorized(&self, device: DeviceId) -> bool {
        self.devices.contains_key(&device)
    }

    pub fn active_device_hpke_keys(&self) -> Vec<(DeviceId, HpkePublicKey)> {
        self.devices
            .iter()
            .filter_map(|(&dev, st)| match st {
                DeviceStatus::Active { hpke_pubkey } => Some((dev, *hpke_pubkey)),
                DeviceStatus::Retired => None,
            })
            .collect()
    }

    pub fn active_device_hpke_key(&self, device: DeviceId) -> Option<HpkePublicKey> {
        match self.devices.get(&device) {
            Some(DeviceStatus::Active { hpke_pubkey }) => Some(*hpke_pubkey),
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
        peer_user: Option<&UserControlState>,
    ) -> Result<(VerifiedPeerLink, Ed25519Signature), KernelError> {
        if server_auth.hello.endpoint != self.expected_server_endpoint {
            return Err(KernelError::InvalidHandshake);
        }
        let user_state = peer_user
            .filter(|u| u.user() == Some(server_auth.hello.device.user))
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

    pub const fn client_device(&self) -> DeviceRef {
        self.client_hello.device
    }

    pub fn verify_client_finish(
        self,
        client_sig: &Ed25519Signature,
        peer_user: Option<&UserControlState>,
    ) -> Result<VerifiedPeerLink, KernelError> {
        let user_state = peer_user
            .filter(|u| u.user() == Some(self.client_hello.device.user))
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
        let ep1 = EndpointId::from_bytes([9; 32]);
        let ep2 = EndpointId::from_bytes([10; 32]);

        let mut st = UserControlState::default();
        let mut dir = DeviceEndpointDirectory::default();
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
        // Device-signed endpoint beacons update latest-seq-wins without mutating UserControlState.
        let b0 =
            DeviceEndpointBeaconV1::sign(&d1, ep1, 0, vec!["https://a.example".into()]).unwrap();
        let b1 =
            DeviceEndpointBeaconV1::sign(&d1, ep2, 1, vec!["https://b.example".into()]).unwrap();
        assert_eq!(dir.apply(b1.clone(), &st), Ok(true));
        assert_eq!(dir.apply(b0, &st), Ok(false)); // stale seq ignored
        assert_eq!(dir.endpoint_for(d1.device_ref(), &st), Some(ep2));
        assert_eq!(st.records().len(), 1); // authority chain untouched!

        // Retiring device drops endpoint visibility and rejects subsequent beacons.
        st.apply(UserControlRecordV1::sign_next(
            &u1,
            &u1_uc0,
            UserControlOp::RetireDevice {
                device: d1.device_id(),
            },
        ))
        .unwrap();
        assert_eq!(dir.endpoint_for(d1.device_ref(), &st), None);
        assert_eq!(dir.prune_inactive_for_user(&st), vec![d1.device_ref()]);
        let b2 = DeviceEndpointBeaconV1::sign(&d1, ep1, 2, vec![]).unwrap();
        assert_eq!(dir.apply(b2, &st), Err(KernelError::DeviceRetired));
        assert!(st.was_device_ever_authorized(d1.device_id()));
        assert!(!st.is_device_active(d1.device_id()));
    }

    #[test]
    fn root_key_retirement_deterministically_preempts_compromised_device_fork_and_rejects_splicing()
    {
        let u1 = UserIdentity::from_seed([0x21; 32]);
        let d_mgmt = DeviceIdentity::from_seed(u1.user_id(), [0x22; 32]);
        let d_stolen = DeviceIdentity::from_seed(u1.user_id(), [0x23; 32]);
        let d_evil = DeviceIdentity::from_seed(u1.user_id(), [0x24; 32]);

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
        let uc2_handover = UserControlRecordV1::sign_next(
            &u1,
            &uc1,
            UserControlOp::SetManagementHost {
                device: d_stolen.device_id(),
            },
        );
        // Compromised host attempts to authorize an attacker device concurrently with RootKey retiring it.
        let stolen_auth_evil = UserControlRecordV1::sign_by_device_with_prev(
            &d_stolen,
            3,
            uc2_handover.record_hash(),
            UserControlOp::AuthorizeDevice {
                device: d_evil.device_id(),
                hpke_pubkey: d_evil.hpke_public_key(),
            },
        );
        let root_retire = UserControlRecordV1::sign_next(
            &u1,
            &uc2_handover,
            UserControlOp::RetireDevice {
                device: d_stolen.device_id(),
            },
        );

        // Order A: stolen device races seq=3 first, then RootKey retires it at seq=3.
        let mut st_a = UserControlState::default();
        st_a.apply(uc0.clone()).unwrap();
        st_a.apply(uc1.clone()).unwrap();
        st_a.apply(uc2_handover.clone()).unwrap();
        st_a.apply(stolen_auth_evil.clone()).unwrap();
        st_a.apply(root_retire.clone()).unwrap();

        // Order B: RootKey retires at seq=3 first, then stolen device fork arrives at seq=3.
        let mut st_b = UserControlState::default();
        st_b.apply(uc0.clone()).unwrap();
        st_b.apply(uc1.clone()).unwrap();
        st_b.apply(uc2_handover.clone()).unwrap();
        st_b.apply(root_retire.clone()).unwrap();
        st_b.apply(stolen_auth_evil.clone()).unwrap();

        assert_eq!(st_a, st_b);
        assert!(!st_a.is_device_active(d_stolen.device_id()));
        assert!(!st_a.is_device_active(d_evil.device_id()));
        assert!(!st_a.was_device_ever_authorized(d_evil.device_id()));
        // Retiring the designated host leaves management_host as None (no silent auto-promotion!).
        assert_eq!(st_a.management_host(), None);

        // Splicing attack: attacker cannot graft a legitimate RootKey seq=4 record signed on top
        // of `root_retire` before `root_retire` is present!
        let root_seq4_on_retire = UserControlRecordV1::sign_next(
            &u1,
            &root_retire,
            UserControlOp::SetManagementHost {
                device: d_mgmt.device_id(),
            },
        );
        let mut st_splice = UserControlState::default();
        st_splice.apply(uc0).unwrap();
        st_splice.apply(uc1).unwrap();
        st_splice.apply(uc2_handover).unwrap();
        st_splice.apply(stolen_auth_evil).unwrap();
        assert_eq!(
            st_splice.apply(root_seq4_on_retire.clone()),
            Err(KernelError::InvalidControlChain)
        );
        // Once `root_retire` arrives, `root_seq4_on_retire` chains cleanly and restores `d_mgmt`.
        st_splice.apply(root_retire).unwrap();
        st_splice.apply(root_seq4_on_retire).unwrap();
        assert!(!st_splice.is_device_active(d_stolen.device_id()));
        assert!(!st_splice.is_device_active(d_evil.device_id()));
        assert_eq!(st_splice.management_host(), Some(d_mgmt.device_id()));
    }

    #[test]
    fn retire_device_is_irreversible_across_concurrent_root_and_manager_branches_in_all_orders() {
        let u1 = UserIdentity::from_seed([0x41; 32]);
        let d_mgmt = DeviceIdentity::from_seed(u1.user_id(), [0x42; 32]);
        let d_stolen = DeviceIdentity::from_seed(u1.user_id(), [0x43; 32]);
        let d_new = DeviceIdentity::from_seed(u1.user_id(), [0x44; 32]);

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
        // Branch A: active management_host retires `d_stolen` at seq=2.
        let mgr_retire = UserControlRecordV1::sign_by_device_with_prev(
            &d_mgmt,
            2,
            uc1.record_hash(),
            UserControlOp::RetireDevice {
                device: d_stolen.device_id(),
            },
        );
        // Branch B: concurrently, RootKey authorizes `d_new` at seq=2 and sets `d_new` as host at seq=3.
        let root_auth_new = UserControlRecordV1::sign_next(
            &u1,
            &uc1,
            UserControlOp::AuthorizeDevice {
                device: d_new.device_id(),
                hpke_pubkey: d_new.hpke_public_key(),
            },
        );
        let root_set_host = UserControlRecordV1::sign_next(
            &u1,
            &root_auth_new,
            UserControlOp::SetManagementHost {
                device: d_new.device_id(),
            },
        );
        // Even if RootKey concurrently re-keys `d_stolen` on Branch B, retirement stays irreversible!
        let root_rekey_stolen = UserControlRecordV1::sign_next(
            &u1,
            &root_set_host,
            UserControlOp::AuthorizeDevice {
                device: d_stolen.device_id(),
                hpke_pubkey: HpkePublicKey::from_bytes([0x99; 32]),
            },
        );

        let orders = [
            vec![
                mgr_retire.clone(),
                root_auth_new.clone(),
                root_set_host.clone(),
                root_rekey_stolen.clone(),
            ],
            vec![
                root_auth_new.clone(),
                mgr_retire.clone(),
                root_set_host.clone(),
                root_rekey_stolen.clone(),
            ],
            vec![
                root_auth_new.clone(),
                root_set_host.clone(),
                root_rekey_stolen.clone(),
                mgr_retire.clone(),
            ],
            vec![root_auth_new, root_set_host, mgr_retire, root_rekey_stolen],
        ];

        let mut reference: Option<UserControlState> = None;
        for tail in orders {
            let mut st = UserControlState::default();
            st.apply(uc0.clone()).unwrap();
            st.apply(uc1.clone()).unwrap();
            for rec in tail {
                st.apply(rec).unwrap();
            }
            assert!(
                !st.is_device_active(d_stolen.device_id()),
                "retired device MUST NEVER be un-retired by concurrent RootKey ops"
            );
            assert!(st.was_device_ever_authorized(d_stolen.device_id()));
            assert!(st.is_device_active(d_mgmt.device_id()));
            assert!(st.is_device_active(d_new.device_id()));
            assert_eq!(st.management_host(), Some(d_new.device_id()));
            if let Some(ref expected) = reference {
                assert_eq!(
                    &st, expected,
                    "all arrival orders must converge identically"
                );
            } else {
                reference = Some(st);
            }
        }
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

        let mut st_c = UserControlState::default();
        st_c.apply(UserControlRecordV1::sign_genesis(
            &u_c,
            UserControlOp::AuthorizeDevice {
                device: d_c.device_id(),
                hpke_pubkey: d_c.hpke_public_key(),
            },
        ))
        .unwrap();
        let mut st_s = UserControlState::default();
        st_s.apply(UserControlRecordV1::sign_genesis(
            &u_s,
            UserControlOp::AuthorizeDevice {
                device: d_s.device_id(),
                hpke_pubkey: d_s.hpke_public_key(),
            },
        ))
        .unwrap();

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
            init.verify_server_and_finish(&d_c, &auth_ok, Some(&st_s))
                .err(),
            Some(KernelError::InvalidHandshake)
        );
        // Passing the wrong user's UserControlState fails closed with UnknownUser.
        let (init_wrong, hello_wrong) =
            PeerHandshakeInitiator::start(&d_c, ep_c, ep_s, [5u8; 32], vec![]).unwrap();
        let (_resp_wrong, auth_wrong) =
            PeerHandshakeResponder::respond(&d_s, ep_s, ep_c, [6u8; 32], vec![], hello_wrong)
                .unwrap();
        assert_eq!(
            init_wrong
                .verify_server_and_finish(&d_c, &auth_wrong, Some(&st_c))
                .err(),
            Some(KernelError::UnknownUser)
        );

        let (verified_s, client_sig) = init_ok
            .verify_server_and_finish(&d_c, &auth_ok, Some(&st_s))
            .unwrap();
        assert_eq!(resp_ok.client_device(), d_c.device_ref());
        let verified_c = resp_ok
            .verify_client_finish(&client_sig, Some(&st_c))
            .unwrap();
        assert_eq!(verified_s.peer(), d_s.device_ref());
        assert_eq!(verified_c.peer(), d_c.device_ref());
    }

    #[test]
    fn user_device_table_capacity_ordering_retirement_and_no_silent_host_promotion() {
        let user = UserIdentity::from_seed([0x41; 32]);
        // Authorize 12 devices in reverse DeviceId order to stress exact-capacity growth (1..=4 -> 12)
        // and verify strict sorted order, HPKE update, retirement rejection, and NO silent
        // lexicographic auto-promotion when the designated `management_host` is retired.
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

        let d0 = devs[0].device_id();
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
        assert_eq!(st.active_device_hpke_key(d0), Some(new_pk));

        // Promote d0 to management_host, then retire d0 -> management_host MUST become None
        // (never silently promoting devs[1]) until an explicit SetManagementHost is signed!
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
        assert_eq!(st.management_host(), None);

        // Explicit handover via RootKey restores management_host cleanly.
        let r_explicit = UserControlRecordV1::sign_next(
            &user,
            prev_rec.as_ref().expect("prev"),
            UserControlOp::SetManagementHost {
                device: devs[3].device_id(),
            },
        );
        st.apply(r_explicit.clone()).expect("explicit host");
        prev_rec = Some(r_explicit);
        assert_eq!(st.management_host(), Some(devs[3].device_id()));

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
