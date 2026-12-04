//! Version-gated, AEAD-sealed `ServiceKv` persistence for Blind Push Agent and Push Client state.
//!
//! Security and durability invariants:
//! - Dedicated `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)` (`ns = 1`).
//! - Calls `ServiceKv::ensure_storage_version(STORAGE_VERSION_V1)` before any key creation,
//!   write, or recovery, propagating `HalError::VersionTooNew` and `HalError::Corrupt` fail-closed.
//! - VAPID P-256 seed is loaded/created via `LocalNode::load_or_create_sealed_service_seed_32`
//!   and is NEVER deleted on `lock()` or `PushAgentMode::Off`.
//! - All persisted registrations, tombstones, and client state are AEAD-sealed at rest under the
//!   unlocked node master key with `(store_id, bucket, key)` AAD binding.
//! - 30-day registration leases use wall-clock expiry with anti-rollback clamping on load so
//!   restarts/reboots never prematurely expire valid registrations and clock rollbacks cannot
//!   extend leases beyond 30 days.

use std::fmt;
use std::num::NonZeroU32;

use node_substrate::{
    CanonicalSubnetPrefix, DecodeError, Decoder, DeviceRef, Encoder, EndpointId, HalError,
    KernelError, LocalNode, NodeError, PageCursor, STORAGE_VERSION_V1, SchemaVersion, ServiceKvOp,
    StorageGateAction, WireValue,
};
use peer_fabric::{BlindAccessTokenScope, VerifiedBlindCaller};
use zeroize::Zeroizing;

use crate::wire::{
    MAX_PUSH_CUSTODIAN_HINTS, MAX_PUSH_WATCHES_PER_REG, PushDeliveryTargetV1, PushMailboxWatchV1,
    is_valid_p256_uncompressed_point,
};

/// Dedicated `KvNamespace::Service` partition owned exclusively by `blind-push`.
pub const BLIND_PUSH_SERVICE_NS: u8 = 1;

/// Wall-clock registration lease duration (`30` days in milliseconds).
pub const PUSH_REGISTRATION_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Hard cap on persisted unregistered-revision tombstones to prevent unbounded storage growth.
pub const MAX_PUSH_TOMBSTONES: usize = 4_096;

pub(crate) const KEY_STORAGE_VERSION: &[u8] = b"meta/storage_version_v1";
pub(crate) const KEY_VAPID_SEED: &[u8] = b"blind_push_vapid_signer_v1";
pub(crate) const PREFIX_AGENT_REG: &[u8] = b"agent/reg/";
pub(crate) const PREFIX_AGENT_TOMBSTONE: &[u8] = b"agent/tomb/";
pub(crate) const KEY_CLIENT_STATE: &[u8] = b"client/state_v1";

const STORE_VERSION_CONTEXT: &str = "blind-push service store";
const SCAN_PAGE_LIMIT: NonZeroU32 = match NonZeroU32::new(256) {
    Some(v) => v,
    None => unreachable!(),
};

/// Owner principal derived from a verified admission credential, preventing cross-caller
/// hijacking or unregistration of another owner's `client_reg_id`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PushOwnerPrincipal {
    AccountDevice(DeviceRef),
    Endpoint(EndpointId),
}

impl PushOwnerPrincipal {
    /// Derives the authoritative registration owner principal from the verified admission caller
    /// and transport-authenticated `caller_endpoint`.
    pub const fn from_verified_caller(
        caller: VerifiedBlindCaller,
        caller_endpoint: EndpointId,
    ) -> Self {
        match caller {
            VerifiedBlindCaller::AccountDevice(device_ref) => Self::AccountDevice(device_ref),
            VerifiedBlindCaller::AccessToken { .. } | VerifiedBlindCaller::Public { .. } => {
                Self::Endpoint(caller_endpoint)
            }
        }
    }

    fn append_key_bytes(&self, out: &mut Vec<u8>) {
        match self {
            Self::AccountDevice(dev) => {
                out.push(0x00);
                out.extend_from_slice(dev.user.as_bytes());
                out.extend_from_slice(dev.device.as_bytes());
            }
            Self::Endpoint(ep) => {
                out.push(0x01);
                out.extend_from_slice(ep.as_bytes());
            }
        }
    }
}

impl WireValue for PushOwnerPrincipal {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AccountDevice(dev) => {
                encoder.array(2);
                encoder.unsigned(0);
                dev.encode(encoder);
            }
            Self::Endpoint(ep) => {
                encoder.array(2);
                encoder.unsigned(1);
                ep.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::AccountDevice(DeviceRef::decode(decoder)?)),
            1 => Ok(Self::Endpoint(EndpointId::decode(decoder)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Composite registration key binding `(PushOwnerPrincipal, client_reg_id)`.
pub type PushRegKey = (PushOwnerPrincipal, [u8; 16]);

/// Builds the deterministic KV key for a registration under `PREFIX_AGENT_REG`.
pub fn agent_reg_kv_key(key: &PushRegKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX_AGENT_REG.len() + 1 + 64 + 16);
    out.extend_from_slice(PREFIX_AGENT_REG);
    key.0.append_key_bytes(&mut out);
    out.extend_from_slice(&key.1);
    out
}

/// Builds the deterministic KV key for a tombstone under `PREFIX_AGENT_TOMBSTONE`.
pub fn agent_tombstone_kv_key(key: &PushRegKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX_AGENT_TOMBSTONE.len() + 1 + 64 + 16);
    out.extend_from_slice(PREFIX_AGENT_TOMBSTONE);
    key.0.append_key_bytes(&mut out);
    out.extend_from_slice(&key.1);
    out
}

/// Persisted representation of [`VerifiedBlindCaller`] so live authorization can be re-checked
/// after restart and prior to every push delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistedVerifiedCaller {
    Public {
        source_endpoint: EndpointId,
        source_subnet: Option<CanonicalSubnetPrefix>,
    },
    AccountDevice(DeviceRef),
    AccessToken {
        token_id: [u8; 16],
        scope: BlindAccessTokenScope,
    },
}

impl PersistedVerifiedCaller {
    pub const fn from_verified(caller: VerifiedBlindCaller) -> Self {
        match caller {
            VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } => Self::Public {
                source_endpoint,
                source_subnet,
            },
            VerifiedBlindCaller::AccountDevice(device_ref) => Self::AccountDevice(device_ref),
            VerifiedBlindCaller::AccessToken {
                token_id, scope, ..
            } => Self::AccessToken { token_id, scope },
        }
    }

    pub const fn to_verified(self) -> VerifiedBlindCaller {
        match self {
            Self::Public {
                source_endpoint,
                source_subnet,
            } => VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            },
            Self::AccountDevice(device_ref) => VerifiedBlindCaller::AccountDevice(device_ref),
            Self::AccessToken { token_id, scope } => VerifiedBlindCaller::AccessToken {
                token_id,
                quota_bytes: None,
                scope,
            },
        }
    }

    pub const fn public_subnet(&self) -> Option<CanonicalSubnetPrefix> {
        match self {
            Self::Public { source_subnet, .. } => *source_subnet,
            Self::AccountDevice(_) | Self::AccessToken { .. } => None,
        }
    }
}

fn encode_opt_subnet(subnet: Option<CanonicalSubnetPrefix>, encoder: &mut Encoder) {
    match subnet {
        None => encoder.array(0),
        Some(CanonicalSubnetPrefix::Ipv4Slash24(b)) => {
            encoder.array(2);
            encoder.unsigned(4);
            encoder.bytes(&b);
        }
        Some(CanonicalSubnetPrefix::Ipv6Slash48(b)) => {
            encoder.array(2);
            encoder.unsigned(6);
            encoder.bytes(&b);
        }
    }
}

fn decode_opt_subnet(
    decoder: &mut Decoder<'_>,
) -> Result<Option<CanonicalSubnetPrefix>, DecodeError> {
    match decoder.bounded_array_len_max(2)? {
        0 => Ok(None),
        2 => match decoder.unsigned()? {
            4 => Ok(Some(CanonicalSubnetPrefix::Ipv4Slash24(
                decoder.fixed_bytes()?,
            ))),
            6 => Ok(Some(CanonicalSubnetPrefix::Ipv6Slash48(
                decoder.fixed_bytes()?,
            ))),
            _ => Err(DecodeError::InvalidValue),
        },
        _ => Err(DecodeError::InvalidValue),
    }
}

impl WireValue for PersistedVerifiedCaller {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Public {
                source_endpoint,
                source_subnet,
            } => {
                encoder.array(3);
                encoder.unsigned(0);
                source_endpoint.encode(encoder);
                encode_opt_subnet(*source_subnet, encoder);
            }
            Self::AccountDevice(dev) => {
                encoder.array(2);
                encoder.unsigned(1);
                dev.encode(encoder);
            }
            Self::AccessToken { token_id, scope } => {
                encoder.array(3);
                encoder.unsigned(2);
                encoder.bytes(token_id);
                scope.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 3) => Ok(Self::Public {
                source_endpoint: EndpointId::decode(decoder)?,
                source_subnet: decode_opt_subnet(decoder)?,
            }),
            (1, 2) => Ok(Self::AccountDevice(DeviceRef::decode(decoder)?)),
            (2, 3) => Ok(Self::AccessToken {
                token_id: decoder.fixed_bytes()?,
                scope: BlindAccessTokenScope::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Sealed persisted Push Agent registration record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPushRegistration {
    pub owner: PushOwnerPrincipal,
    pub client_reg_id: [u8; 16],
    pub revision: u64,
    pub target_revision: u64,
    pub target: PushDeliveryTargetV1,
    pub preview_enabled: bool,
    pub watches: Vec<PushMailboxWatchV1>,
    pub custodian_hints: Vec<EndpointId>,
    pub caller: PersistedVerifiedCaller,
    pub expires_at_wall_ms: u64,
}

impl StoredPushRegistration {
    pub const fn reg_key(&self) -> PushRegKey {
        (self.owner, self.client_reg_id)
    }
}

impl WireValue for StoredPushRegistration {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(11);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        encoder.bytes(&self.client_reg_id);
        encoder.unsigned(self.revision);
        encoder.unsigned(self.target_revision);
        self.target.encode(encoder);
        encoder.boolean(self.preview_enabled);
        encoder.array(self.watches.len() as u64);
        for w in &self.watches {
            w.encode(encoder);
        }
        encoder.array(self.custodian_hints.len() as u64);
        for ep in &self.custodian_hints {
            ep.encode(encoder);
        }
        self.caller.encode(encoder);
        encoder.unsigned(self.expires_at_wall_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(11)?;
        SchemaVersion::decode(decoder)?;
        let owner = PushOwnerPrincipal::decode(decoder)?;
        let client_reg_id: [u8; 16] = decoder.fixed_bytes()?;
        let revision = decoder.unsigned()?;
        let target_revision = decoder.unsigned()?;
        if revision == 0 || target_revision == 0 || target_revision > revision {
            return Err(DecodeError::InvalidValue);
        }
        let target = PushDeliveryTargetV1::decode(decoder)?;
        let preview_enabled = decoder.boolean()?;
        let n_watches = decoder.bounded_array_len_max(MAX_PUSH_WATCHES_PER_REG)?;
        let mut watches = Vec::with_capacity(n_watches);
        for _ in 0..n_watches {
            watches.push(PushMailboxWatchV1::decode(decoder)?);
        }
        let n_hints = decoder.bounded_array_len_max(MAX_PUSH_CUSTODIAN_HINTS)?;
        let mut custodian_hints = Vec::with_capacity(n_hints);
        for _ in 0..n_hints {
            custodian_hints.push(EndpointId::decode(decoder)?);
        }
        let caller = PersistedVerifiedCaller::decode(decoder)?;
        let expires_at_wall_ms = decoder.unsigned()?;
        Ok(Self {
            owner,
            client_reg_id,
            revision,
            target_revision,
            target,
            preview_enabled,
            watches,
            custodian_hints,
            caller,
            expires_at_wall_ms,
        })
    }
}

/// Sealed persisted revision tombstone preventing stale `Register` replays after `Unregister`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredPushTombstone {
    pub owner: PushOwnerPrincipal,
    pub client_reg_id: [u8; 16],
    pub last_revision: u64,
    pub expires_at_wall_ms: u64,
    pub source_subnet: Option<CanonicalSubnetPrefix>,
}

impl StoredPushTombstone {
    pub const fn reg_key(&self) -> PushRegKey {
        (self.owner, self.client_reg_id)
    }
}

impl WireValue for StoredPushTombstone {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        encoder.bytes(&self.client_reg_id);
        encoder.unsigned(self.last_revision);
        encoder.unsigned(self.expires_at_wall_ms);
        encode_opt_subnet(self.source_subnet, encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let owner = PushOwnerPrincipal::decode(decoder)?;
        let client_reg_id: [u8; 16] = decoder.fixed_bytes()?;
        let last_revision = decoder.unsigned()?;
        if last_revision == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let expires_at_wall_ms = decoder.unsigned()?;
        let source_subnet = decode_opt_subnet(decoder)?;
        Ok(Self {
            owner,
            client_reg_id,
            last_revision,
            expires_at_wall_ms,
            source_subnet,
        })
    }
}

/// Sealed persisted Push Client monotonic registration identity & cursor state.
#[derive(Clone, Eq, PartialEq)]
pub struct StoredPushClientState {
    pub client_reg_id: [u8; 16],
    pub revision: u64,
    pub last_agent_endpoint: Option<EndpointId>,
    pub last_vapid_public_key: Option<[u8; 65]>,
    pub last_lease_expires_at_wall_ms: u64,
}

impl fmt::Debug for StoredPushClientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPushClientState")
            .field("revision", &self.revision)
            .field("last_agent_endpoint", &self.last_agent_endpoint)
            .field("has_vapid_key", &self.last_vapid_public_key.is_some())
            .field(
                "last_lease_expires_at_wall_ms",
                &self.last_lease_expires_at_wall_ms,
            )
            .finish()
    }
}

impl WireValue for StoredPushClientState {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        encoder.bytes(&self.client_reg_id);
        encoder.unsigned(self.revision);
        encoder.option(self.last_agent_endpoint.as_ref());
        match &self.last_vapid_public_key {
            None => encoder.array(0),
            Some(pk) => {
                encoder.array(1);
                encoder.bytes(pk);
            }
        }
        encoder.unsigned(self.last_lease_expires_at_wall_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let client_reg_id: [u8; 16] = decoder.fixed_bytes()?;
        let revision = decoder.unsigned()?;
        let last_agent_endpoint = decoder.option::<EndpointId>()?;
        let last_vapid_public_key = match decoder.bounded_array_len_max(1)? {
            0 => None,
            1 => {
                let pk: [u8; 65] = decoder.fixed_bytes()?;
                if !is_valid_p256_uncompressed_point(&pk) {
                    return Err(DecodeError::InvalidValue);
                }
                Some(pk)
            }
            _ => return Err(DecodeError::InvalidValue),
        };
        let last_lease_expires_at_wall_ms = decoder.unsigned()?;
        Ok(Self {
            client_reg_id,
            revision,
            last_agent_endpoint,
            last_vapid_public_key,
            last_lease_expires_at_wall_ms,
        })
    }
}

/// Applies anti-rollback wall-clock clamping so a backward clock jump cannot extend any lease
/// beyond `now_wall_ms + PUSH_REGISTRATION_TTL_MS`.
pub const fn clamp_lease_expiry_wall_ms(expires_at_wall_ms: u64, now_wall_ms: u64) -> u64 {
    let max_allowed = now_wall_ms.saturating_add(PUSH_REGISTRATION_TTL_MS);
    if expires_at_wall_ms > max_allowed {
        max_allowed
    } else {
        expires_at_wall_ms
    }
}

/// Evaluates and stamps the linear monotonic storage version gate (`STORAGE_VERSION_V1`) on
/// `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)` BEFORE any seed creation, write, or restore.
pub async fn ensure_push_storage_version(
    local: &LocalNode,
) -> Result<StorageGateAction, NodeError> {
    local
        .service_kv()
        .ensure_storage_version(
            BLIND_PUSH_SERVICE_NS,
            KEY_STORAGE_VERSION,
            &[BLIND_PUSH_SERVICE_NS],
            STORE_VERSION_CONTEXT,
            STORAGE_VERSION_V1,
        )
        .await
}

/// AEAD-seals `plaintext` under the unlocked node master key and writes it durably into
/// `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)`.
pub async fn put_sealed_push_kv(
    local: &LocalNode,
    key: &[u8],
    plaintext: &[u8],
) -> Result<(), NodeError> {
    let sealed = local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, key, plaintext)?;
    local
        .service_kv()
        .commit(vec![ServiceKvOp::Put {
            bucket: BLIND_PUSH_SERVICE_NS,
            key: key.to_vec(),
            value: sealed,
        }])
        .await
}

/// Reads and AEAD-unseals a value from `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)`.
pub async fn get_sealed_push_kv(
    local: &LocalNode,
    key: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, NodeError> {
    let Some(raw) = local.service_kv().get(BLIND_PUSH_SERVICE_NS, key).await? else {
        return Ok(None);
    };
    let pt = local.unseal_service_kv_value(BLIND_PUSH_SERVICE_NS, key, &raw)?;
    Ok(Some(pt))
}

/// Durably deletes `key` from `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)`.
pub async fn delete_push_kv(local: &LocalNode, key: &[u8]) -> Result<(), NodeError> {
    local
        .service_kv()
        .commit(vec![ServiceKvOp::Delete {
            bucket: BLIND_PUSH_SERVICE_NS,
            key: key.to_vec(),
        }])
        .await
}

/// Durably deletes a batch of keys from `KvNamespace::Service(BLIND_PUSH_SERVICE_NS)` in one
/// atomic commit.
pub async fn delete_push_kv_keys(local: &LocalNode, keys: Vec<Vec<u8>>) -> Result<(), NodeError> {
    if keys.is_empty() {
        return Ok(());
    }
    let ops = keys
        .into_iter()
        .map(|key| ServiceKvOp::Delete {
            bucket: BLIND_PUSH_SERVICE_NS,
            key,
        })
        .collect();
    local.service_kv().commit(ops).await
}

/// Loads or creates the persisted AEAD-sealed 32-byte VAPID signer seed after enforcing the
/// storage version gate.
///
/// The persisted seed is NEVER deleted on `lock()` or `PushAgentMode::Off`.
pub async fn load_or_create_vapid_seed(
    local: &LocalNode,
) -> Result<Zeroizing<[u8; 32]>, NodeError> {
    let _ = ensure_push_storage_version(local).await?;
    local
        .load_or_create_sealed_service_seed_32(BLIND_PUSH_SERVICE_NS, KEY_VAPID_SEED)
        .await
}

/// Persists a sealed `StoredPushRegistration` and removes any older tombstone for the same key
/// in one atomic durable `ServiceKv` batch.
pub async fn save_push_registration(
    local: &LocalNode,
    reg: &StoredPushRegistration,
) -> Result<(), NodeError> {
    let reg_key = agent_reg_kv_key(&reg.reg_key());
    let tomb_key = agent_tombstone_kv_key(&reg.reg_key());
    let plaintext = Zeroizing::new(reg.to_canonical_bytes());
    let sealed = local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &reg_key, &plaintext)?;
    local
        .service_kv()
        .commit(vec![
            ServiceKvOp::Put {
                bucket: BLIND_PUSH_SERVICE_NS,
                key: reg_key,
                value: sealed,
            },
            ServiceKvOp::Delete {
                bucket: BLIND_PUSH_SERVICE_NS,
                key: tomb_key,
            },
        ])
        .await
}

/// Atomically deletes a registration and writes its revision tombstone into `ServiceKv`.
pub async fn remove_registration_and_save_tombstone(
    local: &LocalNode,
    tombstone: &StoredPushTombstone,
) -> Result<(), NodeError> {
    remove_registration_and_save_tombstone_with_evictions(local, tombstone, &[]).await
}

/// Atomically deletes a registration, writes its revision tombstone, and prunes any evicted older
/// tombstone keys in one durable `ServiceKv` commit.
pub async fn remove_registration_and_save_tombstone_with_evictions(
    local: &LocalNode,
    tombstone: &StoredPushTombstone,
    evicted_tombstone_keys: &[PushRegKey],
) -> Result<(), NodeError> {
    let reg_key = agent_reg_kv_key(&tombstone.reg_key());
    let tomb_key = agent_tombstone_kv_key(&tombstone.reg_key());
    let plaintext = Zeroizing::new(tombstone.to_canonical_bytes());
    let sealed = local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &tomb_key, &plaintext)?;
    let mut ops = Vec::with_capacity(2 + evicted_tombstone_keys.len());
    ops.push(ServiceKvOp::Delete {
        bucket: BLIND_PUSH_SERVICE_NS,
        key: reg_key,
    });
    ops.push(ServiceKvOp::Put {
        bucket: BLIND_PUSH_SERVICE_NS,
        key: tomb_key,
        value: sealed,
    });
    for old_k in evicted_tombstone_keys {
        if *old_k != tombstone.reg_key() {
            ops.push(ServiceKvOp::Delete {
                bucket: BLIND_PUSH_SERVICE_NS,
                key: agent_tombstone_kv_key(old_k),
            });
        }
    }
    local.service_kv().commit(ops).await
}

/// Atomically applies live lease maintenance: deletes expired keys and persists any rows whose
/// `expires_at_wall_ms` was clamped downward after a live wall-clock rollback.
pub async fn commit_push_lease_maintenance(
    local: &LocalNode,
    delete_keys: Vec<Vec<u8>>,
    clamped_regs: &[StoredPushRegistration],
    clamped_tombs: &[StoredPushTombstone],
) -> Result<(), NodeError> {
    if delete_keys.is_empty() && clamped_regs.is_empty() && clamped_tombs.is_empty() {
        return Ok(());
    }
    let mut ops = Vec::with_capacity(delete_keys.len() + clamped_regs.len() + clamped_tombs.len());
    for key in delete_keys {
        ops.push(ServiceKvOp::Delete {
            bucket: BLIND_PUSH_SERVICE_NS,
            key,
        });
    }
    for reg in clamped_regs {
        let key = agent_reg_kv_key(&reg.reg_key());
        let plaintext = Zeroizing::new(reg.to_canonical_bytes());
        let sealed = local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &plaintext)?;
        ops.push(ServiceKvOp::Put {
            bucket: BLIND_PUSH_SERVICE_NS,
            key,
            value: sealed,
        });
    }
    for tomb in clamped_tombs {
        let key = agent_tombstone_kv_key(&tomb.reg_key());
        let plaintext = Zeroizing::new(tomb.to_canonical_bytes());
        let sealed = local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &plaintext)?;
        ops.push(ServiceKvOp::Put {
            bucket: BLIND_PUSH_SERVICE_NS,
            key,
            value: sealed,
        });
    }
    local.service_kv().commit(ops).await
}

/// Loads all non-expired Push Agent registrations from sealed `ServiceKv`, applying anti-rollback
/// wall-clock expiry clamping and pruning expired rows.
pub async fn load_active_push_registrations(
    local: &LocalNode,
    now_wall_ms: u64,
) -> Result<Vec<StoredPushRegistration>, NodeError> {
    let _ = ensure_push_storage_version(local).await?;
    let kv = local.service_kv();
    let mut active = Vec::new();
    let mut maintenance_ops: Vec<ServiceKvOp> = Vec::new();
    let mut cursor: Option<PageCursor> = None;

    loop {
        let page = kv
            .scan_prefix(
                BLIND_PUSH_SERVICE_NS,
                PREFIX_AGENT_REG.to_vec(),
                cursor,
                SCAN_PAGE_LIMIT,
            )
            .await?;
        let (entries, next_cursor) = page.into_parts();
        for (key, raw) in entries {
            let pt = local.unseal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &raw)?;
            let mut reg =
                StoredPushRegistration::from_canonical_bytes(&pt).map_err(KernelError::from)?;
            if agent_reg_kv_key(&reg.reg_key()) != key {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "stored push registration key mismatch".into(),
                )));
            }
            let clamped = clamp_lease_expiry_wall_ms(reg.expires_at_wall_ms, now_wall_ms);
            if clamped <= now_wall_ms {
                maintenance_ops.push(ServiceKvOp::Delete {
                    bucket: BLIND_PUSH_SERVICE_NS,
                    key,
                });
                continue;
            }
            if clamped != reg.expires_at_wall_ms {
                reg.expires_at_wall_ms = clamped;
                let updated_pt = Zeroizing::new(reg.to_canonical_bytes());
                let sealed =
                    local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &updated_pt)?;
                maintenance_ops.push(ServiceKvOp::Put {
                    bucket: BLIND_PUSH_SERVICE_NS,
                    key,
                    value: sealed,
                });
            }
            active.push(reg);
        }
        match next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if !maintenance_ops.is_empty() {
        kv.commit(maintenance_ops).await?;
    }
    Ok(active)
}

/// Loads all non-expired revision tombstones from sealed `ServiceKv`, applying anti-rollback
/// wall-clock clamping and pruning expired entries.
pub async fn load_active_push_tombstones(
    local: &LocalNode,
    now_wall_ms: u64,
) -> Result<Vec<StoredPushTombstone>, NodeError> {
    let _ = ensure_push_storage_version(local).await?;
    let kv = local.service_kv();
    let mut active = Vec::new();
    let mut maintenance_ops: Vec<ServiceKvOp> = Vec::new();
    let mut cursor: Option<PageCursor> = None;

    loop {
        let page = kv
            .scan_prefix(
                BLIND_PUSH_SERVICE_NS,
                PREFIX_AGENT_TOMBSTONE.to_vec(),
                cursor,
                SCAN_PAGE_LIMIT,
            )
            .await?;
        let (entries, next_cursor) = page.into_parts();
        for (key, raw) in entries {
            let pt = local.unseal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &raw)?;
            let mut tomb =
                StoredPushTombstone::from_canonical_bytes(&pt).map_err(KernelError::from)?;
            if agent_tombstone_kv_key(&tomb.reg_key()) != key {
                return Err(NodeError::Hal(HalError::Corrupt(
                    "stored push tombstone key mismatch".into(),
                )));
            }
            let clamped = clamp_lease_expiry_wall_ms(tomb.expires_at_wall_ms, now_wall_ms);
            if clamped <= now_wall_ms {
                maintenance_ops.push(ServiceKvOp::Delete {
                    bucket: BLIND_PUSH_SERVICE_NS,
                    key,
                });
                continue;
            }
            if clamped != tomb.expires_at_wall_ms {
                tomb.expires_at_wall_ms = clamped;
                let updated_pt = Zeroizing::new(tomb.to_canonical_bytes());
                let sealed =
                    local.seal_service_kv_value(BLIND_PUSH_SERVICE_NS, &key, &updated_pt)?;
                maintenance_ops.push(ServiceKvOp::Put {
                    bucket: BLIND_PUSH_SERVICE_NS,
                    key,
                    value: sealed,
                });
            }
            active.push(tomb);
        }
        match next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if !maintenance_ops.is_empty() {
        kv.commit(maintenance_ops).await?;
    }
    Ok(active)
}

/// Loads sealed Push Client state from `ServiceKv` after checking the storage version gate.
pub async fn load_push_client_state(
    local: &LocalNode,
) -> Result<Option<StoredPushClientState>, NodeError> {
    let _ = ensure_push_storage_version(local).await?;
    let Some(pt) = get_sealed_push_kv(local, KEY_CLIENT_STATE).await? else {
        return Ok(None);
    };
    let state = StoredPushClientState::from_canonical_bytes(&pt).map_err(KernelError::from)?;
    Ok(Some(state))
}

/// Persists sealed Push Client state into `ServiceKv` after checking the storage version gate.
pub async fn save_push_client_state(
    local: &LocalNode,
    state: &StoredPushClientState,
) -> Result<(), NodeError> {
    let _ = ensure_push_storage_version(local).await?;
    let pt = Zeroizing::new(state.to_canonical_bytes());
    put_sealed_push_kv(local, KEY_CLIENT_STATE, &pt).await
}
