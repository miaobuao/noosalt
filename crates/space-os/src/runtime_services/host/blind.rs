//! Blind custodian status, whitelist Access Token administration, and cross-device synced
//! dedicated blind custodian routing configuration.
//!
//! Dedicated blind nodes are persisted as a `VersionedJson` v1 document in two places:
//! 1. Authoritative cross-device copy in the account's deterministic `Personal` Space at
//!    `/.spacekernel/dedicated_blind_nodes.json` (`ManagersOnly`).
//! 2. AEAD-sealed local bootstrap cache in device-local KV (`dedicated_blind_nodes_cache_v1`)
//!    so cold boot configures outbound routing immediately before `Personal` Space finishes syncing.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};

use peer_fabric::{
    BlindAccessTokenPair, BlindClientRoutingPolicy, BlindCustodianAccessPolicy,
    BlindDropCustodianMode, DedicatedBlindNodeConfig, DropQuotaPolicy, EndpointId, FabricDataPlane,
    FabricFacade, FabricNodeStatus, MAX_BLIND_TOKEN_LABEL_BYTES, MAX_DEDICATED_NODE_ADDR_BYTES,
    MAX_DEDICATED_NODE_ADDRS, is_non_public_ip,
};
use serde::{Deserialize, Serialize};
use space_fs::{FsBackend, FsError, FsPath, FsWritePolicy};
use tokio::sync::Mutex;

use super::{get_node, get_node_fs, parse_id_hex, run_on_runtime};
use crate::fs::{
    KERNEL_RESERVED_ROOT_DIR, QuarantineReason, SpaceFsBackend, VersionedJson,
    ensure_managers_only_dir,
};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::model::{
    BlindAccessTokenSummary, BlindCustodianModeKind, BlindCustodianStatusInfo,
    DedicatedBlindNodeSummary, DedicatedBlindNodesView, IssuedBlindAccessTokenInfo,
    MAX_BLIND_CACHE_MB,
};
use crate::runtime_services::package::ready_personal_space;
use crate::runtime_services::process::is_loopback_or_private_literal;
use crate::runtime_services::sys_views::SysWatchTopic;

pub const DEDICATED_BLIND_NODES_SPACE_DIR: &str = "/.spacekernel";
pub const DEDICATED_BLIND_NODES_SPACE_PATH: &str = "/.spacekernel/dedicated_blind_nodes.json";
pub const DEDICATED_BLIND_NODES_LOCAL_KV_KEY: &[u8] = b"dedicated_blind_nodes_cache_v1";
pub const MAX_DEDICATED_BLIND_NODES: usize = 16;

const BYTES_PER_MIB: u64 = 1024 * 1024;
const BLIND_TOKEN_ID_BYTES: usize = 16;

// =============================================================================
// Private VersionedJson v1 Wire Schema (never exposed publicly)
// =============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DedicatedBlindNodeEntryWire {
    connection_uri: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DedicatedBlindNodesDocWire {
    nodes: Vec<DedicatedBlindNodeEntryWire>,
}

// =============================================================================
// Public Domain Document (intentionally NO `Serialize` / `Deserialize`)
// =============================================================================

/// Validated, bounded, endpoint-deduplicated set of client dedicated blind custodian nodes.
///
/// Encoded and decoded strictly through [`Self::encode_v1`] and [`Self::decode_v1`] so the
/// monotonic storage version gate can never be bypassed by direct serde deserialization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DedicatedBlindNodesDoc {
    nodes: Vec<DedicatedBlindNodeConfig>,
}

impl DedicatedBlindNodesDoc {
    pub fn nodes(&self) -> &[DedicatedBlindNodeConfig] {
        &self.nodes
    }

    pub fn into_nodes(self) -> Vec<DedicatedBlindNodeConfig> {
        self.nodes
    }

    pub fn from_nodes(nodes: Vec<DedicatedBlindNodeConfig>) -> Result<Self, ClientError> {
        let mut doc = Self::default();
        for node in nodes {
            doc.upsert(node)?;
        }
        Ok(doc)
    }

    pub fn upsert(&mut self, config: DedicatedBlindNodeConfig) -> Result<(), ClientError> {
        if let Some(existing) = self
            .nodes
            .iter_mut()
            .find(|entry| entry.endpoint == config.endpoint)
        {
            *existing = config;
            return Ok(());
        }
        if self.nodes.len() >= MAX_DEDICATED_BLIND_NODES {
            return Err(ClientError::invalid_input(format!(
                "maximum of {MAX_DEDICATED_BLIND_NODES} dedicated blind nodes reached"
            )));
        }
        self.nodes.push(config);
        Ok(())
    }

    pub fn remove_by_endpoint(&mut self, endpoint: EndpointId) -> bool {
        let prev_len = self.nodes.len();
        self.nodes.retain(|entry| entry.endpoint != endpoint);
        self.nodes.len() != prev_len
    }

    pub fn encode_v1(&self) -> Result<Vec<u8>, ClientError> {
        let wire = DedicatedBlindNodesDocWire {
            nodes: self
                .nodes
                .iter()
                .map(|node| DedicatedBlindNodeEntryWire {
                    connection_uri: node.to_connection_uri(),
                })
                .collect(),
        };
        VersionedJson::encode_v1(&wire)
            .map_err(|e| ClientError::internal(format!("encode dedicated blind nodes: {e}")))
    }

    pub fn decode_v1(bytes: &[u8]) -> Result<Self, ClientError> {
        let wire: DedicatedBlindNodesDocWire =
            match VersionedJson::decode_v1(bytes, "decode dedicated blind nodes") {
                Ok(doc) => doc,
                Err(e @ FsError::VersionTooNew { .. }) => {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageVersionTooNew,
                        e.to_string(),
                    ));
                }
                Err(other) => {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        other.to_string(),
                    ));
                }
            };
        // Reject unexpected v1 top-level keys (serde flatten on the version envelope swallows
        // unknown keys on the inner wire struct; v2+ documents already returned VersionTooNew above).
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_slice::<serde_json::Value>(bytes)
        {
            for key in map.keys() {
                if !matches!(key.as_str(), "schema_version" | "schemaVersion" | "nodes") {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!("unexpected field '{key}' in dedicated blind nodes v1 document"),
                    ));
                }
            }
        }
        if wire.nodes.len() > MAX_DEDICATED_BLIND_NODES {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!(
                    "dedicated blind nodes list exceeds maximum of {MAX_DEDICATED_BLIND_NODES}"
                ),
            ));
        }
        let mut doc = Self::default();
        for entry in wire.nodes {
            let parsed = DedicatedBlindNodeConfig::from_connection_uri(&entry.connection_uri)
                .map_err(|err| {
                    ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!("invalid dedicated blind node URI in persisted store: {err:?}"),
                    )
                })?;
            doc.upsert(parsed).map_err(|err| {
                ClientError::new(
                    ClientErrorCode::StorageCorrupt,
                    format!("invalid dedicated blind nodes store: {}", err.message),
                )
            })?;
        }
        Ok(doc)
    }
}

// =============================================================================
// Shared Validation & Mapping Helpers
// =============================================================================

pub fn validate_dedicated_blind_uri(uri: &str) -> Result<DedicatedBlindNodeConfig, ClientError> {
    DedicatedBlindNodeConfig::from_connection_uri(uri)
        .map_err(|err| ClientError::invalid_input(format!("invalid blind connection URI: {err:?}")))
}

pub fn validate_blind_token_label(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::invalid_input(
            "blind access token label cannot be empty",
        ));
    }
    if trimmed.len() > MAX_BLIND_TOKEN_LABEL_BYTES {
        return Err(ClientError::invalid_input(format!(
            "blind access token label exceeds {MAX_BLIND_TOKEN_LABEL_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(ClientError::invalid_input(
            "blind access token label cannot contain control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_blind_quota_mb(quota_mb: Option<u64>) -> Result<Option<u64>, ClientError> {
    match quota_mb {
        None => Ok(None),
        Some(mb) if mb > MAX_BLIND_CACHE_MB => Err(ClientError::invalid_input(format!(
            "quota_mb must be at most {MAX_BLIND_CACHE_MB}"
        ))),
        Some(mb) => Ok(Some(mb.saturating_mul(BYTES_PER_MIB))),
    }
}

fn parse_token_id_hex(raw: &str) -> Result<[u8; BLIND_TOKEN_ID_BYTES], ClientError> {
    let trimmed = raw.trim();
    if trimmed.len() != BLIND_TOKEN_ID_BYTES * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ClientError::invalid_input(
            "tokenIdHex must be 16 bytes (32 hex chars)",
        ));
    }
    let decoded = hex::decode(trimmed)
        .map_err(|_| ClientError::invalid_input("tokenIdHex must be valid hex"))?;
    decoded
        .try_into()
        .map_err(|_| ClientError::invalid_input("tokenIdHex must be 16 bytes (32 hex chars)"))
}

fn is_public_relay_url(raw: &str) -> bool {
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, _)) = after_open.split_once(']') else {
            return false;
        };
        h
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        return !is_non_public_ip(ip);
    }
    !is_loopback_or_private_literal(&host_lower)
}

fn sanitize_self_blind_addrs(addrs: &[String]) -> Vec<String> {
    let mut public = Vec::new();
    let mut loopback_only = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_DEDICATED_NODE_ADDR_BYTES
            || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            continue;
        }
        if let Ok(sock) = trimmed.parse::<SocketAddr>() {
            if sock.port() == 0 {
                continue;
            }
            if !is_non_public_ip(sock.ip()) {
                if !public.iter().any(|s| s == trimmed) {
                    public.push(trimmed.to_owned());
                }
            } else if sock.ip().is_loopback() && !loopback_only.iter().any(|s| s == trimmed) {
                loopback_only.push(trimmed.to_owned());
            }
        } else if is_public_relay_url(trimmed) && !public.iter().any(|s| s == trimmed) {
            public.push(trimmed.to_owned());
        }
    }
    let mut chosen = if !public.is_empty() {
        public
    } else {
        loopback_only
    };
    chosen.truncate(MAX_DEDICATED_NODE_ADDRS);
    chosen
}

fn build_self_blind_connection_uri(endpoint: EndpointId, addrs: &[String]) -> String {
    let cfg = DedicatedBlindNodeConfig {
        endpoint,
        addrs: sanitize_self_blind_addrs(addrs),
        token: None,
        label: None,
    };
    cfg.to_connection_uri()
}

fn live_routing_matches_doc(
    current_live: &[DedicatedBlindNodeConfig],
    doc_nodes: &[DedicatedBlindNodeConfig],
    self_ep: EndpointId,
) -> bool {
    let expected: Vec<(EndpointId, Vec<String>, Option<&BlindAccessTokenPair>)> = doc_nodes
        .iter()
        .filter(|n| n.endpoint != self_ep)
        .map(|n| {
            (
                n.endpoint,
                sanitize_self_blind_addrs(&n.addrs),
                n.token.as_ref(),
            )
        })
        .collect();
    if current_live.len() != expected.len() {
        return false;
    }
    current_live
        .iter()
        .zip(expected.iter())
        .all(|(live, (ep, addrs, tok))| {
            live.endpoint == *ep && live.addrs == *addrs && live.token.as_ref() == *tok
        })
}

pub(in crate::runtime_services) fn summarize_dedicated_node_entries(
    nodes: &[DedicatedBlindNodeConfig],
) -> Vec<DedicatedBlindNodeSummary> {
    nodes
        .iter()
        .map(|node| DedicatedBlindNodeSummary {
            endpoint_hex: hex::encode(node.endpoint.as_bytes()),
            addrs: node.addrs.clone(),
            label: node.label.clone(),
            has_token: node.token.is_some(),
            token_id_hex: node.token.as_ref().map(|t| hex::encode(t.token_id)),
        })
        .collect()
}

fn summarize_dedicated_nodes(
    nodes: &[DedicatedBlindNodeConfig],
    dedicated_only: bool,
    auto_blind_file_max_mb: u32,
) -> DedicatedBlindNodesView {
    DedicatedBlindNodesView {
        nodes: summarize_dedicated_node_entries(nodes),
        dedicated_only,
        auto_blind_file_max_mb,
    }
}

pub(in crate::runtime_services) async fn build_blind_custodian_status_from_fabric(
    fabric: &dyn FabricFacade,
    status: &FabricNodeStatus,
) -> Result<BlindCustodianStatusInfo, ClientError> {
    let policy = fabric
        .blind_custodian_policy()
        .await
        .map_err(|e| ClientError::from_fabric("blind custodian policy", &e))?;
    let stats = fabric
        .blind_custodian_stats()
        .await
        .map_err(|e| ClientError::from_fabric("blind custodian stats", &e))?;
    let whitelist_only = stats.access_policy == BlindCustodianAccessPolicy::WhitelistOnly;
    let public_dht_active = status.is_unlocked()
        && stats.mode == BlindDropCustodianMode::Active
        && stats.access_policy == BlindCustodianAccessPolicy::Public;
    let self_connection_uri = build_self_blind_connection_uri(status.endpoint, &status.addrs);
    Ok(BlindCustodianStatusInfo {
        mode: map_custodian_mode(stats.mode),
        whitelist_only,
        public_dht_active,
        message_pool_used_bytes: stats.message_pool_bytes,
        message_pool_cap_bytes: message_quota_cap_bytes(policy.message_quota),
        message_pool_item_count: stats.message_pool_count,
        file_pool_used_bytes: stats.file_chunk_pool_bytes,
        file_pool_cap_bytes: policy.file_chunk_quota.max_total_bytes,
        file_pool_chunk_count: stats.file_chunk_pool_count,
        active_access_token_count: stats.active_access_token_count,
        self_connection_uri,
    })
}

pub(in crate::runtime_services) async fn list_blind_access_token_summaries(
    fabric: &dyn FabricFacade,
) -> Result<Vec<BlindAccessTokenSummary>, ClientError> {
    let tokens = fabric
        .list_blind_access_tokens()
        .await
        .map_err(|e| ClientError::from_fabric("list blind access tokens", &e))?;
    Ok(tokens
        .into_iter()
        .map(|t| BlindAccessTokenSummary {
            token_id_hex: hex::encode(t.token_id),
            label: t.label,
            quota_mb: t.quota_bytes.map(|b| b / BYTES_PER_MIB),
            used_bytes: t.used_bytes,
            revoked: t.revoked,
            created_at_ms: t.created_at_ms,
        })
        .collect())
}

const fn map_custodian_mode(mode: BlindDropCustodianMode) -> BlindCustodianModeKind {
    match mode {
        BlindDropCustodianMode::Off => BlindCustodianModeKind::Off,
        BlindDropCustodianMode::Active => BlindCustodianModeKind::Active,
        BlindDropCustodianMode::Draining => BlindCustodianModeKind::Draining,
    }
}

const fn message_quota_cap_bytes(quota: DropQuotaPolicy) -> u64 {
    match quota {
        DropQuotaPolicy::BlindLru {
            max_total_bytes, ..
        }
        | DropQuotaPolicy::StrictExplicit {
            max_total_bytes, ..
        } => max_total_bytes,
    }
}

// =============================================================================
// Per-Store Serialization & Persistence Helpers
// =============================================================================

fn blind_nodes_lock_for(fabric: &dyn FabricDataPlane) -> Arc<Mutex<()>> {
    type LockMap = BTreeMap<[u8; 32], Weak<Mutex<()>>>;
    static LOCKS: OnceLock<StdMutex<LockMap>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| StdMutex::new(BTreeMap::new()));
    let key = fabric.store_id();
    let mut guard = table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&created));
    created
}

enum PersonalSpaceDocRead {
    NotReady,
    Missing,
    PendingSync,
    Present(DedicatedBlindNodesDoc),
}

async fn read_local_cache(
    fabric: &dyn FabricDataPlane,
) -> Result<Option<(DedicatedBlindNodesDoc, Vec<u8>)>, ClientError> {
    let raw = fabric
        .local_kv_get(DEDICATED_BLIND_NODES_LOCAL_KV_KEY)
        .await
        .map_err(|e| ClientError::from_fabric("load dedicated blind nodes cache", &e))?;
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let doc = DedicatedBlindNodesDoc::decode_v1(&bytes)?;
    Ok(Some((doc, bytes)))
}

async fn write_local_cache_bytes(
    fabric: &dyn FabricDataPlane,
    bytes: &[u8],
) -> Result<(), ClientError> {
    fabric
        .local_kv_put(DEDICATED_BLIND_NODES_LOCAL_KV_KEY, bytes)
        .await
        .map_err(|e| ClientError::from_fabric("store dedicated blind nodes cache", &e))
}

async fn read_personal_space_doc(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<PersonalSpaceDocRead, ClientError> {
    let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(fabric) as Arc<dyn FabricDataPlane>;
    let Some(personal) = ready_personal_space(&data_plane)
        .await
        .map_err(|e| ClientError::from_fs("locate personal space for dedicated blind nodes", &e))?
    else {
        return Ok(PersonalSpaceDocRead::NotReady);
    };
    let backend = SpaceFsBackend::for_space_kernel_reserved(data_plane, personal);
    let path = FsPath::parse(DEDICATED_BLIND_NODES_SPACE_PATH)
        .map_err(|e| ClientError::from_fs("parse dedicated blind nodes path", &e))?;
    match backend.read(&path).await {
        Ok(bytes) => Ok(PersonalSpaceDocRead::Present(
            DedicatedBlindNodesDoc::decode_v1(&bytes)?,
        )),
        Err(FsError::NotFound) => {
            if is_doc_pending_genesis_sync(&backend).await {
                Ok(PersonalSpaceDocRead::PendingSync)
            } else {
                Ok(PersonalSpaceDocRead::Missing)
            }
        }
        Err(FsError::MissingObject) => Ok(PersonalSpaceDocRead::PendingSync),
        Err(e @ FsError::VersionTooNew { .. }) => Err(ClientError::new(
            ClientErrorCode::StorageVersionTooNew,
            e.to_string(),
        )),
        Err(other) => Err(ClientError::from_fs(
            "read dedicated blind nodes from personal space",
            &other,
        )),
    }
}

async fn is_doc_pending_genesis_sync(backend: &SpaceFsBackend) -> bool {
    if let Ok(root_q) = backend.list_quarantined_entries(&FsPath::root()).await
        && root_q.iter().any(|entry| {
            entry.name.eq_ignore_ascii_case(KERNEL_RESERVED_ROOT_DIR)
                && entry.reason == QuarantineReason::MissingGenesis
        })
    {
        return true;
    }
    if let Ok(dir_path) = FsPath::parse(DEDICATED_BLIND_NODES_SPACE_DIR)
        && let Ok(dir_q) = backend.list_quarantined_entries(&dir_path).await
        && dir_q.iter().any(|entry| {
            entry.name == "dedicated_blind_nodes.json"
                && entry.reason == QuarantineReason::MissingGenesis
        })
    {
        return true;
    }
    false
}

async fn write_personal_space_doc_if_ready(
    fabric: &Arc<dyn FabricFacade>,
    bytes: &[u8],
) -> Result<bool, ClientError> {
    let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(fabric) as Arc<dyn FabricDataPlane>;
    let Some(personal) = ready_personal_space(&data_plane)
        .await
        .map_err(|e| ClientError::from_fs("locate personal space for dedicated blind nodes", &e))?
    else {
        return Ok(false);
    };
    let backend = SpaceFsBackend::for_space_kernel_reserved(data_plane, personal);
    let dir_path = FsPath::parse(DEDICATED_BLIND_NODES_SPACE_DIR)
        .map_err(|e| ClientError::from_fs("parse dedicated blind nodes dir", &e))?;
    let file_path = FsPath::parse(DEDICATED_BLIND_NODES_SPACE_PATH)
        .map_err(|e| ClientError::from_fs("parse dedicated blind nodes path", &e))?;
    ensure_managers_only_dir(&backend, &dir_path)
        .await
        .map_err(|e| ClientError::from_fs("create dedicated blind nodes directory", &e))?;
    let _ = backend
        .write_with_policy(&file_path, bytes, FsWritePolicy::ManagersOnly)
        .await
        .map_err(|e| ClientError::from_fs("write dedicated blind nodes to personal space", &e))?;
    Ok(true)
}

/// Loads the best available dedicated blind nodes view for read-only listing/hydration.
/// Falls back to the encrypted local bootstrap cache when `Personal` Space is not yet ready,
/// absent, or still pending initial object sync.
async fn load_authoritative_doc_for_read_locked(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(DedicatedBlindNodesDoc, Option<Vec<u8>>, bool), ClientError> {
    let cached = read_local_cache(fabric.as_ref()).await?;
    match read_personal_space_doc(fabric).await? {
        PersonalSpaceDocRead::Present(space_doc) => {
            let cached_bytes = cached.map(|(_, bytes)| bytes);
            Ok((space_doc, cached_bytes, true))
        }
        PersonalSpaceDocRead::NotReady
        | PersonalSpaceDocRead::Missing
        | PersonalSpaceDocRead::PendingSync => match cached {
            Some((doc, bytes)) => Ok((doc, Some(bytes), false)),
            None => Ok((DedicatedBlindNodesDoc::default(), None, false)),
        },
    }
}

/// Loads the authoritative dedicated blind nodes document for mutations (add/remove).
/// Fails closed with `MissingObject` whenever the remote `Personal` Space document is
/// `PendingSync`, preventing a stale device from overwriting an unread (or newer-schema) doc.
async fn load_authoritative_doc_for_mutation_locked(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<DedicatedBlindNodesDoc, ClientError> {
    match read_personal_space_doc(fabric).await? {
        PersonalSpaceDocRead::Present(space_doc) => Ok(space_doc),
        PersonalSpaceDocRead::PendingSync => Err(ClientError::from_fs(
            "dedicated blind nodes pending sync",
            &FsError::MissingObject,
        )),
        PersonalSpaceDocRead::NotReady | PersonalSpaceDocRead::Missing => {
            Ok(read_local_cache(fabric.as_ref())
                .await?
                .map(|(doc, _)| doc)
                .unwrap_or_default())
        }
    }
}

// =============================================================================
// Lifecycle & Cross-Device Reconciliation
// =============================================================================

/// Hydrates client dedicated blind nodes on node open, unlock, identity creation, or recovery.
///
/// 1. Loads the encrypted local bootstrap cache immediately and applies
///    `BlindClientRoutingPolicy` to `fabric` so cold start has dedicated routing available
///    before `Personal` Space finishes syncing.
/// 2. Inspects `Personal` Space (`/.spacekernel/dedicated_blind_nodes.json`) if materialized;
///    when present and different from the local cache, applies it and refreshes the local cache.
///
/// Propagates `StorageVersionTooNew` and `StorageCorrupt` errors without overwriting persisted data.
pub(crate) async fn hydrate_dedicated_blind_nodes_on_ready(
    fabric: &Arc<dyn FabricFacade>,
    routing_override: Option<(bool, u32)>,
) -> Result<(), ClientError> {
    let current_policy = fabric
        .blind_client_routing_policy()
        .await
        .map_err(|e| ClientError::from_fabric("read blind client routing policy", &e))?;
    let (dedicated_only, auto_blind_file_max_mb) = routing_override.unwrap_or((
        current_policy.dedicated_only,
        current_policy.auto_blind_file_max_mb,
    ));

    if fabric.local_user().await.is_err() {
        if routing_override.is_some()
            && (current_policy.dedicated_only != dedicated_only
                || current_policy.auto_blind_file_max_mb != auto_blind_file_max_mb)
        {
            fabric
                .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                    dedicated_nodes: current_policy.dedicated_nodes,
                    dedicated_only,
                    auto_blind_file_max_mb,
                })
                .await
                .map_err(|e| ClientError::from_fabric("apply blind client routing policy", &e))?;
        }
        return Ok(());
    }

    let lock = blind_nodes_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    // Step 1: Load encrypted local bootstrap cache immediately (propagating VersionTooNew/Corrupt).
    let cached = read_local_cache(fabric.as_ref()).await?;
    let cached_nodes = cached
        .as_ref()
        .map(|(doc, _)| doc.nodes().to_vec())
        .unwrap_or_default();
    fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: cached_nodes,
            dedicated_only,
            auto_blind_file_max_mb,
        })
        .await
        .map_err(|e| ClientError::from_fabric("apply cached blind client routing policy", &e))?;

    // Step 2: Reconcile against authoritative Personal Space doc if materialized & present.
    if let PersonalSpaceDocRead::Present(space_doc) = read_personal_space_doc(fabric).await? {
        let space_bytes = space_doc.encode_v1()?;
        let cache_differs =
            cached.as_ref().map(|(_, b)| b.as_slice()) != Some(space_bytes.as_slice());
        let nodes_differ = cached.as_ref().map(|(d, _)| d) != Some(&space_doc);
        if cache_differs {
            write_local_cache_bytes(fabric.as_ref(), &space_bytes).await?;
        }
        if nodes_differ {
            fabric
                .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                    dedicated_nodes: space_doc.into_nodes(),
                    dedicated_only,
                    auto_blind_file_max_mb,
                })
                .await
                .map_err(|e| {
                    ClientError::from_fabric("apply synced blind client routing policy", &e)
                })?;
        }
    }
    Ok(())
}

/// Reloads `/.spacekernel/dedicated_blind_nodes.json` from `Personal` Space after incoming
/// `RecordAccepted` or `DomainControlUpdated` events on the personal domain, refreshing the
/// encrypted local bootstrap cache and live `FabricFacade` routing policy whenever changed.
pub(crate) async fn sync_dedicated_blind_nodes_from_personal_space(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<bool, ClientError> {
    if fabric.local_user().await.is_err() {
        return Ok(false);
    }
    let lock = blind_nodes_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    let PersonalSpaceDocRead::Present(space_doc) = read_personal_space_doc(fabric).await? else {
        return Ok(false);
    };
    let cached = read_local_cache(fabric.as_ref()).await?;
    let current_policy = fabric
        .blind_client_routing_policy()
        .await
        .map_err(|e| ClientError::from_fabric("read blind client routing policy", &e))?;
    let self_ep = fabric
        .status()
        .await
        .map_err(|e| ClientError::from_fabric("read node status for blind routing sync", &e))?
        .endpoint;

    let space_bytes = space_doc.encode_v1()?;
    let cache_differs = cached.as_ref().map(|(_, b)| b.as_slice()) != Some(space_bytes.as_slice());
    let routing_differs = cache_differs
        || !live_routing_matches_doc(&current_policy.dedicated_nodes, space_doc.nodes(), self_ep);

    if cache_differs {
        write_local_cache_bytes(fabric.as_ref(), &space_bytes).await?;
    }
    if routing_differs {
        fabric
            .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                dedicated_nodes: space_doc.into_nodes(),
                dedicated_only: current_policy.dedicated_only,
                auto_blind_file_max_mb: current_policy.auto_blind_file_max_mb,
            })
            .await
            .map_err(|e| {
                ClientError::from_fabric("apply synced blind client routing policy", &e)
            })?;
    }
    Ok(cache_differs || routing_differs)
}

/// Flushes pre-existing local dedicated blind nodes into a freshly committed `Personal` Space
/// if `Personal` Space does not already carry `/.spacekernel/dedicated_blind_nodes.json`.
pub(crate) async fn flush_local_dedicated_nodes_to_personal_space_if_missing(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(), ClientError> {
    if fabric.local_user().await.is_err() {
        return Ok(());
    }
    let lock = blind_nodes_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    if !matches!(
        read_personal_space_doc(fabric).await?,
        PersonalSpaceDocRead::Missing
    ) {
        return Ok(());
    }
    if let Some((doc, bytes)) = read_local_cache(fabric.as_ref()).await?
        && !doc.nodes().is_empty()
    {
        let _ = write_personal_space_doc_if_ready(fabric, &bytes).await?;
    }
    Ok(())
}

// =============================================================================
// Trusted Host Admin Operations
// =============================================================================

pub async fn blind_custodian_status(node_id: u64) -> Result<BlindCustodianStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("blind custodian node status", &e))?;
        build_blind_custodian_status_from_fabric(fabric.as_ref(), &status).await
    })
    .await
}

pub async fn blind_create_access_token(
    node_id: u64,
    label: String,
    quota_mb: Option<u64>,
) -> Result<IssuedBlindAccessTokenInfo, ClientError> {
    let valid_label = validate_blind_token_label(&label)?;
    let quota_bytes = validate_blind_quota_mb(quota_mb)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let issued = fabric
            .create_blind_access_token(valid_label, quota_bytes)
            .await
            .map_err(|e| ClientError::from_fabric("create blind access token", &e))?;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
        Ok(IssuedBlindAccessTokenInfo {
            token_id_hex: hex::encode(issued.info.token_id),
            label: issued.info.label,
            quota_mb: issued.info.quota_bytes.map(|b| b / BYTES_PER_MIB),
            connection_uri: issued.connection_uri,
            created_at_ms: issued.info.created_at_ms,
        })
    })
    .await
}

pub async fn blind_list_access_tokens(
    node_id: u64,
) -> Result<Vec<BlindAccessTokenSummary>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        list_blind_access_token_summaries(fabric.as_ref()).await
    })
    .await
}

pub async fn blind_revoke_access_token(
    node_id: u64,
    token_id_hex: String,
) -> Result<bool, ClientError> {
    let token_id = parse_token_id_hex(&token_id_hex)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let revoked = fabric
            .revoke_blind_access_token(token_id)
            .await
            .map_err(|e| ClientError::from_fabric("revoke blind access token", &e))?;
        if revoked && let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
        Ok(revoked)
    })
    .await
}

pub async fn blind_update_access_token_quota(
    node_id: u64,
    token_id_hex: String,
    quota_mb: Option<u64>,
) -> Result<bool, ClientError> {
    let token_id = parse_token_id_hex(&token_id_hex)?;
    let quota_bytes = validate_blind_quota_mb(quota_mb)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let updated = fabric
            .update_blind_access_token_quota(token_id, quota_bytes)
            .await
            .map_err(|e| ClientError::from_fabric("update blind access token quota", &e))?;
        if updated && let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
        Ok(updated)
    })
    .await
}

pub async fn blind_list_dedicated_nodes(
    node_id: u64,
) -> Result<DedicatedBlindNodesView, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let current_policy = fabric
            .blind_client_routing_policy()
            .await
            .map_err(|e| ClientError::from_fabric("read blind client routing policy", &e))?;
        if fabric.local_user().await.is_err() {
            return Ok(summarize_dedicated_nodes(
                &current_policy.dedicated_nodes,
                current_policy.dedicated_only,
                current_policy.auto_blind_file_max_mb,
            ));
        }

        let lock = blind_nodes_lock_for(fabric.as_ref());
        let _guard = lock.lock().await;
        let (doc, cached_bytes, from_space) =
            load_authoritative_doc_for_read_locked(&fabric).await?;
        if from_space {
            let encoded = doc.encode_v1()?;
            let cache_differs = cached_bytes.as_deref() != Some(encoded.as_slice());
            if cache_differs {
                write_local_cache_bytes(fabric.as_ref(), &encoded).await?;
            }
            let self_ep = fabric
                .status()
                .await
                .map_err(|e| ClientError::from_fabric("read node status", &e))?
                .endpoint;
            if cache_differs
                || !live_routing_matches_doc(&current_policy.dedicated_nodes, doc.nodes(), self_ep)
            {
                fabric
                    .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                        dedicated_nodes: doc.nodes().to_vec(),
                        dedicated_only: current_policy.dedicated_only,
                        auto_blind_file_max_mb: current_policy.auto_blind_file_max_mb,
                    })
                    .await
                    .map_err(|e| {
                        ClientError::from_fabric("apply blind client routing policy", &e)
                    })?;
                if let Ok((_, pm)) = get_node_fs(node_id) {
                    pm.notify_sys_topic(SysWatchTopic::Node);
                }
            }
        }
        Ok(summarize_dedicated_nodes(
            doc.nodes(),
            current_policy.dedicated_only,
            current_policy.auto_blind_file_max_mb,
        ))
    })
    .await
}

pub async fn blind_add_dedicated_node(
    node_id: u64,
    connection_uri: String,
) -> Result<DedicatedBlindNodesView, ClientError> {
    let config = validate_dedicated_blind_uri(&connection_uri)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("add dedicated blind node", &e))?;
        let lock = blind_nodes_lock_for(fabric.as_ref());
        let _guard = lock.lock().await;

        let mut doc = load_authoritative_doc_for_mutation_locked(&fabric).await?;
        doc.upsert(config)?;
        let encoded = doc.encode_v1()?;
        let _ = write_personal_space_doc_if_ready(&fabric, &encoded).await?;
        write_local_cache_bytes(fabric.as_ref(), &encoded).await?;

        let current_policy = fabric
            .blind_client_routing_policy()
            .await
            .map_err(|e| ClientError::from_fabric("read blind client routing policy", &e))?;
        fabric
            .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                dedicated_nodes: doc.nodes().to_vec(),
                dedicated_only: current_policy.dedicated_only,
                auto_blind_file_max_mb: current_policy.auto_blind_file_max_mb,
            })
            .await
            .map_err(|e| ClientError::from_fabric("apply blind client routing policy", &e))?;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }

        Ok(summarize_dedicated_nodes(
            doc.nodes(),
            current_policy.dedicated_only,
            current_policy.auto_blind_file_max_mb,
        ))
    })
    .await
}

pub async fn blind_remove_dedicated_node(
    node_id: u64,
    endpoint_hex: String,
) -> Result<DedicatedBlindNodesView, ClientError> {
    let endpoint = parse_id_hex(&endpoint_hex, "endpoint", EndpointId::from_hex)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("remove dedicated blind node", &e))?;
        let lock = blind_nodes_lock_for(fabric.as_ref());
        let _guard = lock.lock().await;

        let mut doc = load_authoritative_doc_for_mutation_locked(&fabric).await?;
        let changed = doc.remove_by_endpoint(endpoint);
        let current_policy = fabric
            .blind_client_routing_policy()
            .await
            .map_err(|e| ClientError::from_fabric("read blind client routing policy", &e))?;
        if changed {
            let encoded = doc.encode_v1()?;
            let _ = write_personal_space_doc_if_ready(&fabric, &encoded).await?;
            write_local_cache_bytes(fabric.as_ref(), &encoded).await?;
            fabric
                .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                    dedicated_nodes: doc.nodes().to_vec(),
                    dedicated_only: current_policy.dedicated_only,
                    auto_blind_file_max_mb: current_policy.auto_blind_file_max_mb,
                })
                .await
                .map_err(|e| ClientError::from_fabric("apply blind client routing policy", &e))?;
            if let Ok((_, pm)) = get_node_fs(node_id) {
                pm.notify_sys_topic(SysWatchTopic::Node);
            }
        }

        Ok(summarize_dedicated_nodes(
            doc.nodes(),
            current_policy.dedicated_only,
            current_policy.auto_blind_file_max_mb,
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn public_relay_url_rejects_local_internal_and_private_hosts() {
        assert!(is_public_relay_url("https://relay.example.org/"));
        assert!(is_public_relay_url("https://relay.example.org:8443/path"));
        assert!(is_public_relay_url("https://203.0.114.10:443/"));
        assert!(!is_public_relay_url("https://nas.local/"));
        assert!(!is_public_relay_url("https://nas.local.:8443/"));
        assert!(!is_public_relay_url("https://relay.internal/"));
        assert!(!is_public_relay_url("https://corp.svc.internal:443/"));
        assert!(!is_public_relay_url("https://localhost:8443/"));
        assert!(!is_public_relay_url("https://sub.localhost/"));
        assert!(!is_public_relay_url("https://192.168.1.5:8443/"));
        assert!(!is_public_relay_url("https://10.0.0.1/"));
        assert!(!is_public_relay_url("https://[::1]:8443/"));
        assert!(!is_public_relay_url("https://user@relay.example.org/"));

        let sanitized = sanitize_self_blind_addrs(&[
            "https://nas.local/".to_owned(),
            "https://relay.internal/".to_owned(),
            "192.168.1.10:4433".to_owned(),
            "https://relay.example.org/".to_owned(),
            "203.0.114.55:4433".to_owned(),
        ]);
        assert_eq!(
            sanitized,
            vec![
                "https://relay.example.org/".to_owned(),
                "203.0.114.55:4433".to_owned(),
            ]
        );
    }

    #[test]
    fn live_routing_comparison_detects_addr_and_token_changes_for_same_endpoint() {
        let self_ep = EndpointId::from_bytes([0x01; 32]);
        let ep_a = EndpointId::from_bytes([0xA1; 32]);
        let tok_v1 = BlindAccessTokenPair {
            token_id: [0x11; 16],
            token_secret: Zeroizing::new([0x22; 32]),
        };
        let tok_v2 = BlindAccessTokenPair {
            token_id: [0x11; 16],
            token_secret: Zeroizing::new([0x33; 32]),
        };

        let live = vec![DedicatedBlindNodeConfig {
            endpoint: ep_a,
            addrs: vec!["203.0.114.10:4433".to_owned()],
            token: Some(tok_v1.clone()),
            label: Some("NAS".to_owned()),
        }];
        // Identical endpoint + sanitized addrs + token matches even if self endpoint is present in doc.
        let doc_same = vec![
            DedicatedBlindNodeConfig {
                endpoint: self_ep,
                addrs: vec!["203.0.114.99:4433".to_owned()],
                token: None,
                label: None,
            },
            DedicatedBlindNodeConfig {
                endpoint: ep_a,
                addrs: vec![
                    "192.168.1.5:4433".to_owned(),
                    "203.0.114.10:4433".to_owned(),
                ],
                token: Some(tok_v1.clone()),
                label: Some("NAS renamed".to_owned()),
            },
        ];
        assert!(live_routing_matches_doc(&live, &doc_same, self_ep));

        // Address change on same endpoint MUST trigger live re-application.
        let doc_new_addr = vec![DedicatedBlindNodeConfig {
            endpoint: ep_a,
            addrs: vec!["203.0.114.11:4433".to_owned()],
            token: Some(tok_v1),
            label: Some("NAS".to_owned()),
        }];
        assert!(!live_routing_matches_doc(&live, &doc_new_addr, self_ep));

        // Token secret rotation on same endpoint MUST trigger live re-application.
        let doc_new_tok = vec![DedicatedBlindNodeConfig {
            endpoint: ep_a,
            addrs: vec!["203.0.114.10:4433".to_owned()],
            token: Some(tok_v2),
            label: Some("NAS".to_owned()),
        }];
        assert!(!live_routing_matches_doc(&live, &doc_new_tok, self_ep));
    }
}
