//! Unified device-local capability & durable handle grant store (`GrantStore`).
//!
//! All runtime capability overrides, per-mount `SpaceBinding` policies, explicit HTTP endpoint
//! approvals, and durable `/open/<handle>` file/directory grants converge into a single
//! `VersionedJson` v1 ledger on `/local` (`/grants/v1.json`) keyed by authoritative
//! [`UnitSubject`] = `(Actor, PackageRef, UnitId)`.
//!
//! Public domain structs intentionally omit `serde::Deserialize` so callers can never
//! bypass the linear storage version gate (`VersionedJson::decode_v1`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, ObjectId, SpaceId, UserId};
use serde::{Deserialize, Serialize};
use space_fs::{FsError, FsPath, FsSegment};
use tokio::sync::Mutex;

use super::kernel_services::{DomainHex, ObjectHex, SpaceHex, UserHex};
use super::manifest::{
    AppManifest, FsGrant, FsMountMode, GrantedCapability, PackageRef, SpaceMountGrant, UnitSubject,
    validate_capability_invariants,
};
use crate::fs::LocalFsBackend;

pub const GRANT_STORE_PATH: &str = "/grants/v1.json";
const MAX_PENDING_APPROVALS: usize = 128;
const MAX_DISPLAY_NAME_BYTES: usize = 255;

/// Scheme for an explicit runtime HTTP endpoint grant (loopback, private, non-HTTPS, or extra host).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpEndpointScheme {
    Http,
    Https,
}

impl HttpEndpointScheme {
    pub fn parse(raw: &str) -> Result<Self, FsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            _ => Err(FsError::InvalidInput(format!(
                "unsupported http scheme '{raw}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Scheme-bound explicit runtime HTTP endpoint grant (`scheme://host:port`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HttpEndpointGrant {
    pub scheme: HttpEndpointScheme,
    pub host: String,
    pub port: NonZeroU16,
}

impl HttpEndpointGrant {
    pub fn new(
        scheme: HttpEndpointScheme,
        raw_host: &str,
        port: NonZeroU16,
    ) -> Result<Self, FsError> {
        let host = normalize_endpoint_host(raw_host)?;
        Ok(Self { scheme, host, port })
    }

    pub fn canonical_key(&self) -> String {
        format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}

pub fn normalize_endpoint_host(raw: &str) -> Result<String, FsError> {
    let mut host = raw.trim().to_ascii_lowercase();
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = host[1..host.len() - 1].to_owned();
    }
    while host.ends_with('.') {
        host.pop();
    }
    if host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(FsError::InvalidInput(format!(
            "invalid http endpoint host '{raw}'"
        )));
    }
    Ok(host)
}

/// Resource kind of a durable `/open/<handle>` grant.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandleResourceKind {
    File,
    Directory,
}

impl HandleResourceKind {
    pub fn parse(raw: &str) -> Result<Self, FsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file" => Ok(Self::File),
            "directory" | "dir" => Ok(Self::Directory),
            _ => Err(FsError::InvalidInput(format!(
                "invalid handle resource kind '{raw}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }
}

/// Immutable Space FS object reference backing a durable `/open/<handle>`.
/// Survives renames, moves, and cold restarts; fails closed if deleted or ACL-revoked.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResourceRef {
    pub space: SpaceId,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub kind: HandleResourceKind,
}

/// Durable or session-scoped `/open/<handle>` grant metadata stored in [`GrantStore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandleGrant {
    pub handle_id: String,
    pub resource: ResourceRef,
    pub mode: FsMountMode,
    pub display_name: String,
}

impl HandleGrant {
    /// Mount root in the process namespace (`/open/<handle_id>`).
    pub fn mount_root(&self) -> String {
        format!("/open/{}", self.handle_id)
    }

    /// Canonical accessible path inside the process namespace:
    /// - Directory: `/open/<handle_id>`
    /// - File: `/open/<handle_id>/<sanitized_file_name>`
    pub fn accessible_path(&self) -> String {
        match self.resource.kind {
            HandleResourceKind::Directory => self.mount_root(),
            HandleResourceKind::File => format!("/open/{}/{}", self.handle_id, self.display_name),
        }
    }
}

/// Target of a permission query, request, or host mutation.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GrantTarget {
    Capability(GrantedCapability),
    HttpEndpoint(HttpEndpointGrant),
    Handle(String),
}

/// Lifetime of a granted permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantPersistence {
    /// In-memory only; automatically cleared on `pid` exit or account lock.
    Session { pid: u64 },
    /// Persisted in `/local/grants/v1.json`.
    Persistent,
}

/// Unified three-state permission machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantState {
    Granted { persistence: GrantPersistence },
    Prompt,
    Denied,
}

impl GrantState {
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted { .. })
    }

    pub const fn state_str(self) -> &'static str {
        match self {
            Self::Granted { .. } => "granted",
            Self::Prompt => "prompt",
            Self::Denied => "denied",
        }
    }

    pub const fn persistence_str(self) -> Option<&'static str> {
        match self {
            Self::Granted {
                persistence: GrantPersistence::Session { .. },
            } => Some("session"),
            Self::Granted {
                persistence: GrantPersistence::Persistent,
            } => Some("persistent"),
            Self::Prompt | Self::Denied => None,
        }
    }
}

/// User-controlled Space binding for a granted `fs:mount` capability.
///
/// Decouples *which* Space volumes a unit can mount from the path/mode declared in its manifest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SpaceBinding {
    #[default]
    All,
    Selected(BTreeSet<SpaceId>),
}

impl SpaceBinding {
    pub fn allows(&self, space: SpaceId) -> bool {
        match self {
            Self::All => true,
            Self::Selected(set) => set.contains(&space),
        }
    }

    pub fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    pub fn selected_space_hexes(&self) -> Vec<String> {
        match self {
            Self::All => Vec::new(),
            Self::Selected(set) => set.iter().map(|s| hex::encode(s.as_bytes())).collect(),
        }
    }

    pub fn from_parts(all: bool, space_hexes: &[String]) -> Result<Self, FsError> {
        if all {
            return Ok(Self::All);
        }
        let mut set = BTreeSet::new();
        for raw in space_hexes {
            let sp = SpaceId::from_hex(raw.trim())
                .map_err(|_| FsError::InvalidInput(format!("invalid space hex '{raw}'")))?;
            set.insert(sp);
        }
        Ok(Self::Selected(set))
    }

    pub fn selected_single(space: SpaceId) -> Self {
        let mut set = BTreeSet::new();
        set.insert(space);
        Self::Selected(set)
    }
}

/// Canonical string-keyed subject identity used inside the grant table.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SubjectKey {
    pub actor_hex: String,
    pub package_ref_key: String,
    pub unit_id: String,
}

impl SubjectKey {
    pub fn from_unit_subject(subject: &UnitSubject) -> Self {
        Self {
            actor_hex: hex::encode(subject.actor.as_bytes()),
            package_ref_key: subject.package_ref.canonical_key(),
            unit_id: subject.unit_id.clone(),
        }
    }

    pub fn from_raw(actor: UserId, package_ref_key: &str, unit_id: &str) -> Result<Self, FsError> {
        let pkg = package_ref_key.trim();
        let unit = unit_id.trim();
        if pkg.is_empty() || unit.is_empty() {
            return Err(FsError::InvalidInput(
                "package_ref_key and unit_id must be non-empty".into(),
            ));
        }
        Ok(Self {
            actor_hex: hex::encode(actor.as_bytes()),
            package_ref_key: pkg.to_owned(),
            unit_id: unit.to_owned(),
        })
    }

    pub fn matches_package(&self, actor: UserId, package_ref: &PackageRef) -> bool {
        self.actor_hex == hex::encode(actor.as_bytes())
            && self.package_ref_key == package_ref.canonical_key()
    }
}

/// Full snapshot of grants held for a single [`SubjectKey`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubjectGrantSnapshot {
    pub capabilities: BTreeMap<GrantedCapability, GrantState>,
    pub space_bindings: BTreeMap<SpaceMountGrant, SpaceBinding>,
    pub http_endpoints: BTreeMap<HttpEndpointGrant, GrantState>,
    pub handles: BTreeMap<String, (HandleGrant, GrantState)>,
}

/// Action kind protected by a kernel-issued single-use [`PendingHostApproval`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PendingApprovalKind {
    Capability(GrantedCapability),
    HttpEndpoint(HttpEndpointGrant),
    HandleRegrant {
        handle_id: String,
    },
    KernelWrite {
        contract: String,
        operation: String,
        params_digest: [u8; 32],
    },
}

/// Single-use kernel approval ticket binding a host confirmation modal to `(pid, subject, kind)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingHostApproval {
    pub approval_id: String,
    pub pid: u64,
    pub subject: SubjectKey,
    pub kind: PendingApprovalKind,
}

/// Result returned when an app calls `permissions.query`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionQueryResult {
    pub state: GrantState,
    pub handle: Option<HandleGrant>,
}

/// Result of preparing a `permissions.request` in the kernel before the host presents the Unified Grant Sheet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PermissionRequestDecision {
    AlreadyGranted {
        persistence: GrantPersistence,
        handle: Option<HandleGrant>,
    },
    DeniedSilent {
        reason: String,
    },
    NeedsHostPrompt {
        approval: PendingHostApproval,
        handle: Option<HandleGrant>,
    },
}

/// Host confirmation verdict delivered back to the kernel for a pending approval or settings toggle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostGrantDecision {
    GrantSession,
    GrantPersistent,
    Prompt,
    Deny,
}

/// Sanitize a file or directory display name for `/open/<handle>/<name>` and UI display.
pub fn sanitize_handle_display_name(raw: &str, kind: HandleResourceKind) -> String {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\'))
        .take(MAX_DISPLAY_NAME_BYTES)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || FsSegment::parse(trimmed).is_err()
    {
        match kind {
            HandleResourceKind::File => "file".to_owned(),
            HandleResourceKind::Directory => "folder".to_owned(),
        }
    } else {
        trimmed.to_owned()
    }
}

/// Validate a handle identifier segment (`/open/<handle_id>`).
pub fn validate_handle_id(raw: &str) -> Result<String, FsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(FsError::InvalidInput(format!("invalid handle id '{raw}'")));
    }
    let _ = FsSegment::parse(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Deterministically derives a stable durable handle ID for `(subject, resource)` so re-picking the
/// same Space file or directory upgrades/reuses the existing `/open/<handle_id>` cleanly.
pub fn derive_space_handle_id(subject: &SubjectKey, resource: &ResourceRef) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel/handle-id/v1\0");
    hasher.update(subject.actor_hex.as_bytes());
    hasher.update(b"\0");
    hasher.update(subject.package_ref_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(subject.unit_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(resource.space.as_bytes());
    hasher.update(resource.domain.as_bytes());
    hasher.update(resource.object.as_bytes());
    hasher.update(resource.kind.as_str().as_bytes());
    let digest = hasher.finalize();
    format!("h_{}", hex::encode(&digest.as_bytes()[..8]))
}

// =============================================================================
// Private VersionedJson v1 Wire Schema (never exposed publicly)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PersistedStateWire {
    Granted,
    Prompt,
    Denied,
}

impl PersistedStateWire {
    fn to_grant_state(self) -> GrantState {
        match self {
            Self::Granted => GrantState::Granted {
                persistence: GrantPersistence::Persistent,
            },
            Self::Prompt => GrantState::Prompt,
            Self::Denied => GrantState::Denied,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum SpaceBindingWire {
    All,
    Selected { spaces: Vec<SpaceHex> },
}

impl SpaceBindingWire {
    fn from_binding(binding: &SpaceBinding) -> Self {
        match binding {
            SpaceBinding::All => Self::All,
            SpaceBinding::Selected(set) => Self::Selected {
                spaces: set.iter().copied().map(SpaceHex).collect(),
            },
        }
    }

    fn into_binding(self) -> SpaceBinding {
        match self {
            Self::All => SpaceBinding::All,
            Self::Selected { spaces } => {
                SpaceBinding::Selected(spaces.into_iter().map(SpaceHex::into_inner).collect())
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapabilityGrantWire {
    capability: String,
    state: PersistedStateWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    space_binding: Option<SpaceBindingWire>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpEndpointGrantWire {
    scheme: HttpEndpointScheme,
    host: String,
    port: NonZeroU16,
    state: PersistedStateWire,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandleGrantWire {
    handle_id: String,
    space_hex: SpaceHex,
    domain_hex: DomainHex,
    object_hex: ObjectHex,
    kind: HandleResourceKind,
    mode: FsMountMode,
    display_name: String,
    state: PersistedStateWire,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SubjectGrantsWire {
    actor_hex: UserHex,
    package_ref_key: String,
    unit_id: String,
    #[serde(default)]
    capabilities: Vec<CapabilityGrantWire>,
    #[serde(default)]
    http_endpoints: Vec<HttpEndpointGrantWire>,
    #[serde(default)]
    handles: Vec<HandleGrantWire>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantStoreDocWire {
    #[serde(default)]
    subjects: Vec<SubjectGrantsWire>,
}

#[derive(Clone, Debug, Default)]
struct PersistedGrantMap {
    subjects: BTreeMap<SubjectKey, SubjectGrantSnapshot>,
}

impl PersistedGrantMap {
    fn from_wire(wire: GrantStoreDocWire) -> Result<Self, FsError> {
        let mut subjects = BTreeMap::new();
        for entry in wire.subjects {
            let actor = entry.actor_hex.into_inner();
            let key = SubjectKey::from_raw(actor, &entry.package_ref_key, &entry.unit_id)?;
            let mut snap = SubjectGrantSnapshot::default();
            for cap_wire in entry.capabilities {
                let cap = GrantedCapability::parse_key(&cap_wire.capability).ok_or_else(|| {
                    FsError::InvalidInput(format!(
                        "corrupt grant store capability '{}'",
                        cap_wire.capability
                    ))
                })?;
                if let Some(binding_wire) = cap_wire.space_binding {
                    let GrantedCapability::Fs(FsGrant::Space(ref mount)) = cap else {
                        return Err(FsError::InvalidInput(format!(
                            "corrupt grant store: non-fs:mount capability '{}' has spaceBinding",
                            cap_wire.capability
                        )));
                    };
                    snap.space_bindings
                        .insert(mount.clone(), binding_wire.into_binding());
                }
                snap.capabilities
                    .insert(cap, cap_wire.state.to_grant_state());
            }
            for ep_wire in entry.http_endpoints {
                let ep = HttpEndpointGrant::new(ep_wire.scheme, &ep_wire.host, ep_wire.port)?;
                snap.http_endpoints
                    .insert(ep, ep_wire.state.to_grant_state());
            }
            for h_wire in entry.handles {
                let handle_id = validate_handle_id(&h_wire.handle_id)?;
                let display_name = sanitize_handle_display_name(&h_wire.display_name, h_wire.kind);
                let grant = HandleGrant {
                    handle_id: handle_id.clone(),
                    resource: ResourceRef {
                        space: h_wire.space_hex.into_inner(),
                        domain: h_wire.domain_hex.into_inner(),
                        object: h_wire.object_hex.into_inner(),
                        kind: h_wire.kind,
                    },
                    mode: h_wire.mode,
                    display_name,
                };
                snap.handles
                    .insert(handle_id, (grant, h_wire.state.to_grant_state()));
            }
            if !snap.capabilities.is_empty()
                || !snap.http_endpoints.is_empty()
                || !snap.handles.is_empty()
            {
                subjects.insert(key, snap);
            }
        }
        Ok(Self { subjects })
    }

    fn to_wire(&self) -> Result<GrantStoreDocWire, FsError> {
        let mut subjects = Vec::new();
        for (key, snap) in &self.subjects {
            if snap.capabilities.is_empty()
                && snap.http_endpoints.is_empty()
                && snap.handles.is_empty()
            {
                continue;
            }
            let actor = UserId::from_hex(&key.actor_hex)
                .map_err(|_| FsError::InvalidInput("invalid subject actor_hex".into()))?;
            let capabilities = snap
                .capabilities
                .iter()
                .filter_map(|(cap, st)| {
                    persisted_state_wire(*st).map(|state| {
                        let space_binding = match cap {
                            GrantedCapability::Fs(FsGrant::Space(mount)) => snap
                                .space_bindings
                                .get(mount)
                                .map(SpaceBindingWire::from_binding),
                            _ => None,
                        };
                        CapabilityGrantWire {
                            capability: cap.to_key(),
                            state,
                            space_binding,
                        }
                    })
                })
                .collect();
            let http_endpoints = snap
                .http_endpoints
                .iter()
                .filter_map(|(ep, st)| {
                    persisted_state_wire(*st).map(|state| HttpEndpointGrantWire {
                        scheme: ep.scheme,
                        host: ep.host.clone(),
                        port: ep.port,
                        state,
                    })
                })
                .collect();
            let handles = snap
                .handles
                .values()
                .filter_map(|(grant, st)| {
                    persisted_state_wire(*st).map(|state| HandleGrantWire {
                        handle_id: grant.handle_id.clone(),
                        space_hex: SpaceHex(grant.resource.space),
                        domain_hex: DomainHex(grant.resource.domain),
                        object_hex: ObjectHex(grant.resource.object),
                        kind: grant.resource.kind,
                        mode: grant.mode,
                        display_name: grant.display_name.clone(),
                        state,
                    })
                })
                .collect();
            subjects.push(SubjectGrantsWire {
                actor_hex: UserHex(actor),
                package_ref_key: key.package_ref_key.clone(),
                unit_id: key.unit_id.clone(),
                capabilities,
                http_endpoints,
                handles,
            });
        }
        Ok(GrantStoreDocWire { subjects })
    }
}

fn persisted_state_wire(state: GrantState) -> Option<PersistedStateWire> {
    match state {
        GrantState::Granted {
            persistence: GrantPersistence::Persistent,
        } => Some(PersistedStateWire::Granted),
        GrantState::Prompt => Some(PersistedStateWire::Prompt),
        GrantState::Denied => Some(PersistedStateWire::Denied),
        GrantState::Granted {
            persistence: GrantPersistence::Session { .. },
        } => None,
    }
}

#[derive(Default)]
struct SessionGrants {
    capabilities: BTreeMap<(u64, SubjectKey, GrantedCapability), GrantState>,
    space_bindings: BTreeMap<(u64, SubjectKey, SpaceMountGrant), SpaceBinding>,
    http_endpoints: BTreeMap<(u64, SubjectKey, HttpEndpointGrant), GrantState>,
    handles: BTreeMap<(u64, SubjectKey, String), (HandleGrant, GrantState)>,
}

/// Single authoritative capability & handle ledger backed by `/local/grants/v1.json`.
pub struct GrantStore {
    local_fs: Arc<LocalFsBackend>,
    io_lock: Mutex<()>,
    session: RwLock<SessionGrants>,
    pending_approvals: RwLock<BTreeMap<String, PendingHostApproval>>,
    next_approval_seq: AtomicU64,
    next_ephemeral_handle_seq: AtomicU64,
}

impl GrantStore {
    pub fn new(local_fs: Arc<LocalFsBackend>) -> Self {
        Self {
            local_fs,
            io_lock: Mutex::new(()),
            session: RwLock::new(SessionGrants::default()),
            pending_approvals: RwLock::new(BTreeMap::new()),
            next_approval_seq: AtomicU64::new(1),
            next_ephemeral_handle_seq: AtomicU64::new(1),
        }
    }

    pub fn allocate_ephemeral_handle_id(&self) -> String {
        let seq = self
            .next_ephemeral_handle_seq
            .fetch_add(1, Ordering::Relaxed);
        format!("hi_{seq}")
    }

    /// Issues a single-use approval token bound to `(pid, subject, kind)`.
    pub fn issue_pending_approval(
        &self,
        pid: u64,
        subject: SubjectKey,
        kind: PendingApprovalKind,
    ) -> Result<PendingHostApproval, FsError> {
        let seq = self.next_approval_seq.fetch_add(1, Ordering::Relaxed);
        let approval_id = format!("appr_{pid}_{seq}");
        let ticket = PendingHostApproval {
            approval_id: approval_id.clone(),
            pid,
            subject,
            kind,
        };
        let mut guard = self
            .pending_approvals
            .write()
            .map_err(|_| FsError::Backend("approval lock poisoned".into()))?;
        if guard.len() >= MAX_PENDING_APPROVALS
            && let Some(oldest_key) = guard.keys().next().cloned()
        {
            guard.remove(&oldest_key);
        }
        guard.insert(approval_id, ticket.clone());
        Ok(ticket)
    }

    /// Consumes a single-use approval ticket, rejecting unknown or mismatched `(pid, subject)`.
    pub fn take_pending_approval(
        &self,
        approval_id: &str,
        expected_pid: u64,
        expected_subject: &SubjectKey,
    ) -> Result<PendingHostApproval, FsError> {
        let mut guard = self
            .pending_approvals
            .write()
            .map_err(|_| FsError::Backend("approval lock poisoned".into()))?;
        let Some(ticket) = guard.remove(approval_id.trim()) else {
            return Err(FsError::PermissionDenied);
        };
        if ticket.pid != expected_pid || &ticket.subject != expected_subject {
            return Err(FsError::PermissionDenied);
        }
        Ok(ticket)
    }

    /// Issues a single-use approval token for a high-risk kernel write operation bound to
    /// `(pid, subject, contract, operation, params_digest)`.
    pub fn issue_kernel_write_approval(
        &self,
        pid: u64,
        subject: SubjectKey,
        contract: &str,
        operation: &str,
        params_digest: [u8; 32],
    ) -> Result<String, FsError> {
        let ticket = self.issue_pending_approval(
            pid,
            subject,
            PendingApprovalKind::KernelWrite {
                contract: contract.to_owned(),
                operation: operation.to_owned(),
                params_digest,
            },
        )?;
        Ok(ticket.approval_id)
    }

    /// Atomically consumes and verifies a kernel write approval token, rejecting any unknown,
    /// replayed, cross-process, cross-operation, or parameter-tampered token.
    pub fn consume_kernel_write_approval(
        &self,
        approval_id: &str,
        expected_pid: u64,
        expected_subject: &SubjectKey,
        expected_contract: &str,
        expected_operation: &str,
        expected_digest: [u8; 32],
    ) -> Result<(), FsError> {
        let ticket = self.take_pending_approval(approval_id, expected_pid, expected_subject)?;
        match ticket.kind {
            PendingApprovalKind::KernelWrite {
                contract,
                operation,
                params_digest,
            } if contract == expected_contract
                && operation == expected_operation
                && params_digest == expected_digest =>
            {
                Ok(())
            }
            _ => Err(FsError::PermissionDenied),
        }
    }

    /// Drops all session-scoped grants and pending approvals owned by `pid` on process exit.
    pub fn clear_pid(&self, pid: u64) {
        if let Ok(mut guard) = self.session.write() {
            guard.capabilities.retain(|(p, _, _), _| *p != pid);
            guard.space_bindings.retain(|(p, _, _), _| *p != pid);
            guard.http_endpoints.retain(|(p, _, _), _| *p != pid);
            guard.handles.retain(|(p, _, _), _| *p != pid);
        }
        if let Ok(mut guard) = self.pending_approvals.write() {
            guard.retain(|_, ticket| ticket.pid != pid);
        }
    }

    /// Drops all in-memory session grants and pending approvals (e.g. on lock/account switch).
    pub fn clear_all_sessions(&self) {
        if let Ok(mut guard) = self.session.write() {
            guard.capabilities.clear();
            guard.space_bindings.clear();
            guard.http_endpoints.clear();
            guard.handles.clear();
        }
        if let Ok(mut guard) = self.pending_approvals.write() {
            guard.clear();
        }
    }

    async fn load_persisted_unlocked(&self) -> Result<PersistedGrantMap, FsError> {
        let path = FsPath::parse(GRANT_STORE_PATH)?;
        let wire: GrantStoreDocWire = self
            .local_fs
            .read_versioned_json(&path, "corrupt grant store")
            .await?;
        PersistedGrantMap::from_wire(wire)
    }

    async fn save_persisted_unlocked(&self, map: &PersistedGrantMap) -> Result<(), FsError> {
        let path = FsPath::parse(GRANT_STORE_PATH)?;
        let wire = map.to_wire()?;
        self.local_fs.write_versioned_json(&path, &wire).await
    }

    /// Returns merged `(session for pid overlaid on persistent)` grants for `subject`.
    pub async fn snapshot_for_subject(
        &self,
        subject: &SubjectKey,
        pid: Option<u64>,
    ) -> Result<SubjectGrantSnapshot, FsError> {
        let persisted = self.load_persisted_unlocked().await?;
        let mut out = persisted.subjects.get(subject).cloned().unwrap_or_default();
        if let Some(target_pid) = pid {
            let guard = self
                .session
                .read()
                .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
            for ((p, s, cap), st) in &guard.capabilities {
                if *p == target_pid && s == subject {
                    out.capabilities.insert(cap.clone(), *st);
                }
            }
            for ((p, s, mount), binding) in &guard.space_bindings {
                if *p == target_pid && s == subject {
                    out.space_bindings.insert(mount.clone(), binding.clone());
                }
            }
            for ((p, s, ep), st) in &guard.http_endpoints {
                if *p == target_pid && s == subject {
                    out.http_endpoints.insert(ep.clone(), *st);
                }
            }
            for ((p, s, hid), (grant, st)) in &guard.handles {
                if *p == target_pid && s == subject {
                    out.handles.insert(hid.clone(), (grant.clone(), *st));
                }
            }
        }
        Ok(out)
    }

    /// Returns all persisted + active session snapshots belonging to `actor` (for host permission management).
    pub async fn list_for_actor(
        &self,
        actor: UserId,
    ) -> Result<BTreeMap<SubjectKey, SubjectGrantSnapshot>, FsError> {
        let actor_hex = hex::encode(actor.as_bytes());
        let persisted = self.load_persisted_unlocked().await?;
        let mut out: BTreeMap<SubjectKey, SubjectGrantSnapshot> = persisted
            .subjects
            .into_iter()
            .filter(|(k, _)| k.actor_hex == actor_hex)
            .collect();
        let guard = self
            .session
            .read()
            .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
        for ((_, s, cap), st) in &guard.capabilities {
            if s.actor_hex == actor_hex {
                out.entry(s.clone())
                    .or_default()
                    .capabilities
                    .insert(cap.clone(), *st);
            }
        }
        for ((_, s, mount), binding) in &guard.space_bindings {
            if s.actor_hex == actor_hex {
                out.entry(s.clone())
                    .or_default()
                    .space_bindings
                    .insert(mount.clone(), binding.clone());
            }
        }
        for ((_, s, ep), st) in &guard.http_endpoints {
            if s.actor_hex == actor_hex {
                out.entry(s.clone())
                    .or_default()
                    .http_endpoints
                    .insert(ep.clone(), *st);
            }
        }
        for ((_, s, hid), (grant, st)) in &guard.handles {
            if s.actor_hex == actor_hex {
                out.entry(s.clone())
                    .or_default()
                    .handles
                    .insert(hid.clone(), (grant.clone(), *st));
            }
        }
        Ok(out)
    }

    /// Mutates a capability grant for `subject`, atomically enforcing
    /// `validate_capability_invariants` inside `io_lock` across ALL persisted sibling units
    /// belonging to `(actor, package_ref)` (including stopped/dormant units) plus all active
    /// session grants before committing.
    ///
    /// For `fs:mount` capabilities, `space_binding` sets or updates the user's `SpaceBinding`
    /// (`All | Selected`). When `space_binding` is `None` on a grant, any existing binding is
    /// preserved (defaulting to `SpaceBinding::All` if none existed yet).
    pub async fn set_capability_grant(
        &self,
        subject: &SubjectKey,
        capability: GrantedCapability,
        decision: HostGrantDecision,
        session_pid: Option<u64>,
        package_effective_caps: &BTreeSet<GrantedCapability>,
        space_binding: Option<SpaceBinding>,
    ) -> Result<GrantState, FsError> {
        if space_binding.is_some()
            && !matches!(capability, GrantedCapability::Fs(FsGrant::Space(_)))
        {
            return Err(FsError::InvalidInput(
                "space_binding is only valid for fs:mount capabilities".into(),
            ));
        }

        // Serialize both session and persistent capability mutations through `io_lock` so two
        // concurrent grants across sibling units (or session vs. persistent) can never race
        // past the package-wide privilege isolation invariant.
        let _lock = self.io_lock.lock().await;
        let mut map = self.load_persisted_unlocked().await?;

        let collect_package_candidate = |persisted_map: &PersistedGrantMap,
                                         session_guard: &SessionGrants|
         -> BTreeSet<GrantedCapability> {
            let mut candidate = package_effective_caps.clone();
            for (k, snap) in &persisted_map.subjects {
                if k.actor_hex == subject.actor_hex && k.package_ref_key == subject.package_ref_key
                {
                    for (c, st) in &snap.capabilities {
                        if st.is_granted() {
                            candidate.insert(c.clone());
                        }
                    }
                }
            }
            for ((_, s, c), st) in &session_guard.capabilities {
                if s.actor_hex == subject.actor_hex
                    && s.package_ref_key == subject.package_ref_key
                    && st.is_granted()
                {
                    candidate.insert(c.clone());
                }
            }
            candidate.insert(capability.clone());
            candidate
        };

        match decision {
            HostGrantDecision::GrantSession => {
                let pid = session_pid.ok_or_else(|| {
                    FsError::InvalidInput("session grant requires active pid".into())
                })?;
                let state = GrantState::Granted {
                    persistence: GrantPersistence::Session { pid },
                };
                let mut guard = self
                    .session
                    .write()
                    .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                let candidate = collect_package_candidate(&map, &guard);
                validate_capability_invariants(&candidate)?;
                if let GrantedCapability::Fs(FsGrant::Space(ref mount)) = capability
                    && let Some(binding) = space_binding
                {
                    guard
                        .space_bindings
                        .insert((pid, subject.clone(), mount.clone()), binding);
                }
                guard
                    .capabilities
                    .insert((pid, subject.clone(), capability), state);
                Ok(state)
            }
            HostGrantDecision::GrantPersistent
            | HostGrantDecision::Prompt
            | HostGrantDecision::Deny => {
                let state = match decision {
                    HostGrantDecision::GrantPersistent => GrantState::Granted {
                        persistence: GrantPersistence::Persistent,
                    },
                    HostGrantDecision::Prompt => GrantState::Prompt,
                    HostGrantDecision::Deny => GrantState::Denied,
                    HostGrantDecision::GrantSession => unreachable!(),
                };
                {
                    let mut guard = self
                        .session
                        .write()
                        .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                    if matches!(decision, HostGrantDecision::GrantPersistent) {
                        let candidate = collect_package_candidate(&map, &guard);
                        validate_capability_invariants(&candidate)?;
                    }
                    // Clear any conflicting session override for this subject + capability on all PIDs.
                    guard
                        .capabilities
                        .retain(|(_, s, c), _| !(s == subject && c == &capability));
                    if let GrantedCapability::Fs(FsGrant::Space(ref mount)) = capability {
                        guard
                            .space_bindings
                            .retain(|(_, s, m), _| !(s == subject && m == mount));
                    }
                }
                let entry = map.subjects.entry(subject.clone()).or_default();
                if let GrantedCapability::Fs(FsGrant::Space(ref mount)) = capability {
                    if matches!(decision, HostGrantDecision::Deny) {
                        entry.space_bindings.remove(mount);
                    } else if let Some(binding) = space_binding {
                        entry.space_bindings.insert(mount.clone(), binding);
                    }
                }
                entry.capabilities.insert(capability, state);
                self.save_persisted_unlocked(&map).await?;
                Ok(state)
            }
        }
    }

    /// Returns all persistently granted capabilities for `(actor, package_ref, unit_id)`.
    pub async fn unit_effective_capabilities(
        &self,
        actor: UserId,
        package_ref: &PackageRef,
        unit_id: &str,
    ) -> Result<BTreeSet<GrantedCapability>, FsError> {
        let subject = SubjectKey::from_unit_subject(&UnitSubject {
            actor,
            package_ref: package_ref.clone(),
            unit_id: unit_id.to_owned(),
        });
        let _lock = self.io_lock.lock().await;
        let persisted = self.load_persisted_unlocked().await?;
        let mut out = BTreeSet::new();
        if let Some(snap) = persisted.subjects.get(&subject) {
            for (cap, st) in &snap.capabilities {
                if st.is_granted() {
                    out.insert(cap.clone());
                }
            }
        }
        Ok(out)
    }

    /// Returns all persistently granted capabilities across all units of every package for `actor`,
    /// indexed by `package_ref_key`.
    pub async fn list_package_effective_caps_by_ref(
        &self,
        actor: UserId,
    ) -> Result<BTreeMap<String, BTreeSet<GrantedCapability>>, FsError> {
        let actor_hex = hex::encode(actor.as_bytes());
        let _lock = self.io_lock.lock().await;
        let persisted = self.load_persisted_unlocked().await?;
        let mut out: BTreeMap<String, BTreeSet<GrantedCapability>> = BTreeMap::new();
        for (subject, snap) in persisted.subjects {
            if subject.actor_hex != actor_hex {
                continue;
            }
            let entry = out.entry(subject.package_ref_key).or_default();
            for (cap, st) in snap.capabilities {
                if st.is_granted() {
                    entry.insert(cap);
                }
            }
        }
        Ok(out)
    }

    /// Returns the union of all currently granted capabilities across ALL units (persisted,
    /// including stopped/dormant sibling units, plus active session grants) for
    /// `(actor_hex, package_ref_key)`.
    pub async fn package_effective_capabilities_with_sessions(
        &self,
        actor_hex: &str,
        package_ref_key: &str,
    ) -> Result<BTreeSet<GrantedCapability>, FsError> {
        let _lock = self.io_lock.lock().await;
        let persisted = self.load_persisted_unlocked().await?;
        let mut merged_by_unit: BTreeMap<String, BTreeMap<GrantedCapability, GrantState>> =
            BTreeMap::new();
        for (subj, snap) in &persisted.subjects {
            if subj.actor_hex == actor_hex && subj.package_ref_key == package_ref_key {
                merged_by_unit
                    .entry(subj.unit_id.clone())
                    .or_default()
                    .extend(snap.capabilities.iter().map(|(c, s)| (c.clone(), *s)));
            }
        }
        {
            let guard = self
                .session
                .read()
                .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
            for ((_, subj, cap), st) in &guard.capabilities {
                if subj.actor_hex == actor_hex && subj.package_ref_key == package_ref_key {
                    merged_by_unit
                        .entry(subj.unit_id.clone())
                        .or_default()
                        .insert(cap.clone(), *st);
                }
            }
        }
        let mut effective = BTreeSet::new();
        for unit_caps in merged_by_unit.values() {
            for (cap, st) in unit_caps {
                if st.is_granted() {
                    effective.insert(cap.clone());
                }
            }
        }
        Ok(effective)
    }

    /// Atomically writes persistent capability grants for every unit in `manifest` from a
    /// package-wide approved capability set (used at install and initial boot seeding).
    /// Preserves existing HTTP endpoint grants, durable handles, and (optionally) per-mount
    /// `SpaceBinding` entries for retained `fs:mount` capabilities.
    pub async fn replace_package_grants(
        &self,
        actor: UserId,
        package_ref: &PackageRef,
        manifest: &AppManifest,
        approved_caps: &BTreeSet<GrantedCapability>,
        space_bindings: &BTreeMap<SpaceMountGrant, SpaceBinding>,
        preserve_existing_bindings: bool,
    ) -> Result<(), FsError> {
        let mut per_unit = BTreeMap::new();
        for unit in &manifest.units {
            let unit_declared = unit.granted_capabilities()?;
            let unit_approved: BTreeSet<GrantedCapability> = approved_caps
                .iter()
                .filter(|cap| unit_declared.iter().any(|decl| cap.is_covered_by(decl)))
                .cloned()
                .collect();
            per_unit.insert(unit.id.clone(), unit_approved);
        }
        self.replace_per_unit_package_grants(
            actor,
            package_ref,
            manifest,
            &per_unit,
            space_bindings,
            preserve_existing_bindings,
        )
        .await
    }

    /// Atomically replaces persistent capability grants per unit for `package_ref` while
    /// validating package-wide capability invariants under `io_lock`.
    pub async fn replace_per_unit_package_grants(
        &self,
        actor: UserId,
        package_ref: &PackageRef,
        manifest: &AppManifest,
        per_unit_caps: &BTreeMap<String, BTreeSet<GrantedCapability>>,
        space_bindings: &BTreeMap<SpaceMountGrant, SpaceBinding>,
        preserve_existing_bindings: bool,
    ) -> Result<(), FsError> {
        let mut union_caps = BTreeSet::new();
        for caps in per_unit_caps.values() {
            union_caps.extend(caps.iter().cloned());
        }
        validate_capability_invariants(&union_caps).map_err(|_| FsError::PermissionDenied)?;

        let actor_hex = hex::encode(actor.as_bytes());
        let pkg_key = package_ref.canonical_key();
        let valid_unit_ids: BTreeSet<&str> = manifest.units.iter().map(|u| u.id.as_str()).collect();

        let _lock = self.io_lock.lock().await;
        let mut map = self.load_persisted_unlocked().await?;

        // Drop stale units removed by an upgrade.
        map.subjects.retain(|subj, _| {
            !(subj.actor_hex == actor_hex
                && subj.package_ref_key == pkg_key
                && !valid_unit_ids.contains(subj.unit_id.as_str()))
        });

        for unit in &manifest.units {
            let subject = SubjectKey::from_unit_subject(&UnitSubject {
                actor,
                package_ref: package_ref.clone(),
                unit_id: unit.id.clone(),
            });
            let unit_caps = per_unit_caps.get(&unit.id).cloned().unwrap_or_default();
            let entry = map.subjects.entry(subject).or_default();
            let prev_bindings = if preserve_existing_bindings {
                std::mem::take(&mut entry.space_bindings)
            } else {
                entry.space_bindings.clear();
                BTreeMap::new()
            };
            entry.capabilities.clear();
            for cap in unit_caps {
                if let GrantedCapability::Fs(FsGrant::Space(ref mount)) = cap {
                    if let Some(binding) = space_bindings.get(mount) {
                        entry.space_bindings.insert(mount.clone(), binding.clone());
                    } else if let Some(prev) = prev_bindings.get(mount) {
                        entry.space_bindings.insert(mount.clone(), prev.clone());
                    }
                }
                entry.capabilities.insert(
                    cap,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent,
                    },
                );
            }
        }

        {
            let mut guard = self
                .session
                .write()
                .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
            guard
                .capabilities
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
            guard
                .space_bindings
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
        }

        self.save_persisted_unlocked(&map).await
    }

    /// Persists a batch of initial per-mount `SpaceBinding` policies (typically at install time).
    pub async fn set_initial_space_bindings(
        &self,
        subject: &SubjectKey,
        bindings: &BTreeMap<SpaceMountGrant, SpaceBinding>,
    ) -> Result<(), FsError> {
        if bindings.is_empty() {
            return Ok(());
        }
        let _lock = self.io_lock.lock().await;
        let mut map = self.load_persisted_unlocked().await?;
        let entry = map.subjects.entry(subject.clone()).or_default();
        for (mount, binding) in bindings {
            entry
                .capabilities
                .entry(GrantedCapability::Fs(FsGrant::Space(mount.clone())))
                .or_insert(GrantState::Granted {
                    persistence: GrantPersistence::Persistent,
                });
            entry.space_bindings.insert(mount.clone(), binding.clone());
        }
        self.save_persisted_unlocked(&map).await
    }

    /// Mutates an explicit HTTP endpoint grant (`scheme://host:port`) for `subject`.
    pub async fn set_http_endpoint_grant(
        &self,
        subject: &SubjectKey,
        endpoint: HttpEndpointGrant,
        decision: HostGrantDecision,
        session_pid: Option<u64>,
    ) -> Result<GrantState, FsError> {
        match decision {
            HostGrantDecision::GrantSession => {
                let pid = session_pid.ok_or_else(|| {
                    FsError::InvalidInput("session http grant requires active pid".into())
                })?;
                let state = GrantState::Granted {
                    persistence: GrantPersistence::Session { pid },
                };
                let mut guard = self
                    .session
                    .write()
                    .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                guard
                    .http_endpoints
                    .insert((pid, subject.clone(), endpoint), state);
                Ok(state)
            }
            HostGrantDecision::GrantPersistent
            | HostGrantDecision::Prompt
            | HostGrantDecision::Deny => {
                let state = match decision {
                    HostGrantDecision::GrantPersistent => GrantState::Granted {
                        persistence: GrantPersistence::Persistent,
                    },
                    HostGrantDecision::Prompt => GrantState::Prompt,
                    HostGrantDecision::Deny => GrantState::Denied,
                    HostGrantDecision::GrantSession => unreachable!(),
                };
                {
                    let mut guard = self
                        .session
                        .write()
                        .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                    guard
                        .http_endpoints
                        .retain(|(_, s, ep), _| !(s == subject && ep == &endpoint));
                }
                let _lock = self.io_lock.lock().await;
                let mut map = self.load_persisted_unlocked().await?;
                let entry = map.subjects.entry(subject.clone()).or_default();
                if matches!(
                    decision,
                    HostGrantDecision::Deny | HostGrantDecision::Prompt
                ) {
                    entry.http_endpoints.remove(&endpoint);
                } else {
                    entry.http_endpoints.insert(endpoint, state);
                }
                self.save_persisted_unlocked(&map).await?;
                Ok(state)
            }
        }
    }

    /// Removes all HTTP endpoint grants matching `(subject, host, port)` across both schemes.
    pub async fn revoke_http_endpoint_by_host_port(
        &self,
        subject: &SubjectKey,
        raw_host: &str,
        port: u16,
    ) -> Result<bool, FsError> {
        let host = normalize_endpoint_host(raw_host)?;
        let mut removed = {
            let mut guard = self
                .session
                .write()
                .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
            let before = guard.http_endpoints.len();
            guard.http_endpoints.retain(|(_, s, ep), _| {
                !(s == subject && ep.host == host && ep.port.get() == port)
            });
            guard.http_endpoints.len() != before
        };
        let _lock = self.io_lock.lock().await;
        let mut map = self.load_persisted_unlocked().await?;
        if let Some(entry) = map.subjects.get_mut(subject) {
            let before = entry.http_endpoints.len();
            entry
                .http_endpoints
                .retain(|ep, _| !(ep.host == host && ep.port.get() == port));
            if entry.http_endpoints.len() != before {
                removed = true;
                self.save_persisted_unlocked(&map).await?;
            }
        }
        Ok(removed)
    }

    /// Inserts or updates a durable or session-scoped `/open/<handle>` grant for `subject`.
    pub async fn upsert_handle_grant(
        &self,
        subject: &SubjectKey,
        grant: HandleGrant,
        decision: HostGrantDecision,
        session_pid: Option<u64>,
    ) -> Result<GrantState, FsError> {
        let handle_id = validate_handle_id(&grant.handle_id)?;
        match decision {
            HostGrantDecision::GrantSession => {
                let pid = session_pid.ok_or_else(|| {
                    FsError::InvalidInput("session handle grant requires active pid".into())
                })?;
                let state = GrantState::Granted {
                    persistence: GrantPersistence::Session { pid },
                };
                let mut guard = self
                    .session
                    .write()
                    .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                guard
                    .handles
                    .insert((pid, subject.clone(), handle_id), (grant, state));
                Ok(state)
            }
            HostGrantDecision::GrantPersistent
            | HostGrantDecision::Prompt
            | HostGrantDecision::Deny => {
                let state = match decision {
                    HostGrantDecision::GrantPersistent => GrantState::Granted {
                        persistence: GrantPersistence::Persistent,
                    },
                    HostGrantDecision::Prompt => GrantState::Prompt,
                    HostGrantDecision::Deny => GrantState::Denied,
                    HostGrantDecision::GrantSession => unreachable!(),
                };
                {
                    let mut guard = self
                        .session
                        .write()
                        .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
                    guard
                        .handles
                        .retain(|(_, s, h), _| !(s == subject && h == &handle_id));
                }
                let _lock = self.io_lock.lock().await;
                let mut map = self.load_persisted_unlocked().await?;
                let entry = map.subjects.entry(subject.clone()).or_default();
                if matches!(decision, HostGrantDecision::Deny) {
                    entry.handles.remove(&handle_id);
                } else {
                    entry.handles.insert(handle_id, (grant, state));
                }
                self.save_persisted_unlocked(&map).await?;
                Ok(state)
            }
        }
    }

    /// Updates state or removes an existing `/open/<handle>` grant by `handle_id`.
    pub async fn set_handle_state(
        &self,
        subject: &SubjectKey,
        raw_handle_id: &str,
        decision: HostGrantDecision,
        session_pid: Option<u64>,
    ) -> Result<Option<(HandleGrant, GrantState)>, FsError> {
        let handle_id = validate_handle_id(raw_handle_id)?;
        let existing = self
            .snapshot_for_subject(subject, session_pid)
            .await?
            .handles
            .get(&handle_id)
            .cloned();
        let Some((grant, _)) = existing else {
            return Ok(None);
        };
        let state = self
            .upsert_handle_grant(subject, grant.clone(), decision, session_pid)
            .await?;
        Ok(Some((grant, state)))
    }

    /// Purges all persisted and session grants for an uninstalled package.
    pub async fn purge_for_package(
        &self,
        actor: UserId,
        package_ref: &PackageRef,
    ) -> Result<(), FsError> {
        let actor_hex = hex::encode(actor.as_bytes());
        let pkg_key = package_ref.canonical_key();
        {
            let mut guard = self
                .session
                .write()
                .map_err(|_| FsError::Backend("grant store lock poisoned".into()))?;
            guard
                .capabilities
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
            guard
                .space_bindings
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
            guard
                .http_endpoints
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
            guard
                .handles
                .retain(|(_, s, _), _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
        }
        let _lock = self.io_lock.lock().await;
        let mut map = self.load_persisted_unlocked().await?;
        let before = map.subjects.len();
        map.subjects
            .retain(|s, _| !(s.actor_hex == actor_hex && s.package_ref_key == pkg_key));
        if map.subjects.len() != before {
            self.save_persisted_unlocked(&map).await?;
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{FabricFacade, FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use space_fs::FsBackend;

    use super::*;
    use crate::runtime_services::manifest::{HttpHostPattern, IoGrant, KernelContract};

    async fn make_local_fs(seed: u8) -> (UserIdentity, Arc<LocalFsBackend>) {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(seed as u64, 1_760_000_000_000));
        let user = UserIdentity::from_seed([seed; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(10); 32]);
        let ep = EndpointId::from_bytes([seed; 32]);
        let net = hub.register_endpoint(ep);
        let key = Arc::new(InMemoryKey::from_seed([seed.wrapping_add(20); 32]));
        let local = LocalNode::boot_from_store(
            device.clone(),
            net,
            Arc::new(InMemoryRawStore::new()),
            key,
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth");
        let fabric = FabricNode::boot(
            local,
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("fabric");
        let facade: Arc<dyn FabricFacade> = fabric;
        (user, Arc::new(LocalFsBackend::for_user_local(facade)))
    }

    #[tokio::test]
    async fn version_gate_v1_roundtrip_v2_too_new_and_v0_corrupt() {
        let (user, local_fs) = make_local_fs(1).await;
        let store = GrantStore::new(Arc::clone(&local_fs));
        let subject = SubjectKey::from_unit_subject(&UnitSubject {
            actor: user.user_id(),
            package_ref: PackageRef::bundled("org.example.app"),
            unit_id: "main".to_owned(),
        });
        let ep = HttpEndpointGrant::new(
            HttpEndpointScheme::Http,
            "127.0.0.1",
            NonZeroU16::new(11434).expect("nz"),
        )
        .expect("ep");
        store
            .set_http_endpoint_grant(
                &subject,
                ep.clone(),
                HostGrantDecision::GrantPersistent,
                None,
            )
            .await
            .expect("persist v1 grant");

        // Fresh reopen reads persisted v1 cleanly.
        let reopened = GrantStore::new(Arc::clone(&local_fs));
        let snap = reopened
            .snapshot_for_subject(&subject, None)
            .await
            .expect("reopen v1");
        assert_eq!(
            snap.http_endpoints.get(&ep),
            Some(&GrantState::Granted {
                persistence: GrantPersistence::Persistent
            })
        );

        // Version 2 fails closed with FsError::VersionTooNew (never silently overwritten!).
        let path = FsPath::parse(GRANT_STORE_PATH).expect("path");
        local_fs
            .write(&path, br#"{"schema_version":2,"subjects":[]}"#)
            .await
            .expect("write v2");
        assert!(matches!(
            reopened.snapshot_for_subject(&subject, None).await,
            Err(FsError::VersionTooNew {
                found: Some(f),
                supported: s
            }) if f.get() == 2 && s.get() == 1
        ));
        assert!(matches!(
            reopened
                .set_http_endpoint_grant(&subject, ep.clone(), HostGrantDecision::Deny, None)
                .await,
            Err(FsError::VersionTooNew {
                found: Some(f),
                supported: s
            }) if f.get() == 2 && s.get() == 1
        ));

        // Version 0 and corrupt JSON fail closed (never VersionTooNew, never silent default).
        local_fs
            .write(&path, br#"{"schema_version":0,"subjects":[]}"#)
            .await
            .expect("write v0");
        assert!(matches!(
            reopened.snapshot_for_subject(&subject, None).await,
            Err(FsError::Backend(_))
        ));
        local_fs
            .write(&path, br#"{not-json"#)
            .await
            .expect("write corrupt");
        assert!(matches!(
            reopened.snapshot_for_subject(&subject, None).await,
            Err(FsError::Backend(_))
        ));
    }

    #[tokio::test]
    async fn enforces_privilege_isolation_space_bindings_handles_and_single_use_approvals() {
        let (user, local_fs) = make_local_fs(2).await;
        let store = GrantStore::new(local_fs);
        let space = SpaceId::from_bytes([0x22; 32]);
        let subject = SubjectKey::from_unit_subject(&UnitSubject {
            actor: user.user_id(),
            package_ref: PackageRef::bundled("org.example.agent"),
            unit_id: "main".to_owned(),
        });

        let http_any = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
        let data_mount = SpaceMountGrant::new(FsPath::parse("/data").expect("p"), FsMountMode::Rw);
        let data_cap = GrantedCapability::Fs(FsGrant::Space(data_mount.clone()));
        let root_ro = GrantedCapability::fs_space(FsPath::root(), FsMountMode::Ro);
        let wm = GrantedCapability::kernel_srv(KernelContract::Wm);

        // Agent / sync app combining `/data` + `io:http:*` is allowed with explicit SpaceBinding.
        let held_http = BTreeSet::from([http_any.clone()]);
        store
            .set_capability_grant(
                &subject,
                data_cap.clone(),
                HostGrantDecision::GrantPersistent,
                None,
                &held_http,
                Some(SpaceBinding::selected_single(space)),
            )
            .await
            .expect("fs:mount + io:http allowed with SpaceBinding");
        let snap_after_bind = store
            .snapshot_for_subject(&subject, None)
            .await
            .expect("snap");
        assert_eq!(
            snap_after_bind.space_bindings.get(&data_mount),
            Some(&SpaceBinding::selected_single(space))
        );

        // Root / `/data` + host control plane isolation invariant rejected at runtime GrantStore mutation.
        let held_root = BTreeSet::from([root_ro]);
        assert!(
            store
                .set_capability_grant(
                    &subject,
                    wm.clone(),
                    HostGrantDecision::GrantPersistent,
                    None,
                    &held_root,
                    None,
                )
                .await
                .is_err()
        );
        let held_data = BTreeSet::from([data_cap]);
        assert!(
            store
                .set_capability_grant(
                    &subject,
                    wm,
                    HostGrantDecision::GrantPersistent,
                    None,
                    &held_data,
                    None,
                )
                .await
                .is_err()
        );

        // Durable HandleGrant coexists with io:http and survives session clear.
        let res = ResourceRef {
            space,
            domain: space.default_domain(),
            object: ObjectId::from_bytes([0x77; 32]),
            kind: HandleResourceKind::Directory,
        };
        let handle_id = derive_space_handle_id(&subject, &res);
        let handle = HandleGrant {
            handle_id: handle_id.clone(),
            resource: res,
            mode: FsMountMode::Rw,
            display_name: "project".to_owned(),
        };
        store
            .upsert_handle_grant(
                &subject,
                handle.clone(),
                HostGrantDecision::GrantPersistent,
                None,
            )
            .await
            .expect("persist handle");
        store.clear_pid(99);
        let snap = store
            .snapshot_for_subject(&subject, None)
            .await
            .expect("snap");
        assert_eq!(
            snap.handles.get(&handle_id),
            Some(&(
                handle,
                GrantState::Granted {
                    persistence: GrantPersistence::Persistent
                }
            ))
        );

        // Pending approval tickets are strictly single-use and PID-bound.
        let ticket = store
            .issue_pending_approval(
                42,
                subject.clone(),
                PendingApprovalKind::Capability(http_any),
            )
            .expect("issue");
        assert!(
            store
                .take_pending_approval(&ticket.approval_id, 99, &subject)
                .is_err(),
            "wrong pid must reject approval ticket"
        );
        // Ticket was consumed on the failed attempt (fail-closed single-use).
        assert!(
            store
                .take_pending_approval(&ticket.approval_id, 42, &subject)
                .is_err()
        );
    }

    #[tokio::test]
    async fn persistent_deny_clears_session_override_and_list_for_actor_isolates_actors() {
        let (actor_a, local_fs) = make_local_fs(3).await;
        let actor_b = UserIdentity::from_seed([0xB9; 32]);
        let store = GrantStore::new(local_fs);

        let subj_a = SubjectKey::from_unit_subject(&UnitSubject {
            actor: actor_a.user_id(),
            package_ref: PackageRef::bundled("org.example.sync"),
            unit_id: "main".to_owned(),
        });
        let subj_b = SubjectKey::from_unit_subject(&UnitSubject {
            actor: actor_b.user_id(),
            package_ref: PackageRef::bundled("org.example.sync"),
            unit_id: "main".to_owned(),
        });
        let http_cap = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
        let empty = BTreeSet::new();

        // 1. Session grant on PID 7 is active, then persistent Deny MUST clear the PID-7 session override.
        store
            .set_capability_grant(
                &subj_a,
                http_cap.clone(),
                HostGrantDecision::GrantSession,
                Some(7),
                &empty,
                None,
            )
            .await
            .expect("session grant");
        let snap_session = store
            .snapshot_for_subject(&subj_a, Some(7))
            .await
            .expect("snap session");
        assert_eq!(
            snap_session.capabilities.get(&http_cap),
            Some(&GrantState::Granted {
                persistence: GrantPersistence::Session { pid: 7 }
            })
        );

        store
            .set_capability_grant(
                &subj_a,
                http_cap.clone(),
                HostGrantDecision::Deny,
                None,
                &empty,
                None,
            )
            .await
            .expect("persistent deny");
        let snap_after_deny = store
            .snapshot_for_subject(&subj_a, Some(7))
            .await
            .expect("snap after deny");
        assert_eq!(
            snap_after_deny.capabilities.get(&http_cap),
            Some(&GrantState::Denied),
            "persistent Deny must clear any existing session override for the same subject + capability"
        );

        // 2. list_for_actor MUST isolate subjects strictly by actor (both persisted and session).
        store
            .set_capability_grant(
                &subj_b,
                http_cap.clone(),
                HostGrantDecision::GrantPersistent,
                None,
                &empty,
                None,
            )
            .await
            .expect("actor_b persisted grant");
        store
            .set_capability_grant(
                &subj_b,
                http_cap,
                HostGrantDecision::GrantSession,
                Some(9),
                &empty,
                None,
            )
            .await
            .expect("actor_b session grant");

        let a_list = store
            .list_for_actor(actor_a.user_id())
            .await
            .expect("list actor_a");
        assert!(a_list.contains_key(&subj_a));
        assert!(
            !a_list.contains_key(&subj_b),
            "list_for_actor must never leak another actor's grants"
        );
    }
}
