use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, Namespace, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
};

use crate::vfs::SchemaVersionV1;

pub const PACKAGE_MANIFEST_FILE: &str = "package.json";

pub const PKG_WORKBENCH: &str = "sys.workbench";
pub const PKG_FILES: &str = "sys.files";
pub const PKG_MARKDOWN: &str = "sys.markdown";
pub const PKG_TEXT_EDITOR: &str = "sys.text-editor";
pub const PKG_MEDIA_VIEWER: &str = "sys.media-viewer";
pub const PKG_MEMBERS: &str = "sys.members";
pub const PKG_APP_STORE: &str = "sys.app-store";
pub const PKG_TERMINAL: &str = "sys.terminal";
pub const PKG_CHAT: &str = "sys.chat";
pub const PKG_SETTINGS: &str = "sys.settings";

pub const CONTRACT_SURFACE_WM: &str = "sys.surface.wm@1";
pub const CONTRACT_SURFACE_FILES: &str = "sys.surface.files@1";
pub const CONTRACT_BUILDER_STATIC: &str = "sys.builder.static@1";
pub const CONTRACT_BUILDER_TSX: &str = "sys.builder.tsx@1";

pub const SLOT_WORKBENCH_BACKDROP: &str = "workbench.backdrop";

// Orthogonal parameterized capability identifiers:
pub const CAP_VFS_MOUNT: &str = "vfs:mount";
pub const CAP_DOMAIN_READ: &str = "domain:read";
pub const CAP_DOMAIN_MANAGE: &str = "domain:manage";
pub const CAP_PUBSUB_WATCH: &str = "pubsub:watch";
pub const CAP_PUBSUB_EPHEMERAL: &str = "pubsub:ephemeral";
pub const CAP_IO_HTTP: &str = "io:http";
pub const CAP_IO_MEDIA: &str = "io:media";
pub const CAP_IO_SHELL: &str = "io:shell";
pub const CAP_INTENT_OPEN: &str = "intent:open";
pub const CAP_INTENT_PICK_FILES: &str = "intent:pick_files";
pub const CAP_INTENT_SAVE_AS: &str = "intent:save_as";
pub const CAP_INTENT_SET_HOST_ASSET: &str = "intent:set_host_asset";
pub const CAP_INTENT_SECURITY: &str = "intent:security";
pub const CAP_SYS_WM: &str = "sys:wm";
pub const CAP_SYS_PKG: &str = "sys:pkg";
pub const CAP_SYS_HOST: &str = "sys:host";
pub const CAP_SYS_SPACES: &str = "sys:spaces";
pub const CAP_SYS_SERVICE: &str = "sys:service";
pub const CAP_ACTIONS_INVOKE: &str = "actions:invoke";

// Built-in `/srv` bus services:
pub const SRV_DOMAINS: &str = "sys.domains@1";
pub const SRV_PUBSUB: &str = "sys.pubsub@1";

pub const MAX_PACKAGE_FILES: usize = 512;
pub const MAX_PACKAGE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_TIMER_TRIGGER_INTERVAL_SECS: u64 = 300;
pub const MAX_SERVICE_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_SERVICE_IDLE_TIMEOUT_SECS: u64 = 60;
pub const MAX_ONESHOT_DURATION_SECS: u64 = 120;

/// Canonical locale map for all user-facing manifest strings (`Record<Bcp47Locale, string>`).
/// Strictly non-empty with validated BCP-47 keys and non-empty trimmed values.
pub type LocalizedText = BTreeMap<String, String>;

const MAX_LOCALIZED_TEXT_LEN: usize = 512;
const MAX_BCP47_TAG_LEN: usize = 35;
const MAX_EVENT_TOPIC_LEN: usize = 128;
const MAX_PACKAGE_ID_LEN: usize = 128;
const MAX_HOST_ASSET_SLOT_LEN: usize = 64;
const RESERVED_APP_PREFIXES: &[&str] = &[
    "/sys", "/local", "/open", "/app", "/var", "/dev", "/data", "/spaces", "/domains", "/ctx",
    "/etc", "/home",
];

/// Validates and canonically formats a BCP-47 locale tag (`en`, `zh`, `zh-CN`, `zh-Hans`, etc.).
pub fn canonicalize_bcp47_tag(raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || trimmed.len() > MAX_BCP47_TAG_LEN {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 locale key '{raw}'"
        )));
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 locale key '{raw}'"
        )));
    }
    let primary = parts[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(VfsError::InvalidInput(format!(
            "invalid BCP-47 primary language subtag '{primary}' in '{raw}'"
        )));
    }
    let mut normalized = Vec::with_capacity(parts.len());
    normalized.push(primary.to_ascii_lowercase());
    for (idx, sub) in parts.iter().enumerate().skip(1) {
        if sub.is_empty() || sub.len() > 8 || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(VfsError::InvalidInput(format!(
                "invalid BCP-47 subtag '{sub}' in '{raw}'"
            )));
        }
        if idx == 1 && sub.len() == 4 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = sub.chars();
            let mut title = String::with_capacity(4);
            if let Some(first) = chars.next() {
                title.push(first.to_ascii_uppercase());
                for ch in chars {
                    title.push(ch.to_ascii_lowercase());
                }
            }
            normalized.push(title);
        } else if sub.len() == 2 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
            normalized.push(sub.to_ascii_uppercase());
        } else {
            normalized.push(sub.to_ascii_lowercase());
        }
    }
    Ok(normalized.join("-"))
}

pub fn validate_and_normalize_localized_text(
    raw: LocalizedText,
    field_name: &str,
) -> Result<LocalizedText, VfsError> {
    if raw.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "{field_name} must be a non-empty locale map"
        )));
    }
    let mut normalized = LocalizedText::new();
    for (raw_key, raw_val) in raw {
        let key = canonicalize_bcp47_tag(&raw_key)?;
        let val = raw_val.trim();
        if val.is_empty() || val.len() > MAX_LOCALIZED_TEXT_LEN {
            return Err(VfsError::InvalidInput(format!(
                "{field_name}.{key} must be 1..={MAX_LOCALIZED_TEXT_LEN} non-empty characters"
            )));
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\n') || b == 0x7f) {
            return Err(VfsError::InvalidInput(format!(
                "{field_name}.{key} contains disallowed control characters"
            )));
        }
        if normalized.insert(key.clone(), val.to_owned()).is_some() {
            return Err(VfsError::InvalidInput(format!(
                "{field_name} contains duplicate locale key '{key}'"
            )));
        }
    }
    Ok(normalized)
}

/// Deterministically resolves a `LocalizedText` map for the requested BCP-47 locale:
/// exact match -> progressively drop trailing subtags (`zh-Hans-CN` -> `zh-Hans` -> `zh`)
/// -> `en` -> first `en-*` -> first sorted key.
pub fn resolve_localized_text<'a>(map: &'a LocalizedText, locale: &str) -> &'a str {
    let cleaned = locale.trim().replace('_', "-");
    if !cleaned.is_empty() {
        let mut candidate = canonicalize_bcp47_tag(&cleaned).unwrap_or(cleaned);
        loop {
            if let Some(val) = map.get(&candidate) {
                return val.as_str();
            }
            if let Some((_, val)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(&candidate)) {
                return val.as_str();
            }
            match candidate.rsplit_once('-') {
                Some((parent, _)) => candidate = parent.to_owned(),
                None => break,
            }
        }
    }
    if let Some(val) = map.get("en") {
        return val.as_str();
    }
    if let Some((_, val)) = map
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().starts_with("en-"))
    {
        return val.as_str();
    }
    map.values().next().map_or("", String::as_str)
}

/// Validates a device-local host asset slot identifier (e.g. `"workbench.backdrop"`).
pub fn validate_host_asset_slot(raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.len() > MAX_HOST_ASSET_SLOT_LEN
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid host asset slot '{raw}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let last_ok = bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let all_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if !first_ok || !last_ok || !all_ok {
        return Err(VfsError::InvalidInput(format!(
            "invalid host asset slot '{raw}'"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Axis 1: local authenticated account identity (never self-reported by user-space).
pub type Actor = UserId;

/// Axis 2: execution context domain (collaborative Space domain or personal Home domain).
pub type ContextDomain = AccessDomainId;

/// Homogeneous domain role for a `ContextDomain`.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum DomainKind {
    #[default]
    Space,
    Home,
}

/// Axis 3: stable, globally unambiguous package provenance identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PackageRef {
    BuiltIn { id: String },
    Domain { source: ContextDomain, id: String },
}

impl PackageRef {
    pub fn built_in(id: impl Into<String>) -> Self {
        Self::BuiltIn { id: id.into() }
    }

    pub fn domain(source: ContextDomain, id: impl Into<String>) -> Self {
        Self::Domain {
            source,
            id: id.into(),
        }
    }

    pub fn package_id(&self) -> &str {
        match self {
            Self::BuiltIn { id } | Self::Domain { id, .. } => id.as_str(),
        }
    }

    pub fn source_domain(&self) -> Option<ContextDomain> {
        match self {
            Self::BuiltIn { .. } => None,
            Self::Domain { source, .. } => Some(*source),
        }
    }

    pub fn is_built_in(&self) -> bool {
        matches!(self, Self::BuiltIn { .. })
    }

    /// Canonical domain-local partition / subdomain tag key:
    /// - Built-in packages: `builtin:<pkgId>` (<= 136 bytes)
    /// - Third-party packages: `origin:<64-hex-source-domain>:<pkgId>` (<= 200 bytes)
    pub fn domain_local_key(&self) -> String {
        match self {
            Self::BuiltIn { id } => format!("builtin:{id}"),
            Self::Domain { source, id } => {
                format!("origin:{}:{id}", hex::encode(source.as_bytes()))
            }
        }
    }
}

/// Full four-tuple authoritative subject for per-unit local state and capability grants.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UnitSubject {
    pub actor: Actor,
    pub context_domain: ContextDomain,
    pub package_ref: PackageRef,
    pub unit_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityTier {
    Tier0,
    Tier1,
    Tier2,
}

/// Scope of a parameterized `vfs:mount` grant.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsMountScope {
    CurrentSpace,
    HomeSpace,
    AllSpaces,
}

impl VfsMountScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "current_space" => Some(Self::CurrentSpace),
            "home_space" => Some(Self::HomeSpace),
            "all_spaces" => Some(Self::AllSpaces),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentSpace => "current_space",
            Self::HomeSpace => "home_space",
            Self::AllSpaces => "all_spaces",
        }
    }
}

/// Partition of a parameterized `vfs:mount` grant.
/// Coarse `etc` is intentionally unrepresentable so sensitive system metadata stays isolated.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsMountPartition {
    Files,
    OwnData,
    Apps,
    EtcMembers,
    EtcMemberAliases,
}

impl VfsMountPartition {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "files" => Some(Self::Files),
            "own_data" => Some(Self::OwnData),
            "apps" => Some(Self::Apps),
            "etc_members" => Some(Self::EtcMembers),
            "etc_member_aliases" => Some(Self::EtcMemberAliases),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::OwnData => "own_data",
            Self::Apps => "apps",
            Self::EtcMembers => "etc_members",
            Self::EtcMemberAliases => "etc_member_aliases",
        }
    }
}

/// Access mode of a parameterized `vfs:mount` grant (`Ro < Rw`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsMountMode {
    Ro,
    Rw,
}

impl VfsMountMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ro" => Some(Self::Ro),
            "rw" => Some(Self::Rw),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::Rw => "rw",
        }
    }

    pub const fn is_writable(self) -> bool {
        matches!(self, Self::Rw)
    }
}

/// Validated parameterized VFS mount grant `(scope, partition, mode)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsMountGrant {
    pub scope: VfsMountScope,
    pub partition: VfsMountPartition,
    pub mode: VfsMountMode,
}

impl VfsMountGrant {
    /// Validates structural legality of the `(scope, partition, mode)` combination.
    pub fn validate(self, manifest_scope: DomainKind) -> Result<(), VfsError> {
        match (self.scope, self.partition, self.mode) {
            (VfsMountScope::CurrentSpace, VfsMountPartition::OwnData, _)
            | (VfsMountScope::CurrentSpace, VfsMountPartition::Files, _)
            | (VfsMountScope::CurrentSpace, VfsMountPartition::EtcMembers, VfsMountMode::Ro)
            | (VfsMountScope::AllSpaces, VfsMountPartition::Files, _)
            | (VfsMountScope::AllSpaces, VfsMountPartition::OwnData, _)
            | (VfsMountScope::AllSpaces, VfsMountPartition::Apps, _) => Ok(()),
            (VfsMountScope::CurrentSpace, VfsMountPartition::EtcMembers, VfsMountMode::Rw) => {
                Err(VfsError::InvalidInput(
                    "vfs:mount(current_space, etc_members) is strictly read-only ('ro')".into(),
                ))
            }
            (VfsMountScope::HomeSpace, VfsMountPartition::EtcMembers, _)
            | (VfsMountScope::HomeSpace, VfsMountPartition::EtcMemberAliases, _)
            | (VfsMountScope::AllSpaces, VfsMountPartition::EtcMembers, _) => {
                if manifest_scope != DomainKind::Home {
                    return Err(VfsError::InvalidInput(format!(
                        "vfs:mount({}, {}) is restricted to home-scoped packages",
                        self.scope.as_str(),
                        self.partition.as_str()
                    )));
                }
                Ok(())
            }
            (scope, partition, _) => Err(VfsError::InvalidInput(format!(
                "unsupported vfs:mount combination ({}, {})",
                scope.as_str(),
                partition.as_str()
            ))),
        }
    }

    pub const fn tier(self) -> CapabilityTier {
        match (self.scope, self.partition, self.mode) {
            (VfsMountScope::CurrentSpace, VfsMountPartition::OwnData, _) => CapabilityTier::Tier0,
            (
                VfsMountScope::CurrentSpace | VfsMountScope::HomeSpace | VfsMountScope::AllSpaces,
                VfsMountPartition::EtcMembers,
                VfsMountMode::Ro,
            )
            | (VfsMountScope::HomeSpace, VfsMountPartition::EtcMemberAliases, VfsMountMode::Ro) => {
                CapabilityTier::Tier1
            }
            _ => CapabilityTier::Tier2,
        }
    }

    pub fn is_covered_by(self, older: Self) -> bool {
        if self.partition != older.partition || self.mode > older.mode {
            return false;
        }
        if self.scope == older.scope {
            return true;
        }
        matches!(
            (self.scope, older.scope, self.partition),
            (
                VfsMountScope::CurrentSpace,
                VfsMountScope::AllSpaces,
                VfsMountPartition::Files
                    | VfsMountPartition::OwnData
                    | VfsMountPartition::EtcMembers
            ) | (
                VfsMountScope::HomeSpace,
                VfsMountScope::AllSpaces,
                VfsMountPartition::EtcMembers
            )
        )
    }

    pub fn to_key(self) -> String {
        format!(
            "{CAP_VFS_MOUNT}:{}:{}:{}",
            self.scope.as_str(),
            self.partition.as_str(),
            self.mode.as_str()
        )
    }
}

/// Graded read scope for `domain:read`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainReadScope {
    AppChildren,
    CurrentSpace,
    AllSpaces,
}

impl DomainReadScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "app_children" => Some(Self::AppChildren),
            "current_space" => Some(Self::CurrentSpace),
            "all_spaces" => Some(Self::AllSpaces),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppChildren => "app_children",
            Self::CurrentSpace => "current_space",
            Self::AllSpaces => "all_spaces",
        }
    }
}

/// Graded management scope for `domain:manage`.
/// `AppChildren` and `SpaceGovernance` are strictly incomparable to prevent child-domain
/// escalation into root Space membership/ownership governance.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainManageScope {
    AppChildren,
    SpaceGovernance,
}

impl DomainManageScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "app_children" => Some(Self::AppChildren),
            "space_governance" => Some(Self::SpaceGovernance),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppChildren => "app_children",
            Self::SpaceGovernance => "space_governance",
        }
    }
}

/// Action subsets for `intent:security`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityActionGroup {
    SpaceLifecycle,
    AccountAndDevice,
}

impl SecurityActionGroup {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "space_lifecycle" => Some(Self::SpaceLifecycle),
            "account_and_device" => Some(Self::AccountAndDevice),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpaceLifecycle => "space_lifecycle",
            Self::AccountAndDevice => "account_and_device",
        }
    }
}

/// Graded package management scope (`Read < Manage`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PkgScope {
    Read,
    Manage,
}

impl PkgScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read" => Some(Self::Read),
            "manage" => Some(Self::Manage),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Manage => "manage",
        }
    }
}

/// Fine-grained host control-plane capability scopes under `sys:host`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCapabilityScope {
    PrefsRead,
    PrefsWrite,
    AssetRead,
    AssetWrite,
    NodeRead,
}

impl HostCapabilityScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "prefs_read" => Some(Self::PrefsRead),
            "prefs_write" => Some(Self::PrefsWrite),
            "asset_read" => Some(Self::AssetRead),
            "asset_write" => Some(Self::AssetWrite),
            "node_read" => Some(Self::NodeRead),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrefsRead => "prefs_read",
            Self::PrefsWrite => "prefs_write",
            Self::AssetRead => "asset_read",
            Self::AssetWrite => "asset_write",
            Self::NodeRead => "node_read",
        }
    }
}

/// Hardware media capture device scopes under `io:media`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaDeviceScope {
    Microphone,
}

impl MediaDeviceScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "microphone" => Some(Self::Microphone),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Microphone => "microphone",
        }
    }
}

/// Closed set of normalized atomic runtime capability grants.
///
/// Manifest JSON specs are narrowed once at validation time into strongly typed
/// [`GrantedCapability`] values with bijective canonical string keys (`to_key` / `parse_key`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GrantedCapability {
    VfsMount(VfsMountGrant),
    DomainRead(DomainReadScope),
    DomainManage(DomainManageScope),
    PubsubWatch,
    PubsubEphemeral,
    IoHttp,
    IoMedia(MediaDeviceScope),
    IoShell,
    IntentOpen,
    IntentPickFiles,
    IntentSaveAs,
    IntentSetHostAsset(String),
    IntentSecurity(SecurityActionGroup),
    SysWm,
    SysPkg(PkgScope),
    SysHost(HostCapabilityScope),
    SysSpacesRead,
    SysServiceBackground,
    ActionsInvoke,
}

impl GrantedCapability {
    pub fn parse_key(raw: &str) -> Option<Self> {
        if let Some(rest) = raw.strip_prefix("vfs:mount:") {
            let mut parts = rest.split(':');
            let scope = VfsMountScope::parse(parts.next()?)?;
            let partition = VfsMountPartition::parse(parts.next()?)?;
            let mode = VfsMountMode::parse(parts.next()?)?;
            if parts.next().is_some() {
                return None;
            }
            return Some(Self::VfsMount(VfsMountGrant {
                scope,
                partition,
                mode,
            }));
        }
        if let Some(rest) = raw.strip_prefix("domain:read:") {
            return DomainReadScope::parse(rest).map(Self::DomainRead);
        }
        if let Some(rest) = raw.strip_prefix("domain:manage:") {
            return DomainManageScope::parse(rest).map(Self::DomainManage);
        }
        if let Some(rest) = raw.strip_prefix("io:media:") {
            return MediaDeviceScope::parse(rest).map(Self::IoMedia);
        }
        if let Some(rest) = raw.strip_prefix("intent:set_host_asset:") {
            let slot = validate_host_asset_slot(rest).ok()?;
            return Some(Self::IntentSetHostAsset(slot));
        }
        if let Some(rest) = raw.strip_prefix("intent:security:") {
            return SecurityActionGroup::parse(rest).map(Self::IntentSecurity);
        }
        if let Some(rest) = raw.strip_prefix("sys:pkg:") {
            return PkgScope::parse(rest).map(Self::SysPkg);
        }
        if let Some(rest) = raw.strip_prefix("sys:host:") {
            return HostCapabilityScope::parse(rest).map(Self::SysHost);
        }
        match raw {
            CAP_PUBSUB_WATCH => Some(Self::PubsubWatch),
            CAP_PUBSUB_EPHEMERAL => Some(Self::PubsubEphemeral),
            CAP_IO_HTTP => Some(Self::IoHttp),
            CAP_IO_SHELL => Some(Self::IoShell),
            CAP_INTENT_OPEN => Some(Self::IntentOpen),
            CAP_INTENT_PICK_FILES => Some(Self::IntentPickFiles),
            CAP_INTENT_SAVE_AS => Some(Self::IntentSaveAs),
            CAP_SYS_WM => Some(Self::SysWm),
            "sys:spaces:read" => Some(Self::SysSpacesRead),
            "sys:service:background" => Some(Self::SysServiceBackground),
            CAP_ACTIONS_INVOKE => Some(Self::ActionsInvoke),
            _ => None,
        }
    }

    pub fn to_key(&self) -> String {
        match self {
            Self::VfsMount(g) => g.to_key(),
            Self::DomainRead(s) => format!("{CAP_DOMAIN_READ}:{}", s.as_str()),
            Self::DomainManage(s) => format!("{CAP_DOMAIN_MANAGE}:{}", s.as_str()),
            Self::PubsubWatch => CAP_PUBSUB_WATCH.to_owned(),
            Self::PubsubEphemeral => CAP_PUBSUB_EPHEMERAL.to_owned(),
            Self::IoHttp => CAP_IO_HTTP.to_owned(),
            Self::IoMedia(m) => format!("{CAP_IO_MEDIA}:{}", m.as_str()),
            Self::IoShell => CAP_IO_SHELL.to_owned(),
            Self::IntentOpen => CAP_INTENT_OPEN.to_owned(),
            Self::IntentPickFiles => CAP_INTENT_PICK_FILES.to_owned(),
            Self::IntentSaveAs => CAP_INTENT_SAVE_AS.to_owned(),
            Self::IntentSetHostAsset(slot) => format!("{CAP_INTENT_SET_HOST_ASSET}:{slot}"),
            Self::IntentSecurity(act) => format!("{CAP_INTENT_SECURITY}:{}", act.as_str()),
            Self::SysWm => CAP_SYS_WM.to_owned(),
            Self::SysPkg(s) => format!("{CAP_SYS_PKG}:{}", s.as_str()),
            Self::SysHost(s) => format!("{CAP_SYS_HOST}:{}", s.as_str()),
            Self::SysSpacesRead => "sys:spaces:read".to_owned(),
            Self::SysServiceBackground => "sys:service:background".to_owned(),
            Self::ActionsInvoke => CAP_ACTIONS_INVOKE.to_owned(),
        }
    }

    pub fn tier(&self) -> CapabilityTier {
        match self {
            Self::VfsMount(g) => g.tier(),
            Self::IntentOpen
            | Self::IntentPickFiles
            | Self::IntentSaveAs
            | Self::IntentSetHostAsset(_) => CapabilityTier::Tier0,
            Self::DomainRead(DomainReadScope::AppChildren | DomainReadScope::CurrentSpace)
            | Self::DomainManage(DomainManageScope::AppChildren)
            | Self::PubsubWatch
            | Self::PubsubEphemeral
            | Self::SysPkg(PkgScope::Read) => CapabilityTier::Tier1,
            Self::DomainRead(DomainReadScope::AllSpaces)
            | Self::DomainManage(DomainManageScope::SpaceGovernance)
            | Self::IoHttp
            | Self::IoMedia(_)
            | Self::IoShell
            | Self::IntentSecurity(_)
            | Self::SysWm
            | Self::SysPkg(PkgScope::Manage)
            | Self::SysHost(_)
            | Self::SysSpacesRead
            | Self::SysServiceBackground
            | Self::ActionsInvoke => CapabilityTier::Tier2,
        }
    }

    pub const fn is_ui_or_control_plane(&self) -> bool {
        matches!(
            self,
            Self::SysWm
                | Self::SysSpacesRead
                | Self::IntentOpen
                | Self::IntentPickFiles
                | Self::IntentSaveAs
                | Self::IntentSetHostAsset(_)
                | Self::IntentSecurity(_)
                | Self::IoMedia(_)
                | Self::SysHost(_)
        )
    }

    /// Structured partial-order containment check (`self <= older`) used by
    /// `update_if_not_expanded` so narrowing or preserving permissions passes silently while
    /// any widening (including `app_children -> space_governance`) triggers re-approval.
    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (Self::VfsMount(inc), Self::VfsMount(old)) => inc.is_covered_by(*old),
            (Self::DomainRead(inc), Self::DomainRead(old)) => inc <= old,
            (Self::DomainManage(inc), Self::DomainManage(old)) => inc == old,
            (Self::SysPkg(inc), Self::SysPkg(old)) => inc <= old,
            (inc, old) => inc == old,
        }
    }
}

impl std::fmt::Display for GrantedCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_key())
    }
}

pub fn capability_tier(key: &str) -> Option<CapabilityTier> {
    GrantedCapability::parse_key(key).map(|g| g.tier())
}

/// Enforces the zero-egress and partition mutual-exclusion matrix across BOTH manifest validation
/// and runtime process creation / installation:
/// - `(AllSpaces, Files)` ⊥ `io:http`, ⊥ `(AllSpaces, Apps)`, ⊥ `(AllSpaces, OwnData)`
///   (allows `(AllSpaces, EtcMembers, ro)`).
/// - `(AllSpaces, OwnData)` ⊥ `io:http`, ⊥ `(AllSpaces, Files)`, ⊥ `(AllSpaces, Apps)`
///   (allows `(AllSpaces, EtcMembers, ro)` and `(HomeSpace, EtcMemberAliases, ro)`).
/// - `(AllSpaces, EtcMembers, *)` ⊥ `io:http`; `rw` additionally ⊥ `Files` and ⊥ `(AllSpaces, Apps)`.
/// - `(HomeSpace, EtcMemberAliases, *)` ⊥ `io:http`.
/// - `(AllSpaces, Apps)` ⊥ `Files`, ⊥ `(AllSpaces, OwnData)`, ⊥ `EtcMembers`, ⊥ `EtcMemberAliases`
///   (allows `(CurrentSpace, OwnData, rw)` for cross-device installed catalog sync).
/// - `domain:read(all_spaces)` ⊥ `io:http`.
pub fn validate_capability_mutual_exclusion(
    grants: &BTreeSet<GrantedCapability>,
    manifest_scope: DomainKind,
) -> Result<(), VfsError> {
    let mut has_http = false;
    let mut has_domain_read_all = false;
    let mut has_all_files = false;
    let mut has_any_files = false;
    let mut has_all_own_data = false;
    let mut has_all_apps = false;
    let mut has_all_etc_members = false;
    let mut has_all_etc_members_rw = false;
    let mut has_any_etc_members = false;
    let mut has_aliases = false;

    for g in grants {
        match g {
            GrantedCapability::VfsMount(m) => {
                m.validate(manifest_scope)?;
                match (m.scope, m.partition, m.mode) {
                    (VfsMountScope::AllSpaces, VfsMountPartition::Files, _) => {
                        has_all_files = true;
                        has_any_files = true;
                    }
                    (_, VfsMountPartition::Files, _) => {
                        has_any_files = true;
                    }
                    (VfsMountScope::AllSpaces, VfsMountPartition::OwnData, _) => {
                        has_all_own_data = true;
                    }
                    (VfsMountScope::AllSpaces, VfsMountPartition::Apps, _) => {
                        has_all_apps = true;
                    }
                    (VfsMountScope::AllSpaces, VfsMountPartition::EtcMembers, VfsMountMode::Rw) => {
                        has_all_etc_members = true;
                        has_all_etc_members_rw = true;
                        has_any_etc_members = true;
                    }
                    (VfsMountScope::AllSpaces, VfsMountPartition::EtcMembers, VfsMountMode::Ro) => {
                        has_all_etc_members = true;
                        has_any_etc_members = true;
                    }
                    (_, VfsMountPartition::EtcMembers, _) => {
                        has_any_etc_members = true;
                    }
                    (VfsMountScope::HomeSpace, VfsMountPartition::EtcMemberAliases, _) => {
                        has_aliases = true;
                    }
                    _ => {}
                }
            }
            GrantedCapability::IoHttp => has_http = true,
            GrantedCapability::DomainRead(DomainReadScope::AllSpaces) => {
                has_domain_read_all = true;
            }
            _ => {}
        }
    }

    if has_all_files && has_http {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(all_spaces, files)' with 'io:http'".into(),
        ));
    }
    if has_all_own_data && has_http {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(all_spaces, own_data)' with 'io:http'".into(),
        ));
    }
    if has_all_etc_members && has_http {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(all_spaces, etc_members)' with 'io:http'".into(),
        ));
    }
    if has_aliases && has_http {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(home_space, etc_member_aliases)' with 'io:http'".into(),
        ));
    }
    if has_domain_read_all && has_http {
        return Err(VfsError::InvalidInput(
            "cannot combine 'domain:read(all_spaces)' with 'io:http'".into(),
        ));
    }
    if has_all_files && has_all_own_data {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(all_spaces, files)' with 'vfs:mount(all_spaces, own_data)'"
                .into(),
        ));
    }
    if has_all_etc_members_rw && (has_any_files || has_all_apps) {
        return Err(VfsError::InvalidInput(
            "cannot combine writable 'vfs:mount(all_spaces, etc_members, rw)' with files or apps mounts".into(),
        ));
    }
    if has_all_apps && (has_any_files || has_all_own_data || has_any_etc_members || has_aliases) {
        return Err(VfsError::InvalidInput(
            "cannot combine 'vfs:mount(all_spaces, apps)' with files, cross-space own_data, etc_members, or etc_member_aliases mounts".into(),
        ));
    }
    Ok(())
}

/// Parses canonical capability grant key strings into strongly typed [`GrantedCapability`] values,
/// failing closed on any unknown or malformed grant key.
pub fn parse_capability_set<'a>(
    raw_keys: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<GrantedCapability>, VfsError> {
    let mut parsed = BTreeSet::new();
    for raw in raw_keys {
        let cap = GrantedCapability::parse_key(raw).ok_or_else(|| {
            VfsError::InvalidInput(format!("unknown or disallowed capability '{raw}'"))
        })?;
        parsed.insert(cap);
    }
    Ok(parsed)
}

pub fn validate_event_topic(topic: &str, allow_wildcard: bool) -> Result<(), VfsError> {
    let trimmed = topic.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EVENT_TOPIC_LEN || trimmed != topic {
        return Err(VfsError::InvalidInput(format!(
            "invalid event topic '{topic}'"
        )));
    }
    if trimmed == "*" {
        if allow_wildcard {
            return Ok(());
        }
        return Err(VfsError::InvalidInput(
            "wildcard '*' is only allowed when subscribing to topics".into(),
        ));
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
        return Err(VfsError::InvalidInput(format!(
            "invalid event topic '{topic}'"
        )));
    }
    let body = match trimmed.strip_suffix(".*") {
        Some(prefix) => {
            if !allow_wildcard || prefix.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "wildcard topic suffix '.*' not allowed here: '{topic}'"
                )));
            }
            prefix
        }
        None => trimmed,
    };
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/'))
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid characters in event topic '{topic}'"
        )));
    }
    Ok(())
}

pub fn topic_pattern_matches(pattern: &str, topic: &str) -> bool {
    if pattern == "*" || pattern == topic {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return topic == prefix || topic.starts_with(&format!("{prefix}."));
    }
    false
}

fn default_builder_contract() -> String {
    CONTRACT_BUILDER_STATIC.to_owned()
}

fn default_max_files() -> u32 {
    1
}

pub fn validate_package_id(id: &str) -> Result<(), VfsError> {
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_LEN {
        return Err(VfsError::InvalidInput(format!(
            "invalid reverse-DNS package id '{id}'"
        )));
    }
    let segments: Vec<&str> = id.split('.').collect();
    let min_segments = if is_reserved_system_package(id) { 2 } else { 3 };
    if segments.len() < min_segments {
        return Err(VfsError::InvalidInput(format!(
            "package id '{id}' must contain at least {min_segments} dot-separated segments"
        )));
    }
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || seg.starts_with('-') || seg.ends_with('-') {
            return Err(VfsError::InvalidInput(format!(
                "invalid package id segment '{seg}' in '{id}'"
            )));
        }
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return Err(VfsError::InvalidInput(format!(
                "empty package id segment in '{id}'"
            )));
        };
        let valid_first = if idx == 0 {
            first.is_ascii_lowercase()
        } else {
            first.is_ascii_lowercase() || first.is_ascii_digit()
        };
        if !valid_first || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid characters in package id '{id}'"
            )));
        }
    }
    Ok(())
}

pub fn is_reserved_system_package(id: &str) -> bool {
    id == "sys" || id.starts_with("sys.") || id == "core" || id.starts_with("core.")
}

pub fn validate_semver(raw: &str) -> Result<(), VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || trimmed.len() > 64 {
        return Err(VfsError::InvalidInput(format!(
            "invalid package version '{raw}'"
        )));
    }
    let core = trimmed.split_once('+').map_or(trimmed, |(left, _)| left);
    let core = core.split_once('-').map_or(core, |(left, _)| left);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(VfsError::InvalidInput(format!(
            "package version '{raw}' must follow SemVer MAJOR.MINOR.PATCH"
        )));
    }
    for part in parts {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid SemVer component '{part}' in '{raw}'"
            )));
        }
    }
    Ok(())
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates a static `io:http` host allowlist pattern:
/// - `"*"` (public HTTPS wildcard only; never authorizes loopback/local/private targets)
/// - Exact lowercase domain name (e.g. `api.openai.com`)
/// - Single-level subdomain wildcard `*.example.com` (at least 2 base labels)
pub fn validate_http_host_pattern(raw: &str) -> Result<String, VfsError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized == "*" {
        return Ok("*".to_owned());
    }
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.contains('/')
        || normalized.contains(':')
        || normalized.contains('@')
        || normalized.contains(' ')
        || normalized.ends_with('.')
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid HTTP host allowlist pattern '{raw}'"
        )));
    }
    let (is_wildcard, domain) = if let Some(rest) = normalized.strip_prefix("*.") {
        (true, rest)
    } else if normalized.contains('*') {
        return Err(VfsError::InvalidInput(format!(
            "unsupported wildcard host pattern '{raw}' (only '*' or single-level '*.example.com' allowed)"
        )));
    } else {
        (false, normalized.as_str())
    };
    if domain == "localhost" || domain.ends_with(".localhost") {
        return Err(VfsError::InvalidInput(format!(
            "loopback host '{raw}' cannot appear in static allowlist; use runtime host approval"
        )));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(VfsError::InvalidInput(format!(
            "HTTP host pattern '{raw}' must include at least two DNS labels"
        )));
    }
    if labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err(VfsError::InvalidInput(format!(
            "raw IP literal '{raw}' cannot appear in static HTTP host allowlist"
        )));
    }
    if !labels.iter().all(|l| is_valid_dns_label(l)) {
        return Err(VfsError::InvalidInput(format!(
            "invalid DNS label in HTTP host pattern '{raw}'"
        )));
    }
    if is_wildcard {
        Ok(format!("*.{domain}"))
    } else {
        Ok(domain.to_owned())
    }
}

/// Checks whether a normalized public hostname matches a validated static `hosts` allowlist pattern.
/// Single-level wildcard `*.example.com` matches `api.example.com` but NOT `example.com` or `a.b.example.com`.
pub fn http_host_matches_pattern(pattern: &str, host: &str) -> bool {
    let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host_norm.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(base) = pattern.strip_prefix("*.") {
        if let Some(prefix) = host_norm.strip_suffix(&format!(".{base}")) {
            return !prefix.is_empty() && !prefix.contains('.');
        }
        return false;
    }
    pattern == host_norm
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchType {
    #[default]
    Singleton,
    Specified,
    Multiton,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceRole {
    #[default]
    Toplevel,
    Layer,
    Embed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitKind {
    #[default]
    Surface,
    Service,
    Oneshot,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitActivation {
    #[default]
    Manual,
    OnDemand,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentTargetKind {
    #[default]
    File,
    Bundle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionMode {
    Foreground,
    Background,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionEffect {
    Read,
    /// Fail-closed default: omitted `effect` is always treated as `write`.
    #[default]
    Write,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionSpec {
    pub id: String,
    pub description: LocalizedText,
    pub mode: ActionMode,
    #[serde(default)]
    pub effect: ActionEffect,
    #[serde(default)]
    pub input_schema: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UnitTrigger {
    #[serde(rename_all = "camelCase")]
    Intent {
        id: String,
        #[serde(default)]
        target_kind: IntentTargetKind,
        #[serde(default)]
        actions: Vec<String>,
        #[serde(default)]
        mime_types: Vec<String>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default = "default_max_files")]
        max_files: u32,
    },
    ServiceConnect {
        contract: String,
    },
    VfsChange {
        mount: String,
    },
    #[serde(rename_all = "camelCase")]
    Timer {
        interval_secs: NonZeroU64,
    },
    Topic {
        topic: String,
    },
}

/// Single-track declarative capability grant in `package.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityGrantSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition: Option<VfsMountPartition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<VfsMountMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<SecurityActionGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<String>,
}

impl CapabilityGrantSpec {
    /// Expands a validated manifest capability entry into its canonical atomic [`GrantedCapability`] set.
    pub fn expanded_grants(&self) -> Result<Vec<GrantedCapability>, VfsError> {
        match self.id.as_str() {
            CAP_VFS_MOUNT => {
                let scope = self
                    .scope
                    .as_deref()
                    .and_then(VfsMountScope::parse)
                    .ok_or_else(|| {
                        VfsError::InvalidInput(
                            "vfs:mount requires valid scope ('current_space' | 'home_space' | 'all_spaces')".into(),
                        )
                    })?;
                let partition = self.partition.ok_or_else(|| {
                    VfsError::InvalidInput("vfs:mount requires valid partition".into())
                })?;
                let mode = self.mode.ok_or_else(|| {
                    VfsError::InvalidInput("vfs:mount requires mode ('ro' | 'rw')".into())
                })?;
                Ok(vec![GrantedCapability::VfsMount(VfsMountGrant {
                    scope,
                    partition,
                    mode,
                })])
            }
            CAP_DOMAIN_READ => {
                let raw = self.scope.as_deref().unwrap_or("app_children");
                let scope = DomainReadScope::parse(raw).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid domain:read scope '{raw}'"))
                })?;
                Ok(vec![GrantedCapability::DomainRead(scope)])
            }
            CAP_DOMAIN_MANAGE => {
                let raw = self.scope.as_deref().ok_or_else(|| {
                    VfsError::InvalidInput(
                        "domain:manage requires explicit scope ('app_children' | 'space_governance')".into(),
                    )
                })?;
                let scope = DomainManageScope::parse(raw).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid domain:manage scope '{raw}'"))
                })?;
                Ok(vec![GrantedCapability::DomainManage(scope)])
            }
            CAP_PUBSUB_WATCH => Ok(vec![GrantedCapability::PubsubWatch]),
            CAP_PUBSUB_EPHEMERAL => Ok(vec![GrantedCapability::PubsubEphemeral]),
            CAP_IO_HTTP => Ok(vec![GrantedCapability::IoHttp]),
            CAP_IO_MEDIA => {
                let raw = self.scope.as_deref().unwrap_or("microphone");
                let dev = MediaDeviceScope::parse(raw).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid io:media scope '{raw}'"))
                })?;
                Ok(vec![GrantedCapability::IoMedia(dev)])
            }
            CAP_IO_SHELL => Ok(vec![GrantedCapability::IoShell]),
            CAP_INTENT_OPEN => Ok(vec![GrantedCapability::IntentOpen]),
            CAP_INTENT_PICK_FILES => Ok(vec![GrantedCapability::IntentPickFiles]),
            CAP_INTENT_SAVE_AS => Ok(vec![GrantedCapability::IntentSaveAs]),
            CAP_INTENT_SET_HOST_ASSET => {
                if self.slots.is_empty() {
                    Ok(vec![GrantedCapability::IntentSetHostAsset(
                        SLOT_WORKBENCH_BACKDROP.to_owned(),
                    )])
                } else {
                    let mut out = Vec::with_capacity(self.slots.len());
                    for s in &self.slots {
                        out.push(GrantedCapability::IntentSetHostAsset(
                            validate_host_asset_slot(s)?,
                        ));
                    }
                    Ok(out)
                }
            }
            CAP_INTENT_SECURITY => {
                if self.actions.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "intent:security requires a non-empty actions list".into(),
                    ));
                }
                Ok(self
                    .actions
                    .iter()
                    .copied()
                    .map(GrantedCapability::IntentSecurity)
                    .collect())
            }
            CAP_SYS_WM => Ok(vec![GrantedCapability::SysWm]),
            CAP_SYS_PKG => {
                let raw = self.scope.as_deref().ok_or_else(|| {
                    VfsError::InvalidInput("sys:pkg requires scope ('read' | 'manage')".into())
                })?;
                let scope = PkgScope::parse(raw).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid sys:pkg scope '{raw}'"))
                })?;
                Ok(vec![GrantedCapability::SysPkg(scope)])
            }
            CAP_SYS_HOST => {
                let mut parsed = Vec::new();
                if let Some(ref single) = self.scope {
                    let s = HostCapabilityScope::parse(single).ok_or_else(|| {
                        VfsError::InvalidInput(format!("invalid sys:host scope '{single}'"))
                    })?;
                    parsed.push(GrantedCapability::SysHost(s));
                }
                for raw in &self.scopes {
                    let s = HostCapabilityScope::parse(raw).ok_or_else(|| {
                        VfsError::InvalidInput(format!("invalid sys:host scope '{raw}'"))
                    })?;
                    parsed.push(GrantedCapability::SysHost(s));
                }
                if parsed.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "sys:host requires at least one scope".into(),
                    ));
                }
                Ok(parsed)
            }
            CAP_SYS_SPACES => {
                let raw = self.scope.as_deref().unwrap_or("read");
                if raw != "read" {
                    return Err(VfsError::InvalidInput(format!(
                        "invalid sys:spaces scope '{raw}' (expected 'read')"
                    )));
                }
                Ok(vec![GrantedCapability::SysSpacesRead])
            }
            CAP_SYS_SERVICE => {
                let raw = self.scope.as_deref().unwrap_or("background");
                if raw != "background" {
                    return Err(VfsError::InvalidInput(format!(
                        "invalid sys:service scope '{raw}' (expected 'background')"
                    )));
                }
                Ok(vec![GrantedCapability::SysServiceBackground])
            }
            CAP_ACTIONS_INVOKE => Ok(vec![GrantedCapability::ActionsInvoke]),
            other => Err(VfsError::InvalidInput(format!(
                "unknown or disallowed capability '{other}'"
            ))),
        }
    }

    pub fn current_space_files_mount(&self) -> Option<RequestedMount> {
        if self.id != CAP_VFS_MOUNT {
            return None;
        }
        if self.scope.as_deref() != Some("current_space")
            || self.partition != Some(VfsMountPartition::Files)
        {
            return None;
        }
        Some(RequestedMount {
            mount_point: self
                .mount_point
                .clone()
                .unwrap_or_else(|| "/space".to_owned()),
            space_subpath: self.subpath.clone().unwrap_or_else(|| "/".to_owned()),
            writable: self.mode == Some(VfsMountMode::Rw),
            reason: self.reason.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
    #[serde(default)]
    pub reason: Option<LocalizedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApprovedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileHandlerSpec {
    pub id: String,
    #[serde(default)]
    pub target_kind: IntentTargetKind,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default = "default_max_files")]
    pub max_files: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub id: String,
    pub entry: String,
    #[serde(default)]
    pub triggers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnitSpec {
    pub id: String,
    #[serde(default)]
    pub kind: UnitKind,
    pub entry: String,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_type: LaunchType,
    #[serde(default)]
    pub role: SurfaceRole,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub activation: UnitActivation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityGrantSpec>,
    #[serde(default)]
    pub triggers: Vec<UnitTrigger>,
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
    #[serde(default)]
    pub wants: Vec<String>,
    #[serde(default)]
    pub after: Vec<String>,
}

impl UnitSpec {
    pub fn granted_capabilities(&self) -> Result<BTreeSet<GrantedCapability>, VfsError> {
        let mut out = BTreeSet::new();
        for cap in &self.capabilities {
            for grant in cap.expanded_grants()? {
                out.insert(grant);
            }
        }
        Ok(out)
    }

    pub fn capability_keys(&self) -> Vec<String> {
        self.granted_capabilities()
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.to_key())
            .collect()
    }

    pub fn http_hosts(&self) -> Vec<String> {
        self.capabilities
            .iter()
            .filter(|c| c.id == CAP_IO_HTTP)
            .flat_map(|c| c.hosts.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn requested_mounts(&self) -> Vec<RequestedMount> {
        self.capabilities
            .iter()
            .filter_map(CapabilityGrantSpec::current_space_files_mount)
            .collect()
    }

    pub fn has_own_data_mount(&self) -> Option<VfsMountMode> {
        let mut best: Option<VfsMountMode> = None;
        for cap in &self.capabilities {
            if let Ok(grants) = cap.expanded_grants() {
                for grant in grants {
                    if let GrantedCapability::VfsMount(VfsMountGrant {
                        scope: VfsMountScope::CurrentSpace,
                        partition: VfsMountPartition::OwnData,
                        mode,
                    }) = grant
                    {
                        best = Some(match best {
                            Some(prev) => prev.max(mode),
                            None => mode,
                        });
                    }
                }
            }
        }
        best
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppBuildSpec {
    #[serde(default = "default_builder_contract")]
    pub builder: String,
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
struct RawPackageJson {
    name: String,
    version: String,
    #[serde(rename = "spaceApp")]
    space_app: RawSpaceAppBlock,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUnitSpec {
    id: String,
    #[serde(default)]
    kind: UnitKind,
    entry: String,
    #[serde(default)]
    ui_kit: bool,
    #[serde(default)]
    launch_type: LaunchType,
    #[serde(default)]
    role: SurfaceRole,
    #[serde(default)]
    exported: Option<bool>,
    #[serde(default)]
    activation: Option<UnitActivation>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    max_duration_secs: Option<u64>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    capabilities: Vec<CapabilityGrantSpec>,
    #[serde(default)]
    triggers: Vec<UnitTrigger>,
    #[serde(default)]
    actions: Vec<ActionSpec>,
    #[serde(default)]
    wants: Vec<String>,
    #[serde(default)]
    after: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSpaceAppBlock {
    schema_version: SchemaVersionV1,
    display_name: LocalizedText,
    #[serde(default)]
    description: Option<LocalizedText>,
    icon: String,
    #[serde(default)]
    scope: DomainKind,
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    ui_kit: Option<bool>,
    #[serde(default)]
    launch_type: Option<LaunchType>,
    #[serde(default)]
    role: Option<SurfaceRole>,
    #[serde(default)]
    exported: Option<bool>,
    #[serde(default)]
    provides: Option<Vec<String>>,
    #[serde(default)]
    capabilities: Option<Vec<CapabilityGrantSpec>>,
    #[serde(default)]
    triggers: Option<Vec<UnitTrigger>>,
    #[serde(default)]
    actions: Option<Vec<ActionSpec>>,
    #[serde(default)]
    units: Option<Vec<RawUnitSpec>>,
    #[serde(default)]
    build: Option<AppBuildSpec>,
}

/// Normalized in-memory application manifest parsed strictly from `package.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppManifest {
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    pub id: String,
    pub name: LocalizedText,
    pub version: String,
    pub icon: String,
    #[serde(default)]
    pub scope: DomainKind,
    #[serde(default)]
    pub description: Option<LocalizedText>,
    pub entry: String,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_type: LaunchType,
    pub units: Vec<UnitSpec>,
    #[serde(default)]
    pub build: Option<AppBuildSpec>,
    // Derived summary caches for convenient callers:
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub requested_mounts: Vec<RequestedMount>,
    #[serde(default)]
    pub file_handlers: Vec<FileHandlerSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

fn normalize_handler_extensions(exts: Vec<String>) -> Vec<String> {
    exts.into_iter()
        .map(|ext| {
            let trimmed = ext.trim().to_ascii_lowercase();
            if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{trimmed}")
            }
        })
        .filter(|ext| ext.len() > 1)
        .collect()
}

fn normalize_lowercase_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn detect_unit_cycles(units: &[UnitSpec]) -> Result<(), VfsError> {
    let unit_ids: BTreeSet<&str> = units.iter().map(|u| u.id.as_str()).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for u in units {
        let mut deps = Vec::new();
        for dep in u.wants.iter().chain(u.after.iter()) {
            let trimmed = dep.trim();
            if trimmed.is_empty() || !unit_ids.contains(trimmed) {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{}' references unknown dependency '{}'",
                    u.id, dep
                )));
            }
            if trimmed == u.id {
                return Err(VfsError::InvalidInput(format!(
                    "cyclic unit dependency on '{}'",
                    u.id
                )));
            }
            deps.push(trimmed);
        }
        adj.insert(u.id.as_str(), deps);
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    fn visit<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), VfsError> {
        match state.get(node).copied().unwrap_or(0) {
            1 => return Err(VfsError::InvalidInput("cyclic unit dependency".into())),
            2 => return Ok(()),
            _ => {}
        }
        state.insert(node, 1);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                visit(next, adj, state)?;
            }
        }
        state.insert(node, 2);
        Ok(())
    }

    for u in units {
        visit(u.id.as_str(), &adj, &mut state)?;
    }
    Ok(())
}

fn validate_unit_id(id: &str) -> Result<(), VfsError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid unit id '{id}' (must match [a-z0-9_-]{{1,64}})"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct AllowedCapFields {
    scope: bool,
    scopes: bool,
    vfs_fields: bool,
    hosts: bool,
    actions: bool,
    slots: bool,
}

impl AllowedCapFields {
    const NONE: Self = Self {
        scope: false,
        scopes: false,
        vfs_fields: false,
        hosts: false,
        actions: false,
        slots: false,
    };
}

fn reject_unexpected_fields(
    cap: &CapabilityGrantSpec,
    unit_id: &str,
    allowed: AllowedCapFields,
) -> Result<(), VfsError> {
    if !allowed.scope && cap.scope.is_some() {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept 'scope'",
            cap.id
        )));
    }
    if !allowed.scopes && !cap.scopes.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept 'scopes'",
            cap.id
        )));
    }
    if !allowed.vfs_fields
        && (cap.partition.is_some()
            || cap.mode.is_some()
            || cap.subpath.is_some()
            || cap.mount_point.is_some())
    {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept vfs mount fields",
            cap.id
        )));
    }
    if !allowed.hosts && !cap.hosts.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept 'hosts'",
            cap.id
        )));
    }
    if !allowed.actions && !cap.actions.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept 'actions'",
            cap.id
        )));
    }
    if !allowed.slots && !cap.slots.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "unit '{unit_id}' capability '{}' does not accept 'slots'",
            cap.id
        )));
    }
    Ok(())
}

fn validate_and_normalize_capability(
    cap: &mut CapabilityGrantSpec,
    unit_kind: UnitKind,
    unit_id: &str,
    manifest_scope: DomainKind,
    seen_mount_subpaths: &mut BTreeMap<String, String>,
) -> Result<Vec<GrantedCapability>, VfsError> {
    cap.id = cap.id.trim().to_owned();
    if let Some(ref mut s) = cap.scope {
        *s = s.trim().to_owned();
    }
    cap.reason = match cap.reason.take() {
        Some(raw) => Some(validate_and_normalize_localized_text(
            raw,
            &format!("unit '{unit_id}' capability '{}'.reason", cap.id),
        )?),
        None => None,
    };

    match cap.id.as_str() {
        CAP_VFS_MOUNT => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    vfs_fields: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let grants = cap.expanded_grants()?;
            let Some(GrantedCapability::VfsMount(mount)) = grants.first().cloned() else {
                return Err(VfsError::InvalidInput("invalid vfs:mount grant".into()));
            };
            mount.validate(manifest_scope)?;
            if mount.scope == VfsMountScope::CurrentSpace
                && mount.partition == VfsMountPartition::Files
            {
                let raw_mp = cap.mount_point.as_deref().unwrap_or("/space");
                let raw_sub = cap.subpath.as_deref().unwrap_or("/");
                let mp = validate_app_mount_point(raw_mp)?;
                let sub = VfsPath::parse(raw_sub)?;
                cap.mount_point = Some(mp.as_str().to_owned());
                cap.subpath = Some(sub.as_str().to_owned());
                if let Some(prev_sub) = seen_mount_subpaths.get(mp.as_str()) {
                    if prev_sub != sub.as_str() {
                        return Err(VfsError::InvalidInput(format!(
                            "conflicting mountPoint '{}' maps to both '{}' and '{}'",
                            mp.as_str(),
                            prev_sub,
                            sub.as_str()
                        )));
                    }
                } else {
                    seen_mount_subpaths.insert(mp.as_str().to_owned(), sub.as_str().to_owned());
                }
            } else if cap.subpath.is_some() || cap.mount_point.is_some() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:mount({}, {}) does not accept custom subpath or mountPoint",
                    mount.scope.as_str(),
                    mount.partition.as_str()
                )));
            }
        }
        CAP_DOMAIN_READ => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().unwrap_or("app_children");
            let scope = DomainReadScope::parse(raw).ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' domain:read has unsupported scope '{raw}'"
                ))
            })?;
            cap.scope = Some(scope.as_str().to_owned());
        }
        CAP_DOMAIN_MANAGE => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' domain:manage requires explicit scope ('app_children' | 'space_governance')"
                ))
            })?;
            let scope = DomainManageScope::parse(raw).ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' domain:manage has unsupported scope '{raw}'"
                ))
            })?;
            cap.scope = Some(scope.as_str().to_owned());
        }
        CAP_IO_HTTP => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    hosts: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            if cap.hosts.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_IO_HTTP}' requires a non-empty hosts allowlist"
                )));
            }
            let mut normalized_hosts = BTreeSet::new();
            for raw_host in &cap.hosts {
                normalized_hosts.insert(validate_http_host_pattern(raw_host)?);
            }
            cap.hosts = normalized_hosts.into_iter().collect();
        }
        CAP_IO_MEDIA => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().unwrap_or("microphone");
            let dev = MediaDeviceScope::parse(raw).ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' io:media has unsupported scope '{raw}'"
                ))
            })?;
            cap.scope = Some(dev.as_str().to_owned());
        }
        CAP_INTENT_SET_HOST_ASSET => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    slots: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            if cap.slots.is_empty() {
                cap.slots = vec![SLOT_WORKBENCH_BACKDROP.to_owned()];
            } else {
                let mut norm = BTreeSet::new();
                for s in &cap.slots {
                    norm.insert(validate_host_asset_slot(s)?);
                }
                cap.slots = norm.into_iter().collect();
            }
        }
        CAP_INTENT_SECURITY => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    actions: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            if cap.actions.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_INTENT_SECURITY}' requires a non-empty actions array"
                )));
            }
            let norm: BTreeSet<SecurityActionGroup> = cap.actions.iter().copied().collect();
            cap.actions = norm.into_iter().collect();
        }
        CAP_SYS_PKG => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:pkg requires scope ('read' | 'manage')"
                ))
            })?;
            let scope = PkgScope::parse(raw).ok_or_else(|| {
                VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:pkg has unsupported scope '{raw}'"
                ))
            })?;
            cap.scope = Some(scope.as_str().to_owned());
        }
        CAP_SYS_HOST => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    scopes: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            if cap.scope.is_some() && !cap.scopes.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:host cannot specify both 'scope' and 'scopes'"
                )));
            }
            let mut norm = BTreeSet::new();
            if let Some(ref single) = cap.scope {
                let s = HostCapabilityScope::parse(single).ok_or_else(|| {
                    VfsError::InvalidInput(format!(
                        "unit '{unit_id}' sys:host has unsupported scope '{single}'"
                    ))
                })?;
                norm.insert(s);
                cap.scope = None;
            }
            for raw in &cap.scopes {
                let s = HostCapabilityScope::parse(raw.trim()).ok_or_else(|| {
                    VfsError::InvalidInput(format!(
                        "unit '{unit_id}' sys:host has unsupported scope '{raw}'"
                    ))
                })?;
                norm.insert(s);
            }
            if norm.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:host requires at least one scope"
                )));
            }
            cap.scopes = norm.into_iter().map(|s| s.as_str().to_owned()).collect();
        }
        CAP_SYS_SPACES => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().unwrap_or("read");
            if raw != "read" {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:spaces only supports scope 'read', got '{raw}'"
                )));
            }
            cap.scope = Some("read".to_owned());
        }
        CAP_SYS_SERVICE => {
            reject_unexpected_fields(
                cap,
                unit_id,
                AllowedCapFields {
                    scope: true,
                    ..AllowedCapFields::NONE
                },
            )?;
            let raw = cap.scope.as_deref().unwrap_or("background");
            if raw != "background" {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' sys:service only supports scope 'background', got '{raw}'"
                )));
            }
            cap.scope = Some("background".to_owned());
        }
        CAP_PUBSUB_WATCH
        | CAP_PUBSUB_EPHEMERAL
        | CAP_IO_SHELL
        | CAP_INTENT_OPEN
        | CAP_INTENT_PICK_FILES
        | CAP_INTENT_SAVE_AS
        | CAP_SYS_WM
        | CAP_ACTIONS_INVOKE => {
            reject_unexpected_fields(cap, unit_id, AllowedCapFields::NONE)?;
        }
        other => {
            return Err(VfsError::InvalidInput(format!(
                "unit '{unit_id}' declares unknown or disallowed capability '{other}'"
            )));
        }
    }

    let grants = cap.expanded_grants()?;
    for grant in &grants {
        if unit_kind != UnitKind::Surface && grant.is_ui_or_control_plane() {
            return Err(VfsError::InvalidInput(format!(
                "headless unit '{unit_id}' cannot request UI/control-plane capability '{grant}'"
            )));
        }
        if grant.tier() == CapabilityTier::Tier2 && cap.reason.is_none() {
            return Err(VfsError::InvalidInput(format!(
                "unit '{unit_id}' tier-2 capability '{grant}' requires a non-empty localized reason"
            )));
        }
    }
    Ok(grants)
}

impl AppManifest {
    /// Strictly parses and validates a package's single-source-of-truth `package.json`.
    pub fn parse_validated(
        bytes: &[u8],
        expected_id: &str,
        allow_reserved_system: bool,
    ) -> Result<Self, VfsError> {
        let raw: RawPackageJson = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::InvalidInput(format!("invalid package.json: {e}")))?;

        let block = raw.space_app;
        let has_single_unit_fields = block.entry.is_some()
            || block.ui_kit.is_some()
            || block.launch_type.is_some()
            || block.role.is_some()
            || block.exported.is_some()
            || block.provides.is_some()
            || block.capabilities.is_some()
            || block.triggers.is_some()
            || block.actions.is_some();

        let units: Vec<UnitSpec> = match block.units {
            Some(raw_units) => {
                if has_single_unit_fields {
                    return Err(VfsError::InvalidInput(
                        "package.json spaceApp block cannot combine top-level single-unit fields with 'units'"
                            .into(),
                    ));
                }
                if raw_units.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "package.json spaceApp.units must not be empty".into(),
                    ));
                }
                let mut primary_surface_seen = false;
                raw_units
                    .into_iter()
                    .map(|u| {
                        let default_exported =
                            if u.kind == UnitKind::Surface && !primary_surface_seen {
                                primary_surface_seen = true;
                                true
                            } else {
                                false
                            };
                        let default_activation = match u.kind {
                            UnitKind::Surface => UnitActivation::Manual,
                            UnitKind::Service | UnitKind::Oneshot => UnitActivation::OnDemand,
                        };
                        UnitSpec {
                            id: u.id,
                            kind: u.kind,
                            entry: u.entry,
                            ui_kit: u.ui_kit,
                            launch_type: u.launch_type,
                            role: u.role,
                            exported: u.exported.unwrap_or(default_exported),
                            activation: u.activation.unwrap_or(default_activation),
                            idle_timeout_secs: u.idle_timeout_secs,
                            max_duration_secs: u.max_duration_secs,
                            provides: u.provides,
                            capabilities: u.capabilities,
                            triggers: u.triggers,
                            actions: u.actions,
                            wants: u.wants,
                            after: u.after,
                        }
                    })
                    .collect()
            }
            None => {
                let entry = block.entry.ok_or_else(|| {
                    VfsError::InvalidInput(
                        "package.json spaceApp block must declare either 'units' or top-level 'entry'"
                            .into(),
                    )
                })?;
                vec![UnitSpec {
                    id: "main".to_owned(),
                    kind: UnitKind::Surface,
                    entry,
                    ui_kit: block.ui_kit.unwrap_or(false),
                    launch_type: block.launch_type.unwrap_or(LaunchType::Singleton),
                    role: block.role.unwrap_or(SurfaceRole::Toplevel),
                    exported: block.exported.unwrap_or(true),
                    activation: UnitActivation::Manual,
                    idle_timeout_secs: None,
                    max_duration_secs: None,
                    provides: block.provides.unwrap_or_default(),
                    capabilities: block.capabilities.unwrap_or_default(),
                    triggers: block.triggers.unwrap_or_default(),
                    actions: block.actions.unwrap_or_default(),
                    wants: Vec::new(),
                    after: Vec::new(),
                }]
            }
        };

        let manifest = Self {
            schema_version: block.schema_version,
            id: raw.name,
            name: block.display_name,
            version: raw.version,
            icon: block.icon,
            scope: block.scope,
            description: block.description,
            entry: String::new(),
            ui_kit: false,
            launch_type: LaunchType::Singleton,
            units,
            build: block.build,
            capabilities: Vec::new(),
            requested_mounts: Vec::new(),
            file_handlers: Vec::new(),
            services: Vec::new(),
        };
        manifest.validate_for_package(expected_id, allow_reserved_system)
    }

    pub fn validate_for_package(
        mut self,
        expected_id: &str,
        allow_reserved_system: bool,
    ) -> Result<Self, VfsError> {
        validate_package_id(expected_id)?;
        if !allow_reserved_system && is_reserved_system_package(expected_id) {
            return Err(VfsError::PermissionDenied);
        }

        let trimmed_id = self.id.trim();
        if trimmed_id != expected_id {
            return Err(VfsError::InvalidInput(format!(
                "package.json name '{trimmed_id}' must match directory name '{expected_id}'"
            )));
        }
        self.id = expected_id.to_owned();

        validate_semver(&self.version)?;

        self.name = validate_and_normalize_localized_text(
            std::mem::take(&mut self.name),
            "package.json spaceApp.displayName",
        )?;
        self.description = match self.description.take() {
            Some(desc) => Some(validate_and_normalize_localized_text(
                desc,
                "package.json spaceApp.description",
            )?),
            None => None,
        };

        self.icon = self.icon.trim().to_owned();
        if self.icon.is_empty() {
            return Err(VfsError::InvalidInput(
                "package.json spaceApp.icon is required and must not be empty".into(),
            ));
        }
        let icon_path = VfsPath::parse("/app")?.join(&self.icon)?;
        let ext =
            super::content_type::normalize_extension(icon_path.file_name().unwrap_or_default());
        if !matches!(ext.as_str(), ".svg" | ".png" | ".webp") {
            return Err(VfsError::InvalidInput(format!(
                "unsupported package icon extension '{}' (expected .svg, .png, or .webp)",
                self.icon
            )));
        }

        if let Some(ref build) = self.build {
            if build.builder.trim().is_empty() {
                return Err(VfsError::InvalidInput(
                    "package.json spaceApp.build.builder must not be empty".into(),
                ));
            }
            for entry in &build.entries {
                let _ = VfsPath::parse("/app")?.join(entry)?;
            }
        }

        if self.units.is_empty() {
            return Err(VfsError::InvalidInput(
                "package must define at least one unit".into(),
            ));
        }

        let mut seen_units = BTreeSet::new();
        let mut seen_mount_subpaths: BTreeMap<String, String> = BTreeMap::new();
        let mut pkg_grants = BTreeSet::new();
        let manifest_scope = self.scope;

        for unit in &mut self.units {
            unit.id = unit.id.trim().to_owned();
            validate_unit_id(&unit.id)?;
            if !seen_units.insert(unit.id.clone()) {
                return Err(VfsError::InvalidInput(format!(
                    "duplicate unit id '{}'",
                    unit.id
                )));
            }
            if unit.entry.trim().is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{}' entry must not be empty",
                    unit.id
                )));
            }
            let _ = VfsPath::parse("/app")?.join(&unit.entry)?;

            match unit.kind {
                UnitKind::Surface => {}
                UnitKind::Service => {
                    if unit.activation != UnitActivation::OnDemand {
                        return Err(VfsError::InvalidInput(format!(
                            "service unit '{}' must use on_demand activation",
                            unit.id
                        )));
                    }
                    let timeout = unit
                        .idle_timeout_secs
                        .unwrap_or(DEFAULT_SERVICE_IDLE_TIMEOUT_SECS);
                    if timeout == 0 || timeout > MAX_SERVICE_IDLE_TIMEOUT_SECS {
                        return Err(VfsError::InvalidInput(format!(
                            "service unit '{}' idleTimeoutSecs must be within 1..={MAX_SERVICE_IDLE_TIMEOUT_SECS}",
                            unit.id
                        )));
                    }
                    unit.idle_timeout_secs = Some(timeout);
                }
                UnitKind::Oneshot => {
                    let max_dur = unit.max_duration_secs.unwrap_or(MAX_ONESHOT_DURATION_SECS);
                    if max_dur == 0 || max_dur > MAX_ONESHOT_DURATION_SECS {
                        return Err(VfsError::InvalidInput(format!(
                            "oneshot unit '{}' maxDurationSecs must be within 1..={MAX_ONESHOT_DURATION_SECS}",
                            unit.id
                        )));
                    }
                    unit.max_duration_secs = Some(max_dur);
                }
            }

            let mut unit_grants = BTreeSet::new();
            let mut unit_mount_points = BTreeSet::new();
            for cap in &mut unit.capabilities {
                let grants = validate_and_normalize_capability(
                    cap,
                    unit.kind,
                    &unit.id,
                    manifest_scope,
                    &mut seen_mount_subpaths,
                )?;
                let is_custom_files_mount = cap.current_space_files_mount().is_some();
                if let Some(rm) = cap.current_space_files_mount()
                    && !unit_mount_points.insert(rm.mount_point.clone())
                {
                    return Err(VfsError::InvalidInput(format!(
                        "unit '{}' declares duplicate mountPoint '{}'",
                        unit.id, rm.mount_point
                    )));
                }
                for g in grants {
                    if !is_custom_files_mount && !unit_grants.insert(g.clone()) {
                        return Err(VfsError::InvalidInput(format!(
                            "unit '{}' declares duplicate capability '{g}'",
                            unit.id
                        )));
                    }
                    unit_grants.insert(g.clone());
                    pkg_grants.insert(g);
                }
            }
            validate_capability_mutual_exclusion(&unit_grants, manifest_scope)?;

            unit.provides = unit
                .provides
                .iter()
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect();

            for trigger in &mut unit.triggers {
                match trigger {
                    UnitTrigger::Intent {
                        id,
                        actions,
                        mime_types,
                        extensions,
                        max_files,
                        ..
                    } => {
                        if id.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "intent trigger id must not be empty".into(),
                            ));
                        }
                        if *max_files == 0 {
                            return Err(VfsError::InvalidInput(
                                "intent trigger maxFiles must be >= 1".into(),
                            ));
                        }
                        *actions = normalize_lowercase_list(std::mem::take(actions));
                        *mime_types = normalize_lowercase_list(std::mem::take(mime_types));
                        *extensions = normalize_handler_extensions(std::mem::take(extensions));
                    }
                    UnitTrigger::ServiceConnect { contract } => {
                        if contract.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "service_connect trigger requires contract".into(),
                            ));
                        }
                    }
                    UnitTrigger::VfsChange { mount } => {
                        if mount.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "vfs_change trigger requires mount".into(),
                            ));
                        }
                    }
                    UnitTrigger::Timer { interval_secs } => {
                        if interval_secs.get() < MIN_TIMER_TRIGGER_INTERVAL_SECS {
                            return Err(VfsError::InvalidInput(format!(
                                "unit '{}' timer intervalSecs must be >= {MIN_TIMER_TRIGGER_INTERVAL_SECS}",
                                unit.id
                            )));
                        }
                    }
                    UnitTrigger::Topic { topic } => {
                        let normalized = topic.trim().to_owned();
                        validate_event_topic(&normalized, true)?;
                        *topic = normalized;
                    }
                }
            }

            let mut seen_actions = BTreeSet::new();
            for action in &mut unit.actions {
                action.id = action.id.trim().to_owned();
                if action.id.is_empty() || !seen_actions.insert(action.id.clone()) {
                    return Err(VfsError::InvalidInput(format!(
                        "unit '{}' action id '{}' must be non-empty and unique",
                        unit.id, action.id
                    )));
                }
                action.description = validate_and_normalize_localized_text(
                    std::mem::take(&mut action.description),
                    &format!("unit '{}' action '{}'.description", unit.id, action.id),
                )?;
                if unit.kind == UnitKind::Surface && action.mode == ActionMode::Background {
                    return Err(VfsError::InvalidInput(format!(
                        "surface unit '{}' cannot declare background action '{}'",
                        unit.id, action.id
                    )));
                }
            }
        }

        detect_unit_cycles(&self.units)?;
        validate_capability_mutual_exclusion(&pkg_grants, manifest_scope)?;

        if let Some(primary) = self.primary_surface_unit().cloned() {
            self.entry = primary.entry;
            self.ui_kit = primary.ui_kit;
            self.launch_type = primary.launch_type;
        } else {
            self.entry = self.units[0].entry.clone();
            self.ui_kit = false;
            self.launch_type = self.units[0].launch_type;
        }
        self.capabilities = pkg_grants.into_iter().map(|g| g.to_key()).collect();
        self.requested_mounts = self.all_requested_mounts();
        self.file_handlers = self.derived_file_handlers();
        self.services = self.derived_services();

        Ok(self)
    }

    pub fn primary_surface_unit(&self) -> Option<&UnitSpec> {
        self.units
            .iter()
            .find(|u| u.kind == UnitKind::Surface)
            .or_else(|| self.units.first())
    }

    pub fn unit(&self, unit_id: &str) -> Option<&UnitSpec> {
        self.units.iter().find(|u| u.id == unit_id)
    }

    pub fn provides_contract(&self, contract: &str) -> bool {
        self.units
            .iter()
            .any(|u| u.provides.iter().any(|p| p == contract))
    }

    pub fn all_provides(&self) -> Vec<String> {
        self.units
            .iter()
            .flat_map(|u| u.provides.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn all_capabilities(&self) -> Vec<String> {
        let mut keys = BTreeSet::new();
        for unit in &self.units {
            for k in unit.capability_keys() {
                keys.insert(k);
            }
        }
        keys.into_iter().collect()
    }

    pub fn capability_reasons(&self) -> BTreeMap<String, LocalizedText> {
        let mut out = BTreeMap::new();
        for cap in self.units.iter().flat_map(|u| u.capabilities.iter()) {
            let Some(ref reason) = cap.reason else {
                continue;
            };
            if let Ok(grants) = cap.expanded_grants() {
                for g in grants {
                    out.entry(g.to_key()).or_insert_with(|| reason.clone());
                }
            }
        }
        out
    }

    pub fn all_requested_mounts(&self) -> Vec<RequestedMount> {
        let mut by_mp: BTreeMap<String, RequestedMount> = BTreeMap::new();
        for m in self.units.iter().flat_map(UnitSpec::requested_mounts) {
            by_mp
                .entry(m.mount_point.clone())
                .and_modify(|prev| {
                    prev.writable |= m.writable;
                })
                .or_insert(m);
        }
        by_mp.into_values().collect()
    }

    pub fn derived_file_handlers(&self) -> Vec<FileHandlerSpec> {
        let mut out = Vec::new();
        for unit in &self.units {
            if unit.kind != UnitKind::Surface {
                continue;
            }
            for trig in &unit.triggers {
                if let UnitTrigger::Intent {
                    id,
                    target_kind,
                    actions,
                    mime_types,
                    extensions,
                    max_files,
                } = trig
                {
                    out.push(FileHandlerSpec {
                        id: id.clone(),
                        target_kind: *target_kind,
                        actions: actions.clone(),
                        mime_types: mime_types.clone(),
                        extensions: extensions.clone(),
                        max_files: *max_files,
                    });
                }
            }
        }
        out
    }

    pub fn service_units(&self) -> Vec<&UnitSpec> {
        self.units
            .iter()
            .filter(|u| u.kind == UnitKind::Service)
            .collect()
    }

    pub fn derived_services(&self) -> Vec<ServiceSpec> {
        self.service_units()
            .into_iter()
            .map(|unit| {
                let triggers: Vec<String> = unit
                    .triggers
                    .iter()
                    .map(|t| match t {
                        UnitTrigger::Intent { id, .. } => format!("intent:{id}"),
                        UnitTrigger::ServiceConnect { contract } => {
                            format!("service_connect:{contract}")
                        }
                        UnitTrigger::VfsChange { mount } => format!("vfs_change:{mount}"),
                        UnitTrigger::Timer { interval_secs } => format!("timer:{interval_secs}s"),
                        UnitTrigger::Topic { topic } => format!("topic:{topic}"),
                    })
                    .collect();
                ServiceSpec {
                    id: unit.id.clone(),
                    entry: unit.entry.clone(),
                    triggers,
                }
            })
            .collect()
    }

    /// Computes a deterministic BLAKE3 digest binding a `PackageRevision` (`tree_hash_hex`)
    /// together with the complete structured permission surface (every unit's approved atomic
    /// grants, HTTP host allowlists, and approved `current_space/files` mounts).
    pub fn compute_permission_set_hash(
        &self,
        package_revision_hex: &str,
        approved_capabilities: &[String],
        approved_mounts: &[ApprovedMount],
    ) -> String {
        let approved_cap_set: BTreeSet<&str> =
            approved_capabilities.iter().map(String::as_str).collect();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"spacekernel/permission-set/v1\0");
        hasher.update(package_revision_hex.as_bytes());
        hasher.update(b"\0");
        hasher.update(match self.scope {
            DomainKind::Space => b"space\0",
            DomainKind::Home => b"home\0",
        });

        let mut sorted_units: Vec<&UnitSpec> = self.units.iter().collect();
        sorted_units.sort_by(|a, b| a.id.cmp(&b.id));
        for unit in sorted_units {
            hasher.update(b"U\0");
            hasher.update(unit.id.as_bytes());
            hasher.update(if unit.exported { b":exp\0" } else { b":int\0" });

            let mut unit_grant_keys: BTreeSet<String> = BTreeSet::new();
            if let Ok(grants) = unit.granted_capabilities() {
                for g in grants {
                    let key = g.to_key();
                    if approved_cap_set.contains(key.as_str()) {
                        unit_grant_keys.insert(key);
                    }
                }
            }
            for key in &unit_grant_keys {
                hasher.update(b"G:");
                hasher.update(key.as_bytes());
                hasher.update(b"\0");
            }
            if unit_grant_keys.contains(CAP_IO_HTTP) {
                hasher.update(b"H:[");
                for h in unit.http_hosts() {
                    hasher.update(h.as_bytes());
                    hasher.update(b",");
                }
                hasher.update(b"]\0");
            }
        }

        let mut sorted_mounts: Vec<(&str, &str, bool)> = approved_mounts
            .iter()
            .map(|m| (m.mount_point.as_str(), m.space_subpath.as_str(), m.writable))
            .collect();
        sorted_mounts.sort();
        for (mp, sub, w) in sorted_mounts {
            hasher.update(b"M:");
            hasher.update(mp.as_bytes());
            hasher.update(b"=");
            hasher.update(sub.as_bytes());
            hasher.update(if w { b":rw\0" } else { b":ro\0" });
        }

        hex::encode(hasher.finalize().as_bytes())
    }

    /// Returns `true` when `incoming` widens any unit's structured capabilities (checked by
    /// partial order [`GrantedCapability::is_covered_by`]), static HTTP host allowlists,
    /// `exported` exposure, or `current_space/files` mount subpaths relative to `self`.
    pub fn has_expanded_permissions(&self, incoming: &Self) -> bool {
        if self.scope != incoming.scope {
            return true;
        }
        let prev_units: BTreeMap<&str, &UnitSpec> =
            self.units.iter().map(|u| (u.id.as_str(), u)).collect();
        for inc_unit in &incoming.units {
            let Ok(inc_grants) = inc_unit.granted_capabilities() else {
                return true;
            };
            let inc_mounts = inc_unit.requested_mounts();
            let inc_has_any_grant = !inc_grants.is_empty() || !inc_mounts.is_empty();
            let Some(old_unit) = prev_units.get(inc_unit.id.as_str()) else {
                let inc_has_non_intent_trigger = inc_unit
                    .triggers
                    .iter()
                    .any(|t| !matches!(t, UnitTrigger::Intent { .. }));
                if inc_has_any_grant
                    || inc_unit.kind != UnitKind::Surface
                    || inc_unit.exported
                    || !inc_unit.provides.is_empty()
                    || inc_has_non_intent_trigger
                {
                    return true;
                }
                continue;
            };
            if old_unit.kind != inc_unit.kind {
                return true;
            }
            if !old_unit.exported
                && inc_unit.exported
                && (inc_has_any_grant || !inc_unit.provides.is_empty())
            {
                return true;
            }
            if inc_unit.exported
                && inc_unit
                    .provides
                    .iter()
                    .any(|p| !old_unit.provides.contains(p))
            {
                return true;
            }
            for inc_trig in &inc_unit.triggers {
                if !matches!(inc_trig, UnitTrigger::Intent { .. })
                    && !old_unit.triggers.contains(inc_trig)
                {
                    return true;
                }
            }
            let Ok(old_grants) = old_unit.granted_capabilities() else {
                return true;
            };
            for inc_g in &inc_grants {
                let covered = old_grants.iter().any(|old_g| inc_g.is_covered_by(old_g));
                if !covered {
                    return true;
                }
            }
            if inc_grants.contains(&GrantedCapability::IoHttp) {
                let old_hosts: BTreeSet<String> = old_unit.http_hosts().into_iter().collect();
                for h in inc_unit.http_hosts() {
                    if !old_hosts.contains(&h) {
                        return true;
                    }
                }
            }
            let old_mounts: BTreeMap<String, (String, bool)> = old_unit
                .requested_mounts()
                .into_iter()
                .map(|m| (m.mount_point, (m.space_subpath, m.writable)))
                .collect();
            for inc_m in inc_mounts {
                let Some((old_sub, old_w)) = old_mounts.get(&inc_m.mount_point) else {
                    return true;
                };
                if inc_m.writable && !*old_w {
                    return true;
                }
                let Ok(old_p) = VfsPath::parse(old_sub) else {
                    return true;
                };
                let Ok(inc_p) = VfsPath::parse(&inc_m.space_subpath) else {
                    return true;
                };
                if inc_p.strip_prefix(&old_p).is_none() {
                    return true;
                }
            }
        }
        false
    }
}

pub fn validate_app_mount_point(mount_point: &str) -> Result<VfsPath, VfsError> {
    let mp = VfsPath::parse(mount_point)?;
    if mp.is_root() {
        return Err(VfsError::PermissionDenied);
    }
    for reserved in RESERVED_APP_PREFIXES {
        let res_path = VfsPath::parse(reserved)?;
        if mp.strip_prefix(&res_path).is_some() {
            return Err(VfsError::PermissionDenied);
        }
    }
    Ok(mp)
}

#[cfg(not(target_arch = "wasm32"))]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + 'a>>;

pub(crate) async fn collect_tree_entries(
    backend: &dyn VfsBackend,
    rel: &VfsPath,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), VfsError> {
    const MAX_CONCURRENT_READS: usize = 8;

    let prefix = rel.as_str().trim_start_matches('/').to_owned();
    let mut files = Vec::new();
    collect_tree_file_paths(backend, rel, prefix, &mut files).await?;
    if files.len() > MAX_PACKAGE_FILES {
        return Err(VfsError::InvalidInput(format!(
            "package file count {} exceeds maximum {MAX_PACKAGE_FILES}",
            files.len()
        )));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_bytes: u64 = 0;
    out.reserve(files.len());
    for chunk in files.chunks(MAX_CONCURRENT_READS) {
        let mut futs: Vec<_> = chunk
            .iter()
            .map(|(_, path)| Some(backend.read(path)))
            .collect();
        let mut results: Vec<Option<Result<Vec<u8>, VfsError>>> =
            (0..chunk.len()).map(|_| None).collect();

        std::future::poll_fn(|cx| {
            let mut all_done = true;
            for (slot, fut_opt) in results.iter_mut().zip(futs.iter_mut()) {
                if let Some(fut) = fut_opt.as_mut() {
                    match fut.as_mut().poll(cx) {
                        std::task::Poll::Ready(res) => {
                            *slot = Some(res);
                            *fut_opt = None;
                        }
                        std::task::Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;

        for ((rel_path, _), res_opt) in chunk.iter().zip(results) {
            let res = res_opt.ok_or_else(|| {
                VfsError::Backend("concurrent VFS read completed without result".into())
            })?;
            let bytes = res?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > MAX_PACKAGE_TOTAL_BYTES {
                return Err(VfsError::InvalidInput(format!(
                    "package total size exceeds maximum {MAX_PACKAGE_TOTAL_BYTES} bytes"
                )));
            }
            out.push((rel_path.clone(), bytes));
        }
    }
    Ok(())
}

fn collect_tree_file_paths<'a>(
    backend: &'a dyn VfsBackend,
    dir: &'a VfsPath,
    prefix: String,
    out: &'a mut Vec<(String, VfsPath)>,
) -> WalkBoxFuture<'a> {
    Box::pin(async move {
        let mut entries = backend.readdir(dir).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child_full = dir.join_validated_segment(&entry.name);
            let child_rel = if prefix.is_empty() {
                entry.name.into_string()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if entry.kind == VfsNodeKind::Directory {
                collect_tree_file_paths(backend, &child_full, child_rel, out).await?;
            } else {
                out.push((child_rel, child_full));
                if out.len() > MAX_PACKAGE_FILES {
                    return Err(VfsError::InvalidInput(format!(
                        "package file count exceeds maximum {MAX_PACKAGE_FILES}"
                    )));
                }
            }
        }
        Ok(())
    })
}

/// Deterministically hash every file path and payload inside an app directory.
pub async fn compute_app_tree_hash(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
) -> Result<[u8; 32], VfsError> {
    let mut files = Vec::new();
    collect_tree_file_paths(backend, app_root, String::new(), &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut total_bytes: u64 = 0;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel/app-tree/v1\0");
    for (rel, full_path) in files {
        let bytes = backend.read(&full_path).await?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_PACKAGE_TOTAL_BYTES {
            return Err(VfsError::InvalidInput(format!(
                "package total size exceeds maximum {MAX_PACKAGE_TOTAL_BYTES} bytes"
            )));
        }
        hasher.update(b"F\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Build an application inside an ephemeral sandboxed 9P namespace
/// (`/src` ReadOnly `SubtreeBackend`, `/out` ReadWrite `MemoryBackend`).
pub async fn build_app_sandboxed(
    space_backend: Arc<dyn VfsBackend>,
    app_src_path: &VfsPath,
    manifest: &AppManifest,
) -> Result<(Arc<MemoryBackend>, String), VfsError> {
    let src_subtree: Arc<dyn VfsBackend> =
        Arc::new(SubtreeBackend::new(space_backend, app_src_path.clone()));
    let out_mem = Arc::new(MemoryBackend::new());

    let build_ns = Namespace::new();
    build_ns.bind(VfsPath::parse("/src")?, src_subtree, false, "src-ro")?;
    build_ns.bind(VfsPath::parse("/out")?, out_mem.clone(), true, "out-rw")?;

    let mut files = Vec::new();
    let src_root = VfsPath::parse("/src")?;
    let mut queue = vec![src_root];
    let mut dirs_to_create = BTreeSet::new();
    let mut total_bytes: u64 = 0;
    while let Some(cur) = queue.pop() {
        let mut entries = build_ns.readdir(&cur).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let src_child = cur.join_validated_segment(&entry.name);
            let rel = src_child
                .strip_prefix(&VfsPath::parse("/src")?)
                .ok_or(VfsError::InvalidPath)?;
            let out_child = if rel.is_root() {
                VfsPath::parse("/out")?
            } else {
                VfsPath::parse("/out")?.join(rel.as_str().trim_start_matches('/'))?
            };
            if entry.kind == VfsNodeKind::Directory {
                dirs_to_create.insert(out_child);
                queue.push(src_child);
            } else {
                let data = build_ns.read(&src_child).await?;
                total_bytes = total_bytes.saturating_add(data.len() as u64);
                if files.len() >= MAX_PACKAGE_FILES || total_bytes > MAX_PACKAGE_TOTAL_BYTES {
                    build_ns.invalidate();
                    return Err(VfsError::InvalidInput(
                        "package exceeds file count or total size limit".into(),
                    ));
                }
                files.push((out_child, data));
            }
        }
    }
    for dir in dirs_to_create {
        build_ns.mkdir(&dir).await?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel/build-out/v1\0");
    hasher.update(manifest.entry.as_bytes());
    hasher.update(b"\0");
    for (dst, bytes) in files {
        build_ns.write(&dst, &bytes).await?;
        hasher.update(dst.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }

    for unit in &manifest.units {
        let unit_out = VfsPath::parse("/out")?.join(&unit.entry)?;
        let _ = build_ns.stat(&unit_out).await?;
    }
    let icon_out = VfsPath::parse("/out")?.join(&manifest.icon)?;
    let icon_bytes = build_ns.read(&icon_out).await?;
    let icon_name = icon_out.file_name().unwrap_or_default();
    if icon_bytes.is_empty() || icon_bytes.len() > MAX_ICON_BYTES {
        build_ns.invalidate();
        return Err(VfsError::InvalidInput("package icon size invalid".into()));
    }
    super::space_meta::validate_and_encode_icon(icon_name, &icon_bytes)?;
    build_ns.invalidate();
    Ok((out_mem, hex::encode(hasher.finalize().as_bytes())))
}

const MAX_ICON_BYTES: usize = 256 * 1024;

pub(crate) fn guess_bundle_mime(rel_path: &str, bytes: &[u8]) -> String {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    match super::content_type::normalize_extension(file_name).as_str() {
        ".html" | ".htm" => "text/html; charset=utf-8".to_owned(),
        ".js" | ".mjs" => "text/javascript; charset=utf-8".to_owned(),
        ".css" => "text/css; charset=utf-8".to_owned(),
        ".json" => "application/json; charset=utf-8".to_owned(),
        ".svg" => "image/svg+xml".to_owned(),
        ".png" => "image/png".to_owned(),
        ".webp" => "image/webp".to_owned(),
        ".jpg" | ".jpeg" => "image/jpeg".to_owned(),
        ".wasm" => "application/wasm".to_owned(),
        ".woff2" => "font/woff2".to_owned(),
        _ => super::content_type::sniff_content_type(file_name, bytes).mime,
    }
}

pub(crate) async fn load_safe_icon_data_url(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
    icon_rel: &str,
) -> Option<String> {
    let rel = icon_rel.trim();
    if rel.is_empty() {
        return None;
    }
    let icon_path = app_root.join(rel).ok()?;
    let file_name = icon_path.file_name().unwrap_or_default();
    let bytes = backend.read(&icon_path).await.ok()?;
    if bytes.is_empty() || bytes.len() > MAX_ICON_BYTES {
        return None;
    }
    super::space_meta::validate_and_encode_icon(file_name, &bytes)
        .ok()
        .map(|(_, url)| url)
}

pub(crate) async fn require_valid_package_icon(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
    icon_rel: &str,
) -> Result<String, VfsError> {
    let rel = icon_rel.trim();
    if rel.is_empty() {
        return Err(VfsError::InvalidInput(
            "package icon path cannot be empty".into(),
        ));
    }
    let icon_path = app_root.join(rel)?;
    let file_name = icon_path.file_name().unwrap_or_default();
    let bytes = backend.read(&icon_path).await?;
    if bytes.is_empty() || bytes.len() > MAX_ICON_BYTES {
        return Err(VfsError::InvalidInput(
            "package icon size out of bounds".into(),
        ));
    }
    super::space_meta::validate_and_encode_icon(file_name, &bytes).map(|(_, url)| url)
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    #[test]
    fn rejects_plain_string_display_name_description_and_reasons() {
        let plain_name = br#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "description": "npm only description must never leak",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": "Demo",
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#;
        assert!(AppManifest::parse_validated(plain_name, "com.example.demo", false).is_err());

        let plain_reason = br#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Demo" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    { "id": "io:media", "scope": "microphone", "reason": "Record audio" }
                ]
            }
        }"#;
        assert!(AppManifest::parse_validated(plain_reason, "com.example.demo", false).is_err());

        let plain_desc = br#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Demo" },
                "description": "Plain string description",
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#;
        assert!(AppManifest::parse_validated(plain_desc, "com.example.demo", false).is_err());
    }

    #[test]
    fn enforces_bcp47_keys_no_npm_fallback_and_deterministic_resolution() {
        let valid_without_space_app_desc = r#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "description": "npm-only description must not be read by Space Kernel",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Demo", "zh-cn": "示例" },
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#
        .as_bytes();
        let parsed =
            AppManifest::parse_validated(valid_without_space_app_desc, "com.example.demo", false)
                .expect("valid manifest");
        assert_eq!(parsed.description, None);
        assert_eq!(parsed.name.get("zh-CN").map(String::as_str), Some("示例"));
        assert_eq!(resolve_localized_text(&parsed.name, "zh-CN"), "示例");
        assert_eq!(resolve_localized_text(&parsed.name, "zh_CN"), "示例");
        assert_eq!(resolve_localized_text(&parsed.name, "fr-FR"), "Demo");

        let invalid_key = br#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "english": "Demo" },
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#;
        assert!(AppManifest::parse_validated(invalid_key, "com.example.demo", false).is_err());

        let duplicate_canonical = r#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "zh-cn": "示例1", "zh-CN": "示例2" },
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#
        .as_bytes();
        assert!(
            AppManifest::parse_validated(duplicate_canonical, "com.example.demo", false).is_err()
        );

        let empty_map = br#"{
            "name": "com.example.demo",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": {},
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        }"#;
        assert!(AppManifest::parse_validated(empty_map, "com.example.demo", false).is_err());

        let fallback_map = BTreeMap::from([
            ("de".to_owned(), "Hallo".to_owned()),
            ("zh".to_owned(), "你好".to_owned()),
            ("zh-Hans".to_owned(), "简体".to_owned()),
        ]);
        assert_eq!(resolve_localized_text(&fallback_map, "zh-Hans-SG"), "简体");
        assert_eq!(resolve_localized_text(&fallback_map, "zh-TW"), "你好");
        assert_eq!(resolve_localized_text(&fallback_map, "ja"), "Hallo");
    }

    #[test]
    fn enforces_parameterized_zero_egress_matrix_and_forbids_coarse_etc() {
        let coarse_etc = br#"{
            "name": "com.example.badetc",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Bad" },
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": "vfs:mount", "scope": "all_spaces", "partition": "etc", "mode": "ro" }
                ]
            }
        }"#;
        assert!(AppManifest::parse_validated(coarse_etc, "com.example.badetc", false).is_err());

        // App Store pattern: (all_spaces, apps, rw) + (current_space, own_data, rw) is ALLOWED.
        let app_store_like = br#"{
            "name": "com.example.store",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Store" },
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": "vfs:mount", "scope": "current_space", "partition": "own_data", "mode": "rw" },
                    { "id": "vfs:mount", "scope": "all_spaces", "partition": "apps", "mode": "rw", "reason": { "en": "Manage apps" } }
                ]
            }
        }"#;
        assert!(AppManifest::parse_validated(app_store_like, "com.example.store", false).is_ok());

        // Forbidden: (all_spaces, apps) + (all_spaces, own_data).
        let apps_plus_all_data = br#"{
            "name": "com.example.badstore",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "BadStore" },
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": "vfs:mount", "scope": "all_spaces", "partition": "own_data", "mode": "rw", "reason": { "en": "Data" } },
                    { "id": "vfs:mount", "scope": "all_spaces", "partition": "apps", "mode": "rw", "reason": { "en": "Apps" } }
                ]
            }
        }"#;
        assert!(
            AppManifest::parse_validated(apps_plus_all_data, "com.example.badstore", false)
                .is_err()
        );

        // Forbidden: domain:read(all_spaces) + io:http.
        let domain_all_plus_http = br#"{
            "name": "com.example.exfil",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Exfil" },
                "icon": "assets/icon.svg",
                "scope": "home",
                "entry": "index.html",
                "capabilities": [
                    { "id": "domain:read", "scope": "all_spaces", "reason": { "en": "Read" } },
                    { "id": "io:http", "hosts": ["example.com"], "reason": { "en": "Net" } }
                ]
            }
        }"#;
        assert!(
            AppManifest::parse_validated(domain_all_plus_http, "com.example.exfil", false).is_err()
        );

        // Forbidden: etc_members(rw) on Space-scoped app.
        let space_etc_rw = br#"{
            "name": "com.example.spaceetc",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "SpaceEtc" },
                "icon": "assets/icon.svg",
                "scope": "space",
                "entry": "index.html",
                "capabilities": [
                    { "id": "vfs:mount", "scope": "current_space", "partition": "etc_members", "mode": "rw", "reason": { "en": "Write" } }
                ]
            }
        }"#;
        assert!(AppManifest::parse_validated(space_etc_rw, "com.example.spaceetc", false).is_err());

        // Partial order: app_children -> space_governance MUST expand permissions!
        let old_m = AppManifest::parse_validated(
            br#"{
                "name": "com.example.gov",
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Gov" },
                    "icon": "assets/icon.svg",
                    "scope": "home",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": "domain:manage", "scope": "app_children" },
                        { "id": "intent:security", "actions": ["space_lifecycle"], "reason": { "en": "Spaces" } }
                    ]
                }
            }"#,
            "com.example.gov",
            false,
        )
        .unwrap();
        let widened_gov = AppManifest::parse_validated(
            br#"{
                "name": "com.example.gov",
                "version": "1.0.1",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Gov" },
                    "icon": "assets/icon.svg",
                    "scope": "home",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": "domain:manage", "scope": "space_governance", "reason": { "en": "Gov" } },
                        { "id": "intent:security", "actions": ["space_lifecycle"], "reason": { "en": "Spaces" } }
                    ]
                }
            }"#,
            "com.example.gov",
            false,
        )
        .unwrap();
        assert!(old_m.has_expanded_permissions(&widened_gov));

        let widened_sec = AppManifest::parse_validated(
            br#"{
                "name": "com.example.gov",
                "version": "1.0.1",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Gov" },
                    "icon": "assets/icon.svg",
                    "scope": "home",
                    "entry": "index.html",
                    "capabilities": [
                        { "id": "domain:manage", "scope": "app_children" },
                        { "id": "intent:security", "actions": ["space_lifecycle", "account_and_device"], "reason": { "en": "Both" } }
                    ]
                }
            }"#,
            "com.example.gov",
            false,
        )
        .unwrap();
        assert!(old_m.has_expanded_permissions(&widened_sec));
    }
}
