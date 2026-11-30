use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
use std::pin::Pin;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, Namespace, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
};

use crate::vfs::SchemaVersionV1;

pub const PACKAGE_MANIFEST_FILE: &str = "package.json";

pub const CONTRACT_SURFACE_WM: &str = "sys.surface.wm@1";
pub const CONTRACT_SURFACE_FILES: &str = "sys.surface.files@1";
pub const CONTRACT_BUILDER_STATIC: &str = "sys.builder.static@1";
pub const CONTRACT_BUILDER_TSX: &str = "sys.builder.tsx@1";

// Three-plane declarative manifest capability identifiers:
// Plane 1 (Data / VFS):
pub const CAP_VFS_MOUNT: &str = "vfs:mount";
pub const CAP_VFS_LOCAL: &str = "vfs:local";
// Plane 2 (Service & Control / `/srv`):
pub const CAP_SRV_CONNECT: &str = "srv:connect";
// Plane 3 (External Physical Boundary I/O):
pub const CAP_IO_HTTP: &str = "io:http";
pub const CAP_IO_MEDIA: &str = "io:media";
pub const CAP_IO_SHELL: &str = "io:shell";

// Legacy built-in `/srv` names kept until Step 5 consolidates all kernel services onto `kernel.*`:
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
const MAX_CONTRACT_ID_LEN: usize = 128;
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
    Bundled { id: String },
    Domain { source: ContextDomain, id: String },
}

impl PackageRef {
    pub fn bundled(id: impl Into<String>) -> Self {
        Self::Bundled { id: id.into() }
    }

    pub fn domain(source: ContextDomain, id: impl Into<String>) -> Self {
        Self::Domain {
            source,
            id: id.into(),
        }
    }

    pub fn package_id(&self) -> &str {
        match self {
            Self::Bundled { id } | Self::Domain { id, .. } => id.as_str(),
        }
    }

    pub fn source_domain(&self) -> Option<ContextDomain> {
        match self {
            Self::Bundled { .. } => None,
            Self::Domain { source, .. } => Some(*source),
        }
    }

    /// Canonical domain-local partition / subdomain tag key:
    /// - Distribution-bundled source packages: `bundled:<pkgId>` (<= 136 bytes)
    /// - Space-origin packages: `origin:<64-hex-source-domain>:<pkgId>` (<= 200 bytes)
    pub fn domain_local_key(&self) -> String {
        match self {
            Self::Bundled { id } => format!("bundled:{id}"),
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

// =============================================================================
// Plane 1: Data Plane — Orthogonal Space VFS Lattice (`SpaceScope × SpaceTreeNode × Mode`) + `/local`
// =============================================================================

/// Orthogonal Space scope (`Current < All`).
/// For `scope: "home"` packages, `Current` is the user's personal Home domain; `All` covers
/// every joined Space plus Home and is restricted to `scope: "home"` packages.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
pub enum SpaceScope {
    #[default]
    #[serde(rename = "current_space")]
    Current,
    #[serde(rename = "all_spaces")]
    All,
}

impl SpaceScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "current_space" => Some(Self::Current),
            "all_spaces" => Some(Self::All),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current_space",
            Self::All => "all_spaces",
        }
    }
}

/// Manifest selector for the Space VFS tree node (`{ files, own_data, apps, members } < root`).
/// Coarse `/etc` is intentionally unrepresentable so sensitive system metadata stays isolated.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceTreeNodeKind {
    Files,
    OwnData,
    Apps,
    Members,
    Root,
}

impl SpaceTreeNodeKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "files" => Some(Self::Files),
            "own_data" => Some(Self::OwnData),
            "apps" => Some(Self::Apps),
            "members" => Some(Self::Members),
            "root" => Some(Self::Root),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::OwnData => "own_data",
            Self::Apps => "apps",
            Self::Members => "members",
            Self::Root => "root",
        }
    }
}

/// Validated Space VFS tree node forming a flat-plus-prefix lattice under `Root`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SpaceTreeNode {
    /// `/files` (whole partition when `subpath` is `None`, or a normalized non-root subpath).
    Files {
        subpath: Option<VfsPath>,
    },
    OwnData,
    Apps,
    Members,
    /// Full 5-partition domain root (strict upper bound over all child nodes).
    Root,
}

impl SpaceTreeNode {
    pub fn kind(&self) -> SpaceTreeNodeKind {
        match self {
            Self::Files { .. } => SpaceTreeNodeKind::Files,
            Self::OwnData => SpaceTreeNodeKind::OwnData,
            Self::Apps => SpaceTreeNodeKind::Apps,
            Self::Members => SpaceTreeNodeKind::Members,
            Self::Root => SpaceTreeNodeKind::Root,
        }
    }

    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (_, Self::Root) => true,
            (Self::Files { subpath: a }, Self::Files { subpath: b }) => match (a, b) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(pa), Some(pb)) => pa.strip_prefix(pb).is_some(),
            },
            (a, b) => a == b,
        }
    }
}

/// Access mode of a VFS mount (`Ro < Rw`).
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VfsMountMode {
    #[default]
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

/// Product-lattice Space VFS mount grant (`SpaceScope × SpaceTreeNode × VfsMountMode`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpaceMountGrant {
    pub scope: SpaceScope,
    pub node: SpaceTreeNode,
    pub mode: VfsMountMode,
}

impl SpaceMountGrant {
    pub fn is_covered_by(&self, older: &Self) -> bool {
        self.scope <= older.scope && self.node.is_covered_by(&older.node) && self.mode <= older.mode
    }

    pub fn tier(&self) -> CapabilityTier {
        match (&self.scope, &self.node, self.mode) {
            (SpaceScope::Current, SpaceTreeNode::OwnData, _) => CapabilityTier::Tier0,
            (SpaceScope::Current | SpaceScope::All, SpaceTreeNode::Members, VfsMountMode::Ro) => {
                CapabilityTier::Tier1
            }
            _ => CapabilityTier::Tier2,
        }
    }

    pub fn to_key(&self) -> String {
        match &self.node {
            SpaceTreeNode::Files { subpath: Some(sub) } => format!(
                "{CAP_VFS_MOUNT}:{}:files:{}:{}",
                self.scope.as_str(),
                self.mode.as_str(),
                sub.as_str()
            ),
            _ => format!(
                "{CAP_VFS_MOUNT}:{}:{}:{}",
                self.scope.as_str(),
                self.node.kind().as_str(),
                self.mode.as_str()
            ),
        }
    }
}

/// Data-plane VFS capability grant. Writable `/local` is structurally unrepresentable.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum VfsGrant {
    Space(SpaceMountGrant),
    LocalRead,
}

impl VfsGrant {
    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (Self::Space(inc), Self::Space(old)) => inc.is_covered_by(old),
            (Self::LocalRead, Self::LocalRead) => true,
            _ => false,
        }
    }

    pub fn tier(&self) -> CapabilityTier {
        match self {
            Self::Space(m) => m.tier(),
            Self::LocalRead => CapabilityTier::Tier2,
        }
    }

    pub fn to_key(&self) -> String {
        match self {
            Self::Space(m) => m.to_key(),
            Self::LocalRead => CAP_VFS_LOCAL.to_owned(),
        }
    }
}

// =============================================================================
// Plane 2: Service & Control Plane — Closed `KernelContract` + Userland `/srv`
// =============================================================================

/// Closed set of reserved `kernel.*` contracts served by the kernel and trusted host portals.
/// Userland packages can NEVER declare any `kernel.*` identifier in `units[].provides`,
/// and wildcard `srv:connect(["*"])` NEVER matches any `KernelContract`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum KernelContract {
    DomainsChildrenRead,
    DomainsChildrenManage,
    DomainsRead,
    DomainsAllRead,
    DomainsGovernance,
    PubsubWatch,
    PubsubEphemeral,
    PkgRead,
    PkgManage,
    SpacesRead,
    HostPrefsRead,
    HostPrefsWrite,
    HostNode,
    HostStorage,
    HostAssetsRead,
    HostAssetsWrite,
    Wm,
    Media,
    PortalOpen,
    PortalPick,
    PortalSaveAs,
    PortalSecuritySpace,
    PortalSecurityAccount,
}

impl KernelContract {
    pub const ALL: &'static [Self] = &[
        Self::DomainsChildrenRead,
        Self::DomainsChildrenManage,
        Self::DomainsRead,
        Self::DomainsAllRead,
        Self::DomainsGovernance,
        Self::PubsubWatch,
        Self::PubsubEphemeral,
        Self::PkgRead,
        Self::PkgManage,
        Self::SpacesRead,
        Self::HostPrefsRead,
        Self::HostPrefsWrite,
        Self::HostNode,
        Self::HostStorage,
        Self::HostAssetsRead,
        Self::HostAssetsWrite,
        Self::Wm,
        Self::Media,
        Self::PortalOpen,
        Self::PortalPick,
        Self::PortalSaveAs,
        Self::PortalSecuritySpace,
        Self::PortalSecurityAccount,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "kernel.domains.children.read@1" => Some(Self::DomainsChildrenRead),
            "kernel.domains.children.manage@1" => Some(Self::DomainsChildrenManage),
            "kernel.domains.read@1" => Some(Self::DomainsRead),
            "kernel.domains.all.read@1" => Some(Self::DomainsAllRead),
            "kernel.domains.governance@1" => Some(Self::DomainsGovernance),
            "kernel.pubsub.watch@1" => Some(Self::PubsubWatch),
            "kernel.pubsub.ephemeral@1" => Some(Self::PubsubEphemeral),
            "kernel.pkg.read@1" => Some(Self::PkgRead),
            "kernel.pkg.manage@1" => Some(Self::PkgManage),
            "kernel.spaces.read@1" => Some(Self::SpacesRead),
            "kernel.host.prefs.read@1" => Some(Self::HostPrefsRead),
            "kernel.host.prefs.write@1" => Some(Self::HostPrefsWrite),
            "kernel.host.node@1" => Some(Self::HostNode),
            "kernel.host.storage@1" => Some(Self::HostStorage),
            "kernel.host.assets.read@1" => Some(Self::HostAssetsRead),
            "kernel.host.assets.write@1" => Some(Self::HostAssetsWrite),
            "kernel.wm@1" => Some(Self::Wm),
            "kernel.media@1" => Some(Self::Media),
            "kernel.portal.open@1" => Some(Self::PortalOpen),
            "kernel.portal.pick@1" => Some(Self::PortalPick),
            "kernel.portal.save_as@1" => Some(Self::PortalSaveAs),
            "kernel.portal.security.space@1" => Some(Self::PortalSecuritySpace),
            "kernel.portal.security.account@1" => Some(Self::PortalSecurityAccount),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DomainsChildrenRead => "kernel.domains.children.read@1",
            Self::DomainsChildrenManage => "kernel.domains.children.manage@1",
            Self::DomainsRead => "kernel.domains.read@1",
            Self::DomainsAllRead => "kernel.domains.all.read@1",
            Self::DomainsGovernance => "kernel.domains.governance@1",
            Self::PubsubWatch => "kernel.pubsub.watch@1",
            Self::PubsubEphemeral => "kernel.pubsub.ephemeral@1",
            Self::PkgRead => "kernel.pkg.read@1",
            Self::PkgManage => "kernel.pkg.manage@1",
            Self::SpacesRead => "kernel.spaces.read@1",
            Self::HostPrefsRead => "kernel.host.prefs.read@1",
            Self::HostPrefsWrite => "kernel.host.prefs.write@1",
            Self::HostNode => "kernel.host.node@1",
            Self::HostStorage => "kernel.host.storage@1",
            Self::HostAssetsRead => "kernel.host.assets.read@1",
            Self::HostAssetsWrite => "kernel.host.assets.write@1",
            Self::Wm => "kernel.wm@1",
            Self::Media => "kernel.media@1",
            Self::PortalOpen => "kernel.portal.open@1",
            Self::PortalPick => "kernel.portal.pick@1",
            Self::PortalSaveAs => "kernel.portal.save_as@1",
            Self::PortalSecuritySpace => "kernel.portal.security.space@1",
            Self::PortalSecurityAccount => "kernel.portal.security.account@1",
        }
    }

    pub const fn tier(self) -> CapabilityTier {
        match self {
            Self::Media | Self::PortalOpen | Self::PortalPick | Self::PortalSaveAs => {
                CapabilityTier::Tier0
            }
            Self::DomainsChildrenRead
            | Self::DomainsChildrenManage
            | Self::DomainsRead
            | Self::PubsubWatch
            | Self::PubsubEphemeral
            | Self::PkgRead => CapabilityTier::Tier1,
            Self::DomainsAllRead
            | Self::DomainsGovernance
            | Self::PkgManage
            | Self::SpacesRead
            | Self::HostPrefsRead
            | Self::HostPrefsWrite
            | Self::HostNode
            | Self::HostStorage
            | Self::HostAssetsRead
            | Self::HostAssetsWrite
            | Self::Wm
            | Self::PortalSecuritySpace
            | Self::PortalSecurityAccount => CapabilityTier::Tier2,
        }
    }

    pub const fn is_ui_or_control_plane(self) -> bool {
        matches!(
            self,
            Self::Wm
                | Self::SpacesRead
                | Self::HostPrefsRead
                | Self::HostPrefsWrite
                | Self::HostNode
                | Self::HostStorage
                | Self::HostAssetsRead
                | Self::HostAssetsWrite
                | Self::PortalOpen
                | Self::PortalPick
                | Self::PortalSaveAs
                | Self::PortalSecuritySpace
                | Self::PortalSecurityAccount
        )
    }

    /// Strict monotonic containment inside the closed kernel contract set.
    /// `DomainsChildrenManage` and `DomainsGovernance` are strictly incomparable.
    pub const fn is_covered_by(self, older: Self) -> bool {
        if self as u8 == older as u8 {
            return true;
        }
        matches!(
            (self, older),
            (
                Self::DomainsChildrenRead,
                Self::DomainsRead | Self::DomainsAllRead
            ) | (Self::DomainsRead, Self::DomainsAllRead)
                | (Self::PkgRead, Self::PkgManage)
        )
    }
}

/// Validated userland `/srv` contract identifier (`<reverse-dns>@<major>`).
/// Structurally forbids the reserved `kernel.*` namespace.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContractId(String);

impl ContractId {
    pub fn parse_userland(raw: &str) -> Result<Self, VfsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed != raw || trimmed.len() > MAX_CONTRACT_ID_LEN {
            return Err(VfsError::InvalidInput(format!(
                "invalid contract identifier '{raw}'"
            )));
        }
        if trimmed.starts_with("kernel.") || trimmed == "kernel" {
            return Err(VfsError::InvalidInput(format!(
                "contract '{raw}' uses reserved 'kernel.' namespace"
            )));
        }
        let Some((name, version_str)) = trimmed.split_once('@') else {
            return Err(VfsError::InvalidInput(format!(
                "contract '{raw}' must use '<reverse-dns>@<major>' format"
            )));
        };
        if version_str.is_empty()
            || (version_str.len() > 1 && version_str.starts_with('0'))
            || version_str.parse::<NonZeroU32>().is_err()
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid contract major version in '{raw}'"
            )));
        }
        let segments: Vec<&str> = name.split('.').collect();
        if segments.len() < 2 {
            return Err(VfsError::InvalidInput(format!(
                "contract '{raw}' must contain at least 2 dot-separated segments"
            )));
        }
        for (idx, seg) in segments.iter().enumerate() {
            if seg.is_empty()
                || seg.starts_with('-')
                || seg.ends_with('-')
                || seg.starts_with('_')
                || seg.ends_with('_')
            {
                return Err(VfsError::InvalidInput(format!(
                    "invalid contract segment '{seg}' in '{raw}'"
                )));
            }
            let mut bytes = seg.bytes();
            let Some(first) = bytes.next() else {
                return Err(VfsError::InvalidInput(format!(
                    "empty contract segment in '{raw}'"
                )));
            };
            let first_ok = if idx == 0 {
                first.is_ascii_lowercase()
            } else {
                first.is_ascii_lowercase() || first.is_ascii_digit()
            };
            if !first_ok
                || !bytes.all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
            {
                return Err(VfsError::InvalidInput(format!(
                    "invalid characters in contract '{raw}'"
                )));
            }
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Display for ContractId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Userland `/srv` contract pattern: exact `<reverse-dns>@<major>` or wildcard `"*"`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ContractPattern {
    Exact(ContractId),
    Any,
}

impl ContractPattern {
    pub fn parse(raw: &str) -> Result<Self, VfsError> {
        let trimmed = raw.trim();
        if trimmed == "*" {
            return Ok(Self::Any);
        }
        ContractId::parse_userland(trimmed).map(Self::Exact)
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Exact(id) => id.as_str(),
            Self::Any => "*",
        }
    }

    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (_, Self::Any) => true,
            (Self::Any, Self::Exact(_)) => false,
            (Self::Exact(a), Self::Exact(b)) => a == b,
        }
    }
}

/// Service / control-plane `/srv` capability grant.
/// `Kernel` and `Userland` are strictly disjoint variants so userland wildcard `"*"` can
/// NEVER match or cover any `KernelContract`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SrvGrant {
    Kernel(KernelContract),
    Userland(ContractPattern),
}

impl SrvGrant {
    pub fn parse_contract(raw: &str) -> Result<Self, VfsError> {
        let trimmed = raw.trim();
        if trimmed == "*" {
            return Ok(Self::Userland(ContractPattern::Any));
        }
        if trimmed.starts_with("kernel.") || trimmed == "kernel" {
            return KernelContract::parse(trimmed)
                .map(Self::Kernel)
                .ok_or_else(|| {
                    VfsError::InvalidInput(format!("unknown reserved kernel contract '{raw}'"))
                });
        }
        ContractId::parse_userland(trimmed).map(|id| Self::Userland(ContractPattern::Exact(id)))
    }

    pub fn contract_str(&self) -> &str {
        match self {
            Self::Kernel(k) => k.as_str(),
            Self::Userland(p) => p.as_str(),
        }
    }

    pub fn tier(&self) -> CapabilityTier {
        match self {
            Self::Kernel(k) => k.tier(),
            Self::Userland(_) => CapabilityTier::Tier2,
        }
    }

    pub const fn is_ui_or_control_plane(&self) -> bool {
        match self {
            Self::Kernel(k) => k.is_ui_or_control_plane(),
            Self::Userland(_) => false,
        }
    }

    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (Self::Kernel(inc), Self::Kernel(old)) => inc.is_covered_by(*old),
            (Self::Userland(inc), Self::Userland(old)) => inc.is_covered_by(old),
            (Self::Kernel(_), Self::Userland(_)) | (Self::Userland(_), Self::Kernel(_)) => false,
        }
    }

    pub fn to_key(&self) -> String {
        format!("{CAP_SRV_CONNECT}:{}", self.contract_str())
    }
}

// =============================================================================
// Plane 3: External Physical Boundary I/O (`Http | Media | Shell`)
// =============================================================================

/// Validated `io:http` host allowlist pattern (`Exact` | `*.example.com` | `*`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HttpHostPattern {
    Exact(String),
    WildcardSubdomain(String),
    Any,
}

impl HttpHostPattern {
    pub fn parse(raw: &str) -> Result<Self, VfsError> {
        let normalized = validate_http_host_pattern(raw)?;
        if normalized == "*" {
            return Ok(Self::Any);
        }
        if let Some(base) = normalized.strip_prefix("*.") {
            return Ok(Self::WildcardSubdomain(base.to_owned()));
        }
        Ok(Self::Exact(normalized))
    }

    pub fn as_pattern_string(&self) -> String {
        match self {
            Self::Any => "*".to_owned(),
            Self::WildcardSubdomain(base) => format!("*.{base}"),
            Self::Exact(host) => host.clone(),
        }
    }

    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (_, Self::Any) => true,
            (Self::Any, _) => false,
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Exact(a), Self::WildcardSubdomain(b)) => {
                http_host_matches_pattern(&format!("*.{b}"), a)
            }
            (Self::WildcardSubdomain(a), Self::WildcardSubdomain(b)) => a == b,
            (Self::WildcardSubdomain(_), Self::Exact(_)) => false,
        }
    }
}

/// Hardware media capture device scopes under `io:media`.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MediaDeviceScope {
    #[default]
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

/// External physical boundary I/O grant.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IoGrant {
    Http(HttpHostPattern),
    Media(MediaDeviceScope),
    Shell,
}

impl IoGrant {
    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (Self::Http(a), Self::Http(b)) => a.is_covered_by(b),
            (Self::Media(a), Self::Media(b)) => a == b,
            (Self::Shell, Self::Shell) => true,
            _ => false,
        }
    }

    pub fn to_key(&self) -> String {
        match self {
            Self::Http(pat) => format!("{CAP_IO_HTTP}:{}", pat.as_pattern_string()),
            Self::Media(m) => format!("{CAP_IO_MEDIA}:{}", m.as_str()),
            Self::Shell => CAP_IO_SHELL.to_owned(),
        }
    }
}

// =============================================================================
// Three-Plane Capability Root Model & Dual-Redline Security Properties
// =============================================================================

/// Closed 3-variant capability root model covering the entire OS:
/// - `Vfs`: Data plane (Plan 9 VFS orthogonal Space lattice or read-only `/local`)
/// - `Srv`: Service & control plane (closed `kernel.*` services/portals or userland `/srv` contracts)
/// - `Io`: External physical boundary I/O (`io:http`, `io:media`, `io:shell`)
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GrantedCapability {
    Vfs(VfsGrant),
    Srv(SrvGrant),
    Io(IoGrant),
}

/// Orthogonal single-dimension security attribute bitset for dual-redline enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapabilitySecurityFlags(u8);

impl CapabilitySecurityFlags {
    pub const NONE: Self = Self(0);
    pub const AMBIENT_BULK_DATA: Self = Self(1 << 0);
    pub const NETWORK_EGRESS: Self = Self(1 << 1);
    pub const RAW_ROOT_STORAGE: Self = Self(1 << 2);
    pub const HOST_CONTROL_PLANE: Self = Self(1 << 3);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

impl GrantedCapability {
    pub fn kernel_srv(contract: KernelContract) -> Self {
        Self::Srv(SrvGrant::Kernel(contract))
    }

    pub fn vfs_space(scope: SpaceScope, node: SpaceTreeNode, mode: VfsMountMode) -> Self {
        Self::Vfs(VfsGrant::Space(SpaceMountGrant { scope, node, mode }))
    }

    pub fn parse_key(raw: &str) -> Option<Self> {
        if raw == CAP_VFS_LOCAL {
            return Some(Self::Vfs(VfsGrant::LocalRead));
        }
        if let Some(rest) = raw.strip_prefix("vfs:mount:") {
            let mut parts = rest.splitn(4, ':');
            let scope = SpaceScope::parse(parts.next()?)?;
            let node_kind = SpaceTreeNodeKind::parse(parts.next()?)?;
            let mode = VfsMountMode::parse(parts.next()?)?;
            let extra = parts.next();
            let node = match (node_kind, extra) {
                (SpaceTreeNodeKind::Files, None) => SpaceTreeNode::Files { subpath: None },
                (SpaceTreeNodeKind::Files, Some(sub_raw)) => {
                    let sub = VfsPath::parse(sub_raw).ok()?;
                    if sub.is_root() || sub.as_str() != sub_raw {
                        return None;
                    }
                    SpaceTreeNode::Files { subpath: Some(sub) }
                }
                (SpaceTreeNodeKind::OwnData, None) => SpaceTreeNode::OwnData,
                (SpaceTreeNodeKind::Apps, None) => SpaceTreeNode::Apps,
                (SpaceTreeNodeKind::Members, None) => SpaceTreeNode::Members,
                (SpaceTreeNodeKind::Root, None) => SpaceTreeNode::Root,
                _ => return None,
            };
            return Some(Self::Vfs(VfsGrant::Space(SpaceMountGrant {
                scope,
                node,
                mode,
            })));
        }
        if let Some(rest) = raw.strip_prefix("srv:connect:") {
            return SrvGrant::parse_contract(rest).ok().map(Self::Srv);
        }
        if let Some(rest) = raw.strip_prefix("io:http:") {
            return HttpHostPattern::parse(rest)
                .ok()
                .map(|p| Self::Io(IoGrant::Http(p)));
        }
        if let Some(rest) = raw.strip_prefix("io:media:") {
            return MediaDeviceScope::parse(rest).map(|m| Self::Io(IoGrant::Media(m)));
        }
        if raw == CAP_IO_SHELL {
            return Some(Self::Io(IoGrant::Shell));
        }
        None
    }

    pub fn to_key(&self) -> String {
        match self {
            Self::Vfs(g) => g.to_key(),
            Self::Srv(g) => g.to_key(),
            Self::Io(g) => g.to_key(),
        }
    }

    pub fn tier(&self) -> CapabilityTier {
        match self {
            Self::Vfs(g) => g.tier(),
            Self::Srv(g) => g.tier(),
            Self::Io(_) => CapabilityTier::Tier2,
        }
    }

    pub const fn is_ui_or_control_plane(&self) -> bool {
        match self {
            Self::Vfs(_) => false,
            Self::Srv(g) => g.is_ui_or_control_plane(),
            Self::Io(IoGrant::Media(_)) => true,
            Self::Io(IoGrant::Http(_) | IoGrant::Shell) => false,
        }
    }

    /// Single-dimension security property flags enforced by [`validate_capability_invariants`].
    pub fn security_flags(&self) -> CapabilitySecurityFlags {
        match self {
            Self::Vfs(VfsGrant::LocalRead) => CapabilitySecurityFlags::AMBIENT_BULK_DATA
                .union(CapabilitySecurityFlags::RAW_ROOT_STORAGE),
            Self::Vfs(VfsGrant::Space(m)) => {
                let mut f = CapabilitySecurityFlags::NONE;
                if matches!(m.node, SpaceTreeNode::Root) {
                    f = f
                        .union(CapabilitySecurityFlags::AMBIENT_BULK_DATA)
                        .union(CapabilitySecurityFlags::RAW_ROOT_STORAGE);
                } else if m.scope == SpaceScope::All {
                    f = f.union(CapabilitySecurityFlags::AMBIENT_BULK_DATA);
                }
                f
            }
            Self::Srv(SrvGrant::Kernel(KernelContract::DomainsAllRead)) => {
                CapabilitySecurityFlags::AMBIENT_BULK_DATA
            }
            Self::Srv(SrvGrant::Kernel(KernelContract::Wm | KernelContract::DomainsGovernance)) => {
                CapabilitySecurityFlags::HOST_CONTROL_PLANE
            }
            Self::Srv(_) => CapabilitySecurityFlags::NONE,
            Self::Io(IoGrant::Http(_)) => CapabilitySecurityFlags::NETWORK_EGRESS,
            Self::Io(IoGrant::Media(_) | IoGrant::Shell) => CapabilitySecurityFlags::NONE,
        }
    }

    /// Pure product-lattice partial order (`self <= older`) used for upgrade non-expansion checks
    /// and hierarchical capability coverage.
    pub fn is_covered_by(&self, older: &Self) -> bool {
        match (self, older) {
            (Self::Vfs(inc), Self::Vfs(old)) => inc.is_covered_by(old),
            (Self::Srv(inc), Self::Srv(old)) => inc.is_covered_by(old),
            (Self::Io(inc), Self::Io(old)) => inc.is_covered_by(old),
            _ => false,
        }
    }

    /// Runtime capability check: identical to [`is_covered_by`] except userland wildcard `"*"`
    /// is strictly a `Prompt`-eligible manifest upper bound and NEVER silently grants an
    /// unapproved userland contract at runtime.
    pub fn is_runtime_granted_by(&self, held: &Self) -> bool {
        if matches!(
            self,
            Self::Srv(SrvGrant::Userland(ContractPattern::Exact(_)))
        ) && matches!(held, Self::Srv(SrvGrant::Userland(ContractPattern::Any)))
        {
            return false;
        }
        self.is_covered_by(held)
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

/// Enforces structural scope bounds and the two orthogonal security redlines across manifest
/// validation, installation approval, process spawning, and runtime `GrantStore` mutations:
/// 1. **Air-Gap Redline**: `!(AMBIENT_BULK_DATA && NETWORK_EGRESS)`
/// 2. **Privilege Isolation Redline**: `!(RAW_ROOT_STORAGE && HOST_CONTROL_PLANE)`
pub fn validate_capability_invariants(
    grants: &BTreeSet<GrantedCapability>,
    manifest_scope: DomainKind,
) -> Result<(), VfsError> {
    let mut flags = CapabilitySecurityFlags::NONE;
    for grant in grants {
        match grant {
            GrantedCapability::Vfs(VfsGrant::LocalRead) => {
                if manifest_scope != DomainKind::Home {
                    return Err(VfsError::InvalidInput(
                        "vfs:local is restricted to home-scoped packages".into(),
                    ));
                }
            }
            GrantedCapability::Vfs(VfsGrant::Space(m)) => {
                if m.scope == SpaceScope::All && manifest_scope != DomainKind::Home {
                    return Err(VfsError::InvalidInput(format!(
                        "vfs:mount(all_spaces, {}) is restricted to home-scoped packages",
                        m.node.kind().as_str()
                    )));
                }
            }
            GrantedCapability::Srv(SrvGrant::Kernel(KernelContract::DomainsAllRead))
                if manifest_scope != DomainKind::Home =>
            {
                return Err(VfsError::InvalidInput(
                    "kernel.domains.all.read@1 is restricted to home-scoped packages".into(),
                ));
            }
            _ => {}
        }
        flags = flags.union(grant.security_flags());
    }

    if flags.contains(CapabilitySecurityFlags::AMBIENT_BULK_DATA)
        && flags.contains(CapabilitySecurityFlags::NETWORK_EGRESS)
    {
        return Err(VfsError::InvalidInput(
            "air-gap invariant violation: cannot combine ambient bulk data access with network egress (io:http)"
                .into(),
        ));
    }
    if flags.contains(CapabilitySecurityFlags::RAW_ROOT_STORAGE)
        && flags.contains(CapabilitySecurityFlags::HOST_CONTROL_PLANE)
    {
        return Err(VfsError::InvalidInput(
            "privilege isolation violation: cannot combine raw root storage access with host control-plane capabilities"
                .into(),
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
        return topic == prefix
            || (topic.starts_with(prefix) && topic.as_bytes().get(prefix.len()) == Some(&b'.'));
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
    if segments.len() < 2 {
        return Err(VfsError::InvalidInput(format!(
            "package id '{id}' must contain at least 2 dot-separated segments"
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

// =============================================================================
// Manifest Declarative Capability Envelopes (`package.json`)
// =============================================================================

/// Typed argument payload for `vfs:mount`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpaceMountArgs {
    #[serde(default)]
    pub scope: SpaceScope,
    pub node: SpaceTreeNodeKind,
    #[serde(default)]
    pub mode: VfsMountMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
}

/// Typed argument payload for `srv:connect`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SrvConnectArgs {
    pub contracts: Vec<String>,
}

/// Typed argument payload for `io:http`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IoHttpArgs {
    pub hosts: Vec<String>,
}

/// Typed argument payload for `io:media`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IoMediaArgs {
    #[serde(default)]
    pub scope: MediaDeviceScope,
}

/// Strongly typed declarative capability payload covering the 3 capability planes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CapabilityKind {
    VfsMount(SpaceMountArgs),
    VfsLocal,
    SrvConnect(SrvConnectArgs),
    IoHttp(IoHttpArgs),
    IoMedia(IoMediaArgs),
    IoShell,
}

impl CapabilityKind {
    pub const fn id(&self) -> &'static str {
        match self {
            Self::VfsMount(_) => CAP_VFS_MOUNT,
            Self::VfsLocal => CAP_VFS_LOCAL,
            Self::SrvConnect(_) => CAP_SRV_CONNECT,
            Self::IoHttp(_) => CAP_IO_HTTP,
            Self::IoMedia(_) => CAP_IO_MEDIA,
            Self::IoShell => CAP_IO_SHELL,
        }
    }
}

/// Adjacently tagged declarative capability entry in `package.json`:
/// `{ "id": "<capability-id>", "arguments"?: { ... }, "reason"?: { ... } }`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityGrantSpec {
    pub kind: CapabilityKind,
    pub reason: Option<LocalizedText>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCapabilityEnvelope {
    id: String,
    #[serde(default)]
    arguments: Option<serde_json::Value>,
    #[serde(default)]
    reason: Option<LocalizedText>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SerializeCapabilityEnvelope<'a, T: Serialize> {
    id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a LocalizedText>,
}

impl Serialize for CapabilityGrantSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let id = self.kind.id();
        let reason = self.reason.as_ref();
        match &self.kind {
            CapabilityKind::VfsMount(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::SrvConnect(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::IoHttp(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::IoMedia(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::VfsLocal | CapabilityKind::IoShell => {
                SerializeCapabilityEnvelope::<()> {
                    id,
                    arguments: None,
                    reason,
                }
                .serialize(serializer)
            }
        }
    }
}

fn parse_required_args<T: for<'de> Deserialize<'de>, E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<T, E> {
    let val =
        raw.ok_or_else(|| E::custom(format!("capability '{id}' requires an 'arguments' object")))?;
    serde_json::from_value(val)
        .map_err(|e| E::custom(format!("invalid arguments for capability '{id}': {e}")))
}

fn parse_optional_args<T: Default + for<'de> Deserialize<'de>, E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<T, E> {
    match raw {
        Some(val) => serde_json::from_value(val)
            .map_err(|e| E::custom(format!("invalid arguments for capability '{id}': {e}"))),
        None => Ok(T::default()),
    }
}

fn reject_unexpected_args<E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<(), E> {
    if raw.is_some() {
        return Err(E::custom(format!(
            "capability '{id}' does not accept 'arguments'"
        )));
    }
    Ok(())
}

impl<'de> Deserialize<'de> for CapabilityGrantSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let raw = RawCapabilityEnvelope::deserialize(deserializer)?;
        let id = raw.id.trim();
        let kind = match id {
            CAP_VFS_MOUNT => CapabilityKind::VfsMount(parse_required_args(id, raw.arguments)?),
            CAP_VFS_LOCAL => {
                reject_unexpected_args(id, raw.arguments)?;
                CapabilityKind::VfsLocal
            }
            CAP_SRV_CONNECT => CapabilityKind::SrvConnect(parse_required_args(id, raw.arguments)?),
            CAP_IO_HTTP => CapabilityKind::IoHttp(parse_required_args(id, raw.arguments)?),
            CAP_IO_MEDIA => CapabilityKind::IoMedia(parse_optional_args(id, raw.arguments)?),
            CAP_IO_SHELL => {
                reject_unexpected_args(id, raw.arguments)?;
                CapabilityKind::IoShell
            }
            other => {
                return Err(D::Error::custom(format!(
                    "unknown or disallowed capability '{other}'"
                )));
            }
        };
        Ok(Self {
            kind,
            reason: raw.reason,
        })
    }
}

impl CapabilityGrantSpec {
    pub const fn id(&self) -> &'static str {
        self.kind.id()
    }

    /// Expands a validated manifest capability entry into its canonical atomic [`GrantedCapability`] set.
    pub fn expanded_grants(&self) -> Result<Vec<GrantedCapability>, VfsError> {
        match &self.kind {
            CapabilityKind::VfsMount(args) => {
                let node = match args.node {
                    SpaceTreeNodeKind::Files => {
                        let subpath = match args.subpath.as_deref() {
                            Some(raw) => {
                                let p = VfsPath::parse(raw)?;
                                (!p.is_root()).then_some(p)
                            }
                            None => None,
                        };
                        SpaceTreeNode::Files { subpath }
                    }
                    SpaceTreeNodeKind::OwnData => SpaceTreeNode::OwnData,
                    SpaceTreeNodeKind::Apps => SpaceTreeNode::Apps,
                    SpaceTreeNodeKind::Members => SpaceTreeNode::Members,
                    SpaceTreeNodeKind::Root => SpaceTreeNode::Root,
                };
                Ok(vec![GrantedCapability::Vfs(VfsGrant::Space(
                    SpaceMountGrant {
                        scope: args.scope,
                        node,
                        mode: args.mode,
                    },
                ))])
            }
            CapabilityKind::VfsLocal => Ok(vec![GrantedCapability::Vfs(VfsGrant::LocalRead)]),
            CapabilityKind::SrvConnect(args) => {
                if args.contracts.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "srv:connect requires a non-empty contracts list".into(),
                    ));
                }
                let mut out = Vec::with_capacity(args.contracts.len());
                for raw in &args.contracts {
                    out.push(GrantedCapability::Srv(SrvGrant::parse_contract(raw)?));
                }
                Ok(out)
            }
            CapabilityKind::IoHttp(args) => {
                if args.hosts.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "io:http requires a non-empty hosts list".into(),
                    ));
                }
                let mut out = Vec::with_capacity(args.hosts.len());
                for raw in &args.hosts {
                    out.push(GrantedCapability::Io(IoGrant::Http(
                        HttpHostPattern::parse(raw)?,
                    )));
                }
                Ok(out)
            }
            CapabilityKind::IoMedia(args) => {
                Ok(vec![GrantedCapability::Io(IoGrant::Media(args.scope))])
            }
            CapabilityKind::IoShell => Ok(vec![GrantedCapability::Io(IoGrant::Shell)]),
        }
    }

    pub fn current_space_files_mount(&self) -> Option<RequestedMount> {
        let CapabilityKind::VfsMount(args) = &self.kind else {
            return None;
        };
        if args.scope != SpaceScope::Current || args.node != SpaceTreeNodeKind::Files {
            return None;
        }
        Some(RequestedMount {
            mount_point: args
                .mount_point
                .clone()
                .unwrap_or_else(|| "/space".to_owned()),
            space_subpath: args.subpath.clone().unwrap_or_else(|| "/".to_owned()),
            writable: args.mode.is_writable(),
            reason: self.reason.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<LocalizedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[serde(rename_all = "camelCase")]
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
            .filter_map(|c| match &c.kind {
                CapabilityKind::IoHttp(args) => Some(args.hosts.iter().cloned()),
                _ => None,
            })
            .flatten()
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
                    if let GrantedCapability::Vfs(VfsGrant::Space(SpaceMountGrant {
                        scope: SpaceScope::Current,
                        node: SpaceTreeNode::OwnData,
                        mode,
                    })) = grant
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

fn validate_and_normalize_capability(
    cap: &mut CapabilityGrantSpec,
    unit_kind: UnitKind,
    unit_id: &str,
    manifest_scope: DomainKind,
    seen_mount_subpaths: &mut BTreeMap<String, String>,
) -> Result<Vec<GrantedCapability>, VfsError> {
    let cap_id = cap.id();
    cap.reason = match cap.reason.take() {
        Some(raw) => Some(validate_and_normalize_localized_text(
            raw,
            &format!("unit '{unit_id}' capability '{cap_id}'.reason"),
        )?),
        None => None,
    };

    match &mut cap.kind {
        CapabilityKind::VfsMount(args) => {
            if args.scope == SpaceScope::All && manifest_scope != DomainKind::Home {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:mount(all_spaces, {}) is restricted to home-scoped packages",
                    args.node.as_str()
                )));
            }
            if args.scope == SpaceScope::Current && args.node == SpaceTreeNodeKind::Files {
                let raw_mp = args.mount_point.as_deref().unwrap_or("/space");
                let raw_sub = args.subpath.as_deref().unwrap_or("/");
                let mp = validate_app_mount_point(raw_mp)?;
                let sub = VfsPath::parse(raw_sub)?;
                args.mount_point = Some(mp.as_str().to_owned());
                args.subpath = Some(sub.as_str().to_owned());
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
            } else if args.subpath.is_some() || args.mount_point.is_some() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:mount({}, {}) does not accept custom subpath or mountPoint",
                    args.scope.as_str(),
                    args.node.as_str()
                )));
            }
        }
        CapabilityKind::VfsLocal => {
            if manifest_scope != DomainKind::Home {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:local is restricted to home-scoped packages"
                )));
            }
        }
        CapabilityKind::SrvConnect(args) => {
            if args.contracts.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_SRV_CONNECT}' requires a non-empty contracts array"
                )));
            }
            let mut normalized = BTreeSet::new();
            for raw in &args.contracts {
                let parsed = SrvGrant::parse_contract(raw)?;
                normalized.insert(parsed.contract_str().to_owned());
            }
            args.contracts = normalized.into_iter().collect();
        }
        CapabilityKind::IoHttp(args) => {
            if args.hosts.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_IO_HTTP}' requires a non-empty hosts allowlist"
                )));
            }
            let mut normalized_hosts = BTreeSet::new();
            for raw_host in &args.hosts {
                normalized_hosts.insert(validate_http_host_pattern(raw_host)?);
            }
            args.hosts = normalized_hosts.into_iter().collect();
        }
        CapabilityKind::IoMedia(_) | CapabilityKind::IoShell => {}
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
    pub fn parse_validated(bytes: &[u8], expected_id: &str) -> Result<Self, VfsError> {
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
            || block.triggers.is_some();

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
        manifest.validate_for_package(expected_id)
    }

    pub fn validate_for_package(mut self, expected_id: &str) -> Result<Self, VfsError> {
        validate_package_id(expected_id)?;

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
        if !matches!(
            ext.as_str(),
            ".svg" | ".png" | ".webp" | ".jpg" | ".jpeg" | ".gif"
        ) {
            return Err(VfsError::InvalidInput(format!(
                "unsupported package icon extension '{}' (expected .svg, .png, .webp, .jpg, or .gif)",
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
            validate_capability_invariants(&unit_grants, manifest_scope)?;

            // Strictly validate userland `provides`: reserved `kernel.*` contracts are forbidden.
            let mut normalized_provides = BTreeSet::new();
            for raw_contract in &unit.provides {
                let parsed = ContractId::parse_userland(raw_contract)?;
                normalized_provides.insert(parsed.as_str().to_owned());
            }
            unit.provides = normalized_provides.into_iter().collect();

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
                        let parsed = ContractId::parse_userland(contract)?;
                        *contract = parsed.as_str().to_owned();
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
        }

        detect_unit_cycles(&self.units)?;
        validate_capability_invariants(&pkg_grants, manifest_scope)?;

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
    /// grants and approved `current_space/files` mounts).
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

    /// Returns `true` when `incoming` widens any unit's structured three-plane capabilities
    /// (checked by pure product-lattice [`GrantedCapability::is_covered_by`]), `exported`
    /// exposure, `provides` contracts, non-intent triggers, or `current_space/files` mount points.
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
        ".gif" => "image/gif".to_owned(),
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
        return Err(VfsError::InvalidInput("package icon size invalid".into()));
    }
    super::space_meta::validate_and_encode_icon(file_name, &bytes).map(|(_, url)| url)
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    #[test]
    fn enforces_bcp47_keys_no_npm_fallback_and_deterministic_resolution() {
        let valid = serde_json::json!({
            "name": "org.example.i18n",
            "version": "1.0.0",
            "description": "npm english fallback that must be ignored",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Notes", "zh-cn": "笔记" },
                "description": { "en": "Collaborative notes", "zh-hans-cn": "协作笔记" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": "io:http",
                        "arguments": { "hosts": ["api.example.com"] },
                        "reason": { "en": "Sync remote API", "zh": "同步远端接口" }
                    }
                ]
            }
        });
        let parsed = AppManifest::parse_validated(
            serde_json::to_vec(&valid).unwrap().as_slice(),
            "org.example.i18n",
        )
        .expect("valid i18n manifest");

        assert_eq!(parsed.name.get("zh-CN").map(String::as_str), Some("笔记"));
        assert_eq!(resolve_localized_text(&parsed.name, "zh-Hans-CN"), "Notes");
        assert_eq!(resolve_localized_text(&parsed.name, "zh-CN"), "笔记");
        let desc = parsed.description.as_ref().expect("description");
        assert_eq!(resolve_localized_text(desc, "zh-Hans-CN"), "协作笔记");
        assert_eq!(resolve_localized_text(desc, "fr-FR"), "Collaborative notes");
    }

    #[test]
    fn rejects_plain_string_display_name_description_and_reasons() {
        let plain_name = serde_json::json!({
            "name": "org.example.bad",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": "Bad Plain String",
                "icon": "assets/icon.svg",
                "entry": "index.html"
            }
        });
        assert!(
            AppManifest::parse_validated(
                &serde_json::to_vec(&plain_name).unwrap(),
                "org.example.bad"
            )
            .is_err()
        );

        let missing_tier2_reason = serde_json::json!({
            "name": "org.example.bad",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "No Reason" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    { "id": "io:shell" }
                ]
            }
        });
        assert!(
            AppManifest::parse_validated(
                &serde_json::to_vec(&missing_tier2_reason).unwrap(),
                "org.example.bad"
            )
            .is_err()
        );
    }

    #[test]
    fn three_plane_lattice_dual_redlines_and_kernel_contract_isolation() {
        // 1. Canonical key roundtrip across all 3 planes.
        let sample_caps = vec![
            GrantedCapability::Vfs(VfsGrant::LocalRead),
            GrantedCapability::vfs_space(
                SpaceScope::Current,
                SpaceTreeNode::OwnData,
                VfsMountMode::Rw,
            ),
            GrantedCapability::vfs_space(
                SpaceScope::Current,
                SpaceTreeNode::Files {
                    subpath: Some(VfsPath::parse("/docs/sub").unwrap()),
                },
                VfsMountMode::Ro,
            ),
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw),
            GrantedCapability::kernel_srv(KernelContract::Wm),
            GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Any)),
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(
                ContractId::parse_userland("org.example.llm@1").unwrap(),
            ))),
            GrantedCapability::Io(IoGrant::Http(
                HttpHostPattern::parse("*.openai.com").unwrap(),
            )),
            GrantedCapability::Io(IoGrant::Media(MediaDeviceScope::Microphone)),
            GrantedCapability::Io(IoGrant::Shell),
        ];
        for cap in &sample_caps {
            let key = cap.to_key();
            let round = GrantedCapability::parse_key(&key).expect("bijective parse_key");
            assert_eq!(&round, cap, "key mismatch for {key}");
        }

        // 2. Wildcard userland `srv:connect:*` NEVER covers any KernelContract.
        let userland_any = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Any));
        let userland_llm = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(
            ContractId::parse_userland("org.example.llm@1").unwrap(),
        )));
        for &kc in KernelContract::ALL {
            let kcap = GrantedCapability::kernel_srv(kc);
            assert!(
                !kcap.is_covered_by(&userland_any),
                "wildcard '*' must NEVER cover kernel contract {}",
                kc.as_str()
            );
            assert!(!kcap.is_runtime_granted_by(&userland_any));
        }
        // Manifest upper-bound coverage vs runtime grant distinction for userland `*`:
        assert!(userland_llm.is_covered_by(&userland_any));
        assert!(!userland_llm.is_runtime_granted_by(&userland_any));
        assert!(userland_llm.is_runtime_granted_by(&userland_llm));

        // 3. `provides` forbids `kernel.*` contracts.
        assert!(ContractId::parse_userland("kernel.wm@1").is_err());
        assert!(ContractId::parse_userland("kernel.custom.fake@1").is_err());
        assert!(ContractId::parse_userland("org.example.llm@1").is_ok());

        // 4. Product lattice order on SpaceMountGrant.
        let current_docs_ro = GrantedCapability::vfs_space(
            SpaceScope::Current,
            SpaceTreeNode::Files {
                subpath: Some(VfsPath::parse("/docs").unwrap()),
            },
            VfsMountMode::Ro,
        );
        let current_files_rw = GrantedCapability::vfs_space(
            SpaceScope::Current,
            SpaceTreeNode::Files { subpath: None },
            VfsMountMode::Rw,
        );
        let all_root_rw =
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw);
        assert!(current_docs_ro.is_covered_by(&current_files_rw));
        assert!(!current_files_rw.is_covered_by(&current_docs_ro));
        assert!(current_files_rw.is_covered_by(&all_root_rw));
        assert!(!all_root_rw.is_covered_by(&current_files_rw));

        // 5. Dual redlines:
        // Redline 1: AMBIENT_BULK_DATA ⊥ NETWORK_EGRESS
        let http_any = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
        for bulk in [
            GrantedCapability::vfs_space(
                SpaceScope::All,
                SpaceTreeNode::Files { subpath: None },
                VfsMountMode::Ro,
            ),
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::OwnData, VfsMountMode::Rw),
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Apps, VfsMountMode::Rw),
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Members, VfsMountMode::Ro),
            GrantedCapability::vfs_space(
                SpaceScope::Current,
                SpaceTreeNode::Root,
                VfsMountMode::Ro,
            ),
            GrantedCapability::Vfs(VfsGrant::LocalRead),
            GrantedCapability::kernel_srv(KernelContract::DomainsAllRead),
        ] {
            let set = BTreeSet::from([bulk.clone(), http_any.clone()]);
            assert!(
                validate_capability_invariants(&set, DomainKind::Home).is_err(),
                "air-gap redline must reject {bulk} + io:http"
            );
        }

        // Redline 2: RAW_ROOT_STORAGE ⊥ HOST_CONTROL_PLANE
        for raw_root in [
            GrantedCapability::vfs_space(
                SpaceScope::Current,
                SpaceTreeNode::Root,
                VfsMountMode::Ro,
            ),
            GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw),
            GrantedCapability::Vfs(VfsGrant::LocalRead),
        ] {
            for ctrl in [
                GrantedCapability::kernel_srv(KernelContract::Wm),
                GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
            ] {
                let set = BTreeSet::from([raw_root.clone(), ctrl.clone()]);
                assert!(
                    validate_capability_invariants(&set, DomainKind::Home).is_err(),
                    "control-plane isolation redline must reject {raw_root} + {ctrl}"
                );
            }
        }

        // Valid combination: Agent (`current_space:own_data:rw` + `io:http:*` + `srv:connect:*`).
        let agent_set = BTreeSet::from([
            GrantedCapability::vfs_space(
                SpaceScope::Current,
                SpaceTreeNode::OwnData,
                VfsMountMode::Rw,
            ),
            http_any,
            userland_any,
            GrantedCapability::kernel_srv(KernelContract::PkgRead),
            GrantedCapability::Io(IoGrant::Shell),
        ]);
        assert!(validate_capability_invariants(&agent_set, DomainKind::Home).is_ok());

        // Legacy `actions` field and legacy capability IDs are strictly rejected.
        let legacy_actions = serde_json::json!({
            "name": "org.example.legacy",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Legacy" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "actions": []
            }
        });
        assert!(
            AppManifest::parse_validated(
                &serde_json::to_vec(&legacy_actions).unwrap(),
                "org.example.legacy"
            )
            .is_err()
        );
    }
}
