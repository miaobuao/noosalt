use std::collections::BTreeSet;
use std::num::NonZeroU32;

use peer_fabric::{AccessDomainId, UserId};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsError, VfsPath};

use super::{
    CAP_IO_HTTP, CAP_IO_MEDIA, CAP_IO_SHELL, CAP_SRV_CONNECT, CAP_VFS_LOCAL, CAP_VFS_MOUNT,
};

const MAX_EVENT_TOPIC_LEN: usize = 128;
const MAX_PACKAGE_ID_LEN: usize = 128;
const MAX_CONTRACT_ID_LEN: usize = 128;

/// Axis 1: local authenticated account identity (never self-reported by user-space).
pub type Actor = UserId;

/// Axis 2: stable, globally unambiguous package provenance identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PackageRef {
    Bundled { id: String },
    Domain { source: AccessDomainId, id: String },
}

impl PackageRef {
    pub fn bundled(id: impl Into<String>) -> Self {
        Self::Bundled { id: id.into() }
    }

    pub fn domain(source: AccessDomainId, id: impl Into<String>) -> Self {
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

    pub fn source_domain(&self) -> Option<AccessDomainId> {
        match self {
            Self::Bundled { .. } => None,
            Self::Domain { source, .. } => Some(*source),
        }
    }

    /// Canonical package provenance key used for subdomain `app_tag` ownership,
    /// `GrantStore` subjects, and instance metadata:
    /// - Distribution-bundled source packages: `bundled:<pkgId>` (<= 136 bytes)
    /// - Space-origin packages: `origin:<64-hex-source-domain>:<pkgId>` (<= 200 bytes)
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Bundled { id } => format!("bundled:{id}"),
            Self::Domain { source, id } => {
                format!("origin:{}:{id}", hex::encode(source.as_bytes()))
            }
        }
    }
}

/// Authoritative three-tuple subject for per-unit local state and capability grants.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UnitSubject {
    pub actor: Actor,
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
// Plane 1: Data Plane — Path-Based Space VFS Lattice (`VfsPath × VfsMountMode`) + `/local`
// =============================================================================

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

/// Product-lattice Space VFS mount grant (`VfsPath × VfsMountMode`).
///
/// Manifest declares only the normalized in-volume path prefix and access mode;
/// which Spaces receive this mount is governed independently by the user's
/// `SpaceBinding` (`All | Selected`) in `GrantStore`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpaceMountGrant {
    pub path: VfsPath,
    pub mode: VfsMountMode,
}

impl SpaceMountGrant {
    pub fn new(path: VfsPath, mode: VfsMountMode) -> Self {
        Self { path, mode }
    }

    pub fn is_covered_by(&self, older: &Self) -> bool {
        self.mode <= older.mode && self.path.strip_prefix(&older.path).is_some()
    }

    pub fn tier(&self) -> CapabilityTier {
        if self.mode == VfsMountMode::Ro && self.path.as_str() == "/.meta/members" {
            CapabilityTier::Tier1
        } else {
            CapabilityTier::Tier2
        }
    }

    pub fn to_key(&self) -> String {
        format!(
            "{CAP_VFS_MOUNT}:{}:{}",
            self.mode.as_str(),
            self.path.as_str()
        )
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

/// Orthogonal single-dimension security attribute bitset for privilege isolation enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapabilitySecurityFlags(u8);

impl CapabilitySecurityFlags {
    pub const NONE: Self = Self(0);
    pub const RAW_ROOT_STORAGE: Self = Self(1 << 0);
    pub const HOST_CONTROL_PLANE: Self = Self(1 << 1);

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

    pub fn vfs_space(path: VfsPath, mode: VfsMountMode) -> Self {
        Self::Vfs(VfsGrant::Space(SpaceMountGrant { path, mode }))
    }

    pub fn parse_key(raw: &str) -> Option<Self> {
        if raw == CAP_VFS_LOCAL {
            return Some(Self::Vfs(VfsGrant::LocalRead));
        }
        if let Some(rest) = raw.strip_prefix("vfs:mount:") {
            let (mode_raw, path_raw) = rest.split_once(':')?;
            let mode = VfsMountMode::parse(mode_raw)?;
            let path = VfsPath::parse(path_raw).ok()?;
            if path.as_str() != path_raw {
                return None;
            }
            return Some(Self::Vfs(VfsGrant::Space(SpaceMountGrant { path, mode })));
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
            Self::Vfs(VfsGrant::LocalRead) => CapabilitySecurityFlags::RAW_ROOT_STORAGE,
            Self::Vfs(VfsGrant::Space(m)) if m.path.is_root() || m.path.as_str() == "/data" => {
                CapabilitySecurityFlags::RAW_ROOT_STORAGE
            }
            Self::Vfs(VfsGrant::Space(_)) => CapabilitySecurityFlags::NONE,
            Self::Srv(SrvGrant::Kernel(KernelContract::Wm | KernelContract::DomainsGovernance)) => {
                CapabilitySecurityFlags::HOST_CONTROL_PLANE
            }
            Self::Srv(_) => CapabilitySecurityFlags::NONE,
            Self::Io(_) => CapabilitySecurityFlags::NONE,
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

/// Enforces the privilege isolation invariant across manifest validation, installation approval,
/// process spawning, and runtime `GrantStore` mutations:
/// `!(RAW_ROOT_STORAGE && HOST_CONTROL_PLANE)`.
pub fn validate_capability_invariants(
    grants: &BTreeSet<GrantedCapability>,
) -> Result<(), VfsError> {
    let mut flags = CapabilitySecurityFlags::NONE;
    for grant in grants {
        flags = flags.union(grant.security_flags());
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
