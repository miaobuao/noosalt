mod bundle;
mod capability_lattice;
mod i18n;
#[cfg(test)]
mod manifest_tests;
mod parser;
mod spec;

pub use bundle::{build_app_sandboxed, compute_app_tree_hash, validate_app_mount_point};
pub(crate) use bundle::{
    collect_tree_entries, guess_bundle_mime, load_safe_icon_data_url, require_valid_package_icon,
};
pub use capability_lattice::{
    Actor, CapabilitySecurityFlags, CapabilityTier, ContextDomain, ContractId, ContractPattern,
    DomainKind, GrantedCapability, HttpHostPattern, IoGrant, KernelContract, MediaDeviceScope,
    PackageRef, SpaceMountGrant, SpaceScope, SpaceTreeNode, SpaceTreeNodeKind, SrvGrant,
    UnitSubject, VfsGrant, VfsMountMode, capability_tier, http_host_matches_pattern,
    parse_capability_set, topic_pattern_matches, validate_capability_invariants,
    validate_event_topic, validate_http_host_pattern, validate_package_id, validate_semver,
};
pub use i18n::{
    LocalizedText, canonicalize_bcp47_tag, resolve_localized_text,
    validate_and_normalize_localized_text, validate_host_asset_slot,
};
pub use spec::{
    AppBuildSpec, AppManifest, ApprovedMount, CapabilityGrantSpec, CapabilityKind, FileHandlerSpec,
    IntentTargetKind, IoHttpArgs, IoMediaArgs, LaunchType, RequestedMount, ServiceSpec,
    SpaceMountArgs, SrvConnectArgs, SurfaceRole, UnitActivation, UnitKind, UnitSpec, UnitTrigger,
};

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

pub const MIN_TIMER_TRIGGER_INTERVAL_SECS: u64 = 300;
pub const MAX_SERVICE_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_SERVICE_IDLE_TIMEOUT_SECS: u64 = 60;
pub const MAX_ONESHOT_DURATION_SECS: u64 = 120;
