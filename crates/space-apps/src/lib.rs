//! L4.5 Noosalt OS Unit microkernel, process tree, package installation manager
//! (`/local/apps`), unified `/local/etc` bindings, kernel content-type sniffer,
//! and capability-delegated `sys.open` / `sys.saveAs`.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod bindings;
pub mod content_type;
pub mod manifest;
pub mod open;
pub mod package;
pub mod personal;
pub mod process;
pub mod space_meta;

pub use bindings::{BindingEntry, BindingMatchKind, BindingScope, normalize_binding_key};
pub use content_type::{
    ContentTypeInfo, has_known_extension, normalize_extension, sniff_content_type,
};
pub use manifest::{
    AppBuildSpec, AppManifest, ApprovedMount, CAP_BINDINGS_MANAGE, CAP_CONVERSATIONS,
    CAP_EVENT_BUS, CAP_HOME_AGENT, CAP_INTENT_OPEN, CAP_INTENT_PICK_FILES, CAP_INTENT_SAVE_AS,
    CAP_MEMBER_CHANNEL, CAP_MEMBERS_MANAGE, CAP_MEMBERS_READ, CAP_NET_HTTP, CAP_PKG_MANAGE,
    CAP_PKG_READ, CAP_REALTIME, CAP_SERVICE_BACKGROUND, CAP_SHELL_EXEC, CAP_WM,
    CONTRACT_BUILDER_STATIC, CONTRACT_BUILDER_TSX, CONTRACT_SURFACE_DESKTOP, FileHandlerSpec,
    LaunchMode, PKG_AGENT, PKG_APP_STORE, PKG_CHAT, PKG_DESKTOP, PKG_FILES, PKG_MARKDOWN,
    PKG_MEMBERS, PKG_TERMINAL, PKG_TEXT_EDITOR, RequestedMount, ServiceSpec, UnitActivation,
    UnitKind, UnitSpec, UnitTrigger, build_app_sandboxed, compute_app_tree_hash,
    is_reserved_system_package, topic_pattern_matches, validate_app_mount_point,
    validate_event_topic, validate_package_id,
};
pub use open::{
    MatchTier, OpenDecisionKind, OpenHandlerCandidate, OpenResolution, OpenResolveRequest,
};
pub use package::{
    InstalledPackageRecord, PackageAvailabilityScope, PackageInstallStatus, PackageSourceKind,
    PackageSummary, SysTree, UnitSummary,
};
pub use personal::{
    PERSONAL_AGENT_DIR, PersonalSpaceBookmark, ensure_personal_dir_all, list_space_bookmarks,
    ready_personal_space, record_space_bookmark,
};
pub use process::{
    AppBundleFile, AppProcess, CommittedOpen, LaunchedProcess, OpenTargetInfo,
    PackageInstallOutcome, PackageUninstallOutcome, ProcessKind, ProcessManager,
    ProcessStreamingWriteTarget, ProcessSummary, RealtimeResourceBinding,
    SAVE_AS_HEADER_SNIFF_BYTES, SaveAsStreamTarget, TargetKind, UnitTriggerMatch,
};
pub use space_meta::{
    SPACE_ICONS_DIR, SPACE_MANIFEST_PATH, SpaceIconCache, SpaceManifest, clear_space_icon,
    resolve_space_icon_data_url, resolve_space_icon_path, set_space_icon, validate_and_encode_icon,
    validate_and_encode_space_icon, validate_safe_svg,
};
