//! L4.5 Noosalt OS process tree, package installation manager (`/local/apps`),
//! local preferences (`/local/etc`), kernel content-type sniffer, and
//! capability-delegated `sys.open` / `sys.saveAs`.

pub mod content_type;
pub mod manifest;
pub mod open;
pub mod package;
pub mod prefs;
pub mod process;

pub use content_type::{ContentTypeInfo, normalize_extension, sniff_content_type};
pub use manifest::{
    AppBuildSpec, AppManifest, ApprovedMount, CAP_HOST_PICK_FILES, CAP_PKG_MANAGE, CAP_PKG_READ,
    CAP_PREFS_MANAGE, CAP_PROC_MANAGE, CAP_SERVICE_BACKGROUND, CAP_SHELL_EXEC, CAP_SYS_OPEN,
    CAP_SYS_SAVE_AS, FileHandlerSpec, LaunchMode, RequestedMount, ServiceSpec, build_app_sandboxed,
    compute_app_tree_hash, validate_app_mount_point,
};
pub use open::{
    MatchTier, OpenDecisionKind, OpenHandlerCandidate, OpenResolution, OpenResolveRequest,
};
pub use package::{
    InstalledPackageRecord, PackageInstallStatus, PackageSourceKind, PackageSummary,
};
pub use prefs::{OpenPrefMatchKind, OpenPrefScope, OpenWithPrefEntry};
pub use process::{
    AppProcess, CommittedOpen, LaunchedProcess, OpenTargetInfo, PackageInstallOutcome,
    PackageUninstallOutcome, ProcessKind, ProcessManager, ProcessSummary,
};
