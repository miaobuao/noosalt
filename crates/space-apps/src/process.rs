use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};

use crdt_doc::{CrdtDoc, DocEdit};
use peer_runtime::RuntimeHandle;
use protocol_types::{FileImportId, FileVersionId, ResourceRef, SpaceId};
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{
    DevBackend, HandleId, MountInfo, Namespace, ReadOnlyBackend, ScopedFuture, SingleFileBackend,
    StaticTreeBackend, SubtreeBackend, VfsBackend, VfsError, VfsFileTip, VfsFileVersion,
    VfsNodeKind, VfsPath, VfsReadChunk,
};
use space_vfs_adapters::{
    LocalFsBackend, OpenedCrdtDoc, SpaceBackend, SpaceResourceBackend, SpaceStreamingWriteTarget,
    map_runtime_err,
};
use tokio::sync::Mutex;

use crate::bindings::{
    BindingEntry, BindingMatchKind, BindingScope, clear_binding, list_bindings,
    normalize_binding_key, purge_all_space_bindings_for_package, purge_global_bindings_for_package,
    resolve_contract_binding, set_binding,
};
use crate::content_type::sniff_content_type;
use crate::manifest::{
    ApprovedMount, CAP_BINDINGS_MANAGE, CAP_CONVERSATIONS, CAP_EVENT_BUS, CAP_HOME_AGENT,
    CAP_INTENT_OPEN, CAP_INTENT_SAVE_AS, CAP_MEMBER_CHANNEL, CAP_MEMBERS_MANAGE, CAP_MEMBERS_READ,
    CAP_NET_HTTP, CAP_PKG_MANAGE, CAP_PKG_READ, CAP_REALTIME, CAP_SERVICE_BACKGROUND,
    CAP_SHELL_EXEC, CAP_WM, CONTRACT_SURFACE_DESKTOP, LaunchMode, PKG_AGENT, PKG_DESKTOP,
    UnitActivation, UnitKind, UnitTrigger, collect_tree_entries, guess_bundle_mime,
    is_reserved_system_package, load_safe_icon_data_url, topic_pattern_matches,
    validate_app_mount_point, validate_event_topic, validate_package_id,
};
use crate::open::{
    OpenDecisionKind, OpenHandlerCandidate, OpenResolution, OpenResolveRequest,
    resolve_open_candidates,
};
use crate::package::{
    CatalogSourceCache, PackageAvailabilityScope, PackageSummary, ResolvedRunnablePackage, SysTree,
    inspect_catalog_package, install_or_update_package, is_package_installed_in_any_space,
    list_catalog_packages, list_installed_packages, list_installed_unit_sources,
    parse_space_id_hex, reconcile_personal_packages, resolve_builtin_package,
    resolve_runnable_package, uninstall_package,
};
use crate::personal::{
    PERSONAL_AGENT_DIR, PERSONAL_PKG_BOOKMARKS_PATH, ensure_personal_dir_all, ready_personal_space,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TargetKind {
    SpaceGraphical,
    SpaceRescue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProcessKind {
    Gui,
    Service,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenTargetInfo {
    pub handle_id: String,
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub mime: String,
    pub action: String,
    pub writable: bool,
}

type ResolvedSpaceMountWithEpoch<R, O> = (Arc<SpaceBackend<R, O>>, VfsPath, u64);

struct BoundOpenFile<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    file_vfs_path: VfsPath,
    source_space_path: Option<VfsPath>,
    source_space_backend: Option<Arc<SpaceBackend<R, O>>>,
    source_resource: Option<Arc<SpaceResourceBackend<R, O>>>,
    target_info: OpenTargetInfo,
}

#[derive(Clone)]
struct BoundSpaceMount<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    backend: Arc<SpaceBackend<R, O>>,
    mount_point: String,
    space_subpath: String,
    writable: bool,
}

type ExistingOpenHandle<R, O> = (Arc<AppProcess<R, O>>, OpenTargetInfo);

pub const SAVE_AS_HEADER_SNIFF_BYTES: usize = 4096;

pub enum ProcessStreamingWriteTarget<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    Space {
        space_backend: Arc<SpaceBackend<R, O>>,
        stream: Box<SpaceStreamingWriteTarget>,
        mount_revocation_epoch: u64,
    },
    NonSpaceBuffered {
        vfs_path: VfsPath,
        mount_revocation_epoch: u64,
        buffer: Vec<u8>,
    },
}

impl<R, O> ProcessStreamingWriteTarget<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn mount_revocation_epoch(&self) -> u64 {
        match self {
            Self::Space {
                mount_revocation_epoch,
                ..
            }
            | Self::NonSpaceBuffered {
                mount_revocation_epoch,
                ..
            } => *mount_revocation_epoch,
        }
    }

    pub fn import_id(&self) -> Option<FileImportId> {
        match self {
            Self::Space { stream, .. } => Some(stream.import_id),
            Self::NonSpaceBuffered { .. } => None,
        }
    }

    pub async fn write_chunk(
        &mut self,
        offset: u64,
        chunk: &[u8],
        max_non_space_bytes: usize,
    ) -> Result<(), VfsError> {
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => {
                space_backend
                    .feed_streaming_write_chunk(stream, offset, chunk)
                    .await
            }
            Self::NonSpaceBuffered { buffer, .. } => {
                if offset != buffer.len() as u64 {
                    return Err(VfsError::Conflict);
                }
                let next_len = buffer
                    .len()
                    .checked_add(chunk.len())
                    .ok_or_else(|| VfsError::InvalidInput("write exceeds size limit".into()))?;
                if next_len > max_non_space_bytes {
                    return Err(VfsError::InvalidInput(
                        "non-space write exceeds maximum buffer size".into(),
                    ));
                }
                buffer.extend_from_slice(chunk);
                Ok(())
            }
        }
    }

    pub async fn commit(&self, proc_ref: &AppProcess<R, O>) -> Result<Option<String>, VfsError> {
        proc_ref.verify_streaming_epoch(self.mount_revocation_epoch())?;
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend.commit_streaming_write(stream).await.map(Some),
            Self::NonSpaceBuffered {
                vfs_path, buffer, ..
            } => {
                proc_ref.namespace.write(vfs_path, buffer).await?;
                Ok(None)
            }
        }
    }

    pub async fn abort(&self) -> Result<(), VfsError> {
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend.abort_streaming_write(stream).await,
            Self::NonSpaceBuffered { .. } => Ok(()),
        }
    }
}

pub struct SaveAsStreamTarget<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub space_backend: Arc<SpaceBackend<R, O>>,
    pub target_space_path: VfsPath,
    pub file_name: String,
    pub stream: SpaceStreamingWriteTarget,
    pub header_preview: Vec<u8>,
}

impl<R, O> SaveAsStreamTarget<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn capture_header_bytes(&mut self, chunk: &[u8]) {
        if self.header_preview.len() >= SAVE_AS_HEADER_SNIFF_BYTES {
            return;
        }
        let remaining = SAVE_AS_HEADER_SNIFF_BYTES - self.header_preview.len();
        let take = remaining.min(chunk.len());
        self.header_preview.extend_from_slice(&chunk[..take]);
    }
}

struct BindSingleFileParams<'a, R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    backend: Arc<dyn VfsBackend>,
    backend_path: VfsPath,
    source_space_path: Option<VfsPath>,
    source_space_backend: Option<Arc<SpaceBackend<R, O>>>,
    source_resource: Option<Arc<SpaceResourceBackend<R, O>>>,
    display_path: String,
    file_name: &'a str,
    mime: String,
    action: &'a str,
    writable: bool,
}

fn narrow_unit_mounts(
    approved_mounts: &[ApprovedMount],
    requested_mounts: &[crate::manifest::RequestedMount],
) -> Result<Vec<ApprovedMount>, VfsError> {
    let mut narrowed = Vec::new();
    let mut used_mount_points = BTreeSet::new();
    for req in requested_mounts {
        if !used_mount_points.insert(req.mount_point.clone()) {
            continue;
        }
        let req_sub = VfsPath::parse(&req.space_subpath)?;
        if let Some(granted) = approved_mounts
            .iter()
            .find(|g| g.mount_point == req.mount_point)
        {
            let granted_sub = VfsPath::parse(&granted.space_subpath)?;
            let narrowed_subpath = if granted_sub.strip_prefix(&req_sub).is_some() {
                Some(granted.space_subpath.clone())
            } else if req_sub.strip_prefix(&granted_sub).is_some() {
                Some(req.space_subpath.clone())
            } else {
                None
            };
            if let Some(space_subpath) = narrowed_subpath {
                narrowed.push(ApprovedMount {
                    mount_point: req.mount_point.clone(),
                    space_subpath,
                    writable: granted.writable && req.writable,
                });
            }
        } else {
            // Allow a unit to mount a strictly narrower descendant subpath under
            // any package-approved mount at its own manifest-validated mount point.
            let mut covering_writable: Option<bool> = None;
            for granted in approved_mounts {
                let granted_sub = VfsPath::parse(&granted.space_subpath)?;
                if req_sub.strip_prefix(&granted_sub).is_some() {
                    let w = granted.writable && req.writable;
                    covering_writable = Some(covering_writable.unwrap_or(false) || w);
                }
            }
            if let Some(writable) = covering_writable {
                narrowed.push(ApprovedMount {
                    mount_point: req.mount_point.clone(),
                    space_subpath: req.space_subpath.clone(),
                    writable,
                });
            }
        }
    }
    Ok(narrowed)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: String,
    pub space_hex: String,
    pub built_in: bool,
    pub active_target: Option<OpenTargetInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppBundleFile {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LaunchedProcess {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: String,
    pub icon_data_url: Option<String>,
    pub accent: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchMode,
    pub built_in: bool,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFile>,
    pub mounts: Vec<MountInfo>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommittedOpen {
    pub reused_existing: bool,
    pub launched: Option<LaunchedProcess>,
    pub pid: u64,
    pub target: OpenTargetInfo,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageInstallOutcome {
    pub summary: PackageSummary,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUninstallOutcome {
    pub removed: bool,
    pub killed_pids: Vec<u64>,
}

enum ResolvedCallerSource<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    Space {
        space_path: VfsPath,
        space_backend: Arc<SpaceBackend<R, O>>,
        source_resource: Option<Arc<SpaceResourceBackend<R, O>>>,
        display_path: String,
        writable: bool,
    },
    NonSpace {
        backend: Arc<dyn VfsBackend>,
        backend_path: VfsPath,
        display_path: String,
        writable: bool,
    },
}

pub type ResolvedSpaceMount<R, O> = (Arc<SpaceBackend<R, O>>, VfsPath);

enum ResolvedOpenHandle<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    Space {
        res: Arc<SpaceResourceBackend<R, O>>,
        space_backend: Option<Arc<SpaceBackend<R, O>>>,
    },
    NonSpace,
    NotOpenHandle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealtimeResourceBinding {
    pub target: ResourceRef,
    pub expected_space_path: Option<VfsPath>,
    pub mount_revocation_epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitTriggerMatch {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub unit_kind: UnitKind,
    pub activation: UnitActivation,
    pub trigger: UnitTrigger,
}

/// Plan 9 process execution unit: owns a private capability [`Namespace`].
/// Processes launched inside a Space Desktop carry an optional default `space`
/// context; standalone user-session processes have `space: None` and obtain all
/// Space access strictly through explicit `bind`/`unbind` mounts in `namespace`.
pub struct AppProcess<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub unit_id: Option<String>,
    pub space: Option<SpaceId>,
    pub source_space: Option<SpaceId>,
    pub app_id: String,
    pub name: String,
    pub built_in: bool,
    pub safe_mode: bool,
    pub namespace: Arc<Namespace>,
    runtime: RuntimeHandle<R, O>,
    space_mounts: RwLock<Vec<BoundSpaceMount<R, O>>>,
    open_handles: RwLock<Vec<BoundOpenFile<R, O>>>,
    capabilities: BTreeSet<String>,
    next_handle_seq: AtomicU64,
}

impl<R, O> AppProcess<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }

    pub fn capabilities(&self) -> Vec<String> {
        self.capabilities.iter().cloned().collect()
    }

    pub fn require_space(&self) -> Result<SpaceId, VfsError> {
        self.space.ok_or(VfsError::PermissionDenied)
    }

    /// Plan 9 live masked view for sandboxed shell execution: reflects live parent
    /// `bind`/`unbind`/`invalidate` updates immediately while hiding private app/agent
    /// state (`/var`, `/home`) whenever the process acts as an agent (`CAP_NET_HTTP` /
    /// `CAP_HOME_AGENT`), so revoked mounts disappear instantaneously even across open PTYs.
    pub fn fork_shell_namespace(&self) -> Result<Arc<Namespace>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        if self.has_capability(CAP_NET_HTTP) || self.has_capability(CAP_HOME_AGENT) {
            return Ok(Arc::new(Namespace::masked_view(
                Arc::clone(&self.namespace),
                [VfsPath::parse("/var")?, VfsPath::parse("/home")?],
            )?));
        }
        Ok(Arc::clone(&self.namespace))
    }

    fn resolve_open_handle(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<ResolvedOpenHandle<R, O>, VfsError> {
        let handles = self
            .open_handles
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        for h in handles.iter() {
            if &h.file_vfs_path == vfs_path {
                if require_writable && !h.target_info.writable {
                    return Err(VfsError::ReadOnly);
                }
                return Ok(match &h.source_resource {
                    Some(res) => ResolvedOpenHandle::Space {
                        res: Arc::clone(res),
                        space_backend: h.source_space_backend.clone(),
                    },
                    None => ResolvedOpenHandle::NonSpace,
                });
            }
        }
        Ok(ResolvedOpenHandle::NotOpenHandle)
    }

    fn resolve_space_mount_with_epoch(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<ResolvedSpaceMountWithEpoch<R, O>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            let epoch = self.namespace.mount_revocation_epoch();
            for h in handles.iter() {
                if &h.file_vfs_path == vfs_path {
                    if require_writable && !h.target_info.writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let sp = h.source_space_path.clone().ok_or(VfsError::NotFound)?;
                    let sb = h.source_space_backend.clone().ok_or(VfsError::NotFound)?;
                    return Ok((sb, sp, epoch));
                }
            }
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        let epoch = self.namespace.mount_revocation_epoch();
        let mut best: Option<(usize, &BoundSpaceMount<R, O>, VfsPath)> = None;
        for m in mounts.iter() {
            let mp = VfsPath::parse(&m.mount_point)?;
            if let Some(rel) = vfs_path.strip_prefix(&mp) {
                let depth = mp.as_str().len();
                if best.as_ref().is_none_or(|(d, _, _)| depth >= *d) {
                    best = Some((depth, m, rel));
                }
            }
        }
        let (_, matched, rel) = best.ok_or(VfsError::NotFound)?;
        if require_writable && !matched.writable {
            return Err(VfsError::ReadOnly);
        }
        let sub = VfsPath::parse(&matched.space_subpath)?;
        let resolved_path = if rel.is_root() {
            sub
        } else {
            sub.join(rel.as_str().trim_start_matches('/'))?
        };
        Ok((Arc::clone(&matched.backend), resolved_path, epoch))
    }

    /// Resolve a mounted VFS path to its backing `(SpaceBackend, SpacePath)`
    /// across any mounted Space (`/space`, `/home`, `/ctx/*`, or `/open/*`).
    pub fn resolve_space_mount(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<(Arc<SpaceBackend<R, O>>, VfsPath), VfsError> {
        self.resolve_space_mount_with_epoch(vfs_path, require_writable)
            .map(|(backend, path, _)| (backend, path))
    }

    /// Map a mounted Space VFS path onto its underlying Space path.
    pub fn resolve_space_path(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<VfsPath, VfsError> {
        self.resolve_space_mount(vfs_path, require_writable)
            .map(|(_, p)| p)
    }

    /// Resolve a process VFS path onto an immutable kernel `ResourceRef` if
    /// accessible inside the process namespace (rejecting directories and `/var`/`/sys`).
    pub async fn resolve_realtime_resource(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<ResourceRef, VfsError> {
        Ok(self
            .resolve_realtime_binding(vfs_path, require_writable)
            .await?
            .target)
    }

    /// Resolve a process VFS path onto a realtime binding carrying the mount
    /// revocation epoch and resolved Space path captured coherently under the
    /// mount table lock so concurrent revoke/rebind cannot install stale entries.
    pub async fn resolve_realtime_binding(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<RealtimeResourceBinding, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            let epoch = self.namespace.mount_revocation_epoch();
            for h in handles.iter() {
                if &h.file_vfs_path == vfs_path {
                    if require_writable && !h.target_info.writable {
                        return Err(VfsError::ReadOnly);
                    }
                    return match &h.source_resource {
                        Some(res) => Ok(RealtimeResourceBinding {
                            target: res.resource_ref(),
                            expected_space_path: None,
                            mount_revocation_epoch: epoch,
                        }),
                        None => Err(VfsError::PermissionDenied),
                    };
                }
            }
        }
        let (space_backend, space_path, mount_revocation_epoch) =
            self.resolve_space_mount_with_epoch(vfs_path, require_writable)?;
        let (target, kind, _) = space_backend.resolve_resource_ref(&space_path).await?;
        if kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        Ok(RealtimeResourceBinding {
            target,
            expected_space_path: Some(space_path),
            mount_revocation_epoch,
        })
    }

    /// Synchronously verify that a previously subscribed realtime path is still
    /// bound to the same Space resource/subpath and return the coherent epoch
    /// observed under the mount table lock.
    pub fn verify_realtime_binding_with_epoch(
        &self,
        vfs_path: &VfsPath,
        expected_space_path: Option<&VfsPath>,
        expected_target: ResourceRef,
    ) -> Option<u64> {
        if self.namespace.is_invalidated() {
            return None;
        }
        match expected_space_path {
            None => {
                let handles = self.open_handles.read().ok()?;
                let epoch = self.namespace.mount_revocation_epoch();
                handles
                    .iter()
                    .any(|h| {
                        &h.file_vfs_path == vfs_path
                            && h.source_resource
                                .as_ref()
                                .is_some_and(|res| res.resource_ref() == expected_target)
                    })
                    .then_some(epoch)
            }
            Some(exp_space_path) => self
                .resolve_space_mount_with_epoch(vfs_path, false)
                .ok()
                .and_then(|(_, cur, epoch)| (&cur == exp_space_path).then_some(epoch)),
        }
    }

    /// Verify that a previously subscribed realtime path is still bound to BOTH
    /// the same mount subpath AND the exact same underlying `ResourceRef` (so a
    /// file moved outside the granted subtree and replaced at the same pathname
    /// cannot keep receiving deltas for the moved resource).
    pub async fn verify_realtime_target(
        &self,
        vfs_path: &VfsPath,
        expected_space_path: Option<&VfsPath>,
        expected_target: ResourceRef,
    ) -> Option<u64> {
        let initial_epoch = self.verify_realtime_binding_with_epoch(
            vfs_path,
            expected_space_path,
            expected_target,
        )?;
        let Some(exp_space_path) = expected_space_path else {
            return Some(initial_epoch);
        };
        let (space_backend, cur_space_path, _) =
            self.resolve_space_mount_with_epoch(vfs_path, false).ok()?;
        if &cur_space_path != exp_space_path {
            return None;
        }
        let (resolved_target, kind, _) = space_backend
            .resolve_resource_ref(exp_space_path)
            .await
            .ok()?;
        if kind == VfsNodeKind::Directory || resolved_target != expected_target {
            return None;
        }
        // Re-verify mount table & epoch after the async Space lookup.
        self.verify_realtime_binding_with_epoch(vfs_path, Some(exp_space_path), expected_target)
    }

    /// Synchronously verify that a previously subscribed realtime path is still
    /// bound to the same Space resource/subpath after any mount table change.
    pub fn verify_realtime_binding(
        &self,
        vfs_path: &VfsPath,
        expected_space_path: Option<&VfsPath>,
        expected_target: ResourceRef,
    ) -> bool {
        self.verify_realtime_binding_with_epoch(vfs_path, expected_space_path, expected_target)
            .is_some()
    }

    /// Resolve a file path inside the caller's own namespace without widening
    /// its privileges (prevents Confused Deputy across `/space` vs `/open` vs `/var`).
    fn resolve_caller_source(
        &self,
        vfs_path: &VfsPath,
    ) -> Result<ResolvedCallerSource<R, O>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            for h in handles.iter() {
                if &h.file_vfs_path == vfs_path
                    && let Some(ref sb) = h.source_space_backend
                    && (h.source_space_path.is_some() || h.source_resource.is_some())
                {
                    return Ok(ResolvedCallerSource::Space {
                        space_path: h.source_space_path.clone().unwrap_or_else(VfsPath::root),
                        space_backend: Arc::clone(sb),
                        source_resource: h.source_resource.clone(),
                        display_path: h.target_info.display_path.clone(),
                        writable: h.target_info.writable,
                    });
                }
            }
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        let mut best: Option<(usize, &BoundSpaceMount<R, O>, VfsPath)> = None;
        for m in mounts.iter() {
            let mp = VfsPath::parse(&m.mount_point)?;
            if let Some(rel) = vfs_path.strip_prefix(&mp) {
                let depth = mp.as_str().len();
                if best.as_ref().is_none_or(|(d, _, _)| depth >= *d) {
                    best = Some((depth, m, rel));
                }
            }
        }
        if let Some((_, matched, rel)) = best {
            let sub = VfsPath::parse(&matched.space_subpath)?;
            let space_path = if rel.is_root() {
                sub
            } else {
                sub.join(rel.as_str().trim_start_matches('/'))?
            };
            let display_path = if space_path.is_root() {
                matched.mount_point.clone()
            } else {
                format!("{}{}", matched.mount_point, space_path.as_str())
            };
            return Ok(ResolvedCallerSource::Space {
                space_path,
                space_backend: Arc::clone(&matched.backend),
                source_resource: None,
                display_path,
                writable: matched.writable,
            });
        }

        Ok(ResolvedCallerSource::NonSpace {
            backend: Arc::new(NamespaceReadBridge(Arc::clone(&self.namespace))),
            backend_path: vfs_path.clone(),
            display_path: vfs_path.as_str().to_owned(),
            writable: false,
        })
    }

    pub async fn vfs_open_handle(&self, path: &VfsPath, writable: bool) -> Result<u64, VfsError> {
        self.namespace.open(path, writable).await.map(|h| h.0)
    }

    pub async fn vfs_read_handle_range(
        &self,
        handle_id: u64,
        offset: u64,
        len: u64,
    ) -> Result<VfsReadChunk, VfsError> {
        self.namespace
            .read_handle_range(HandleId(handle_id), offset, len)
            .await
    }

    pub async fn vfs_write_cas(
        &self,
        path: &VfsPath,
        data: &[u8],
        expected_version_hex: Option<&str>,
    ) -> Result<Option<String>, VfsError> {
        self.namespace
            .write_cas(path, data, expected_version_hex)
            .await
    }

    pub fn vfs_close_handle(&self, handle_id: u64) -> Result<(), VfsError> {
        self.namespace.close_handle(HandleId(handle_id))
    }

    pub fn verify_streaming_epoch(&self, expected_epoch: u64) -> Result<(), VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        if self.namespace.mount_revocation_epoch() != expected_epoch {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    pub async fn begin_streaming_write(
        &self,
        vfs_path: &VfsPath,
        expected_version_hex: Option<&str>,
    ) -> Result<ProcessStreamingWriteTarget<R, O>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let epoch = self.namespace.mount_revocation_epoch();
        match self.resolve_open_handle(vfs_path, true)? {
            ResolvedOpenHandle::Space { res, space_backend } => {
                let space_backend = match space_backend {
                    Some(sb) => sb,
                    None => Arc::new(SpaceBackend::new(
                        self.runtime.clone(),
                        self.require_space()?,
                    )),
                };
                let stream = res.begin_streaming_write(expected_version_hex).await?;
                return Ok(ProcessStreamingWriteTarget::Space {
                    space_backend,
                    stream: Box::new(stream),
                    mount_revocation_epoch: epoch,
                });
            }
            ResolvedOpenHandle::NonSpace => {
                if expected_version_hex.is_some() {
                    return Err(VfsError::Unsupported);
                }
                return Ok(ProcessStreamingWriteTarget::NonSpaceBuffered {
                    vfs_path: vfs_path.clone(),
                    mount_revocation_epoch: epoch,
                    buffer: Vec::new(),
                });
            }
            ResolvedOpenHandle::NotOpenHandle => {}
        }

        match self.resolve_space_mount_with_epoch(vfs_path, true) {
            Ok((space_backend, space_path, mount_revocation_epoch)) => {
                let stream = space_backend
                    .begin_streaming_write(&space_path, expected_version_hex)
                    .await?;
                Ok(ProcessStreamingWriteTarget::Space {
                    space_backend,
                    stream: Box::new(stream),
                    mount_revocation_epoch,
                })
            }
            Err(VfsError::NotFound) => {
                let mounts = self.namespace.mounts()?;
                let mut best: Option<(usize, MountInfo)> = None;
                for m in mounts {
                    if vfs_path.strip_prefix(&m.mount_point).is_some() {
                        let depth = m.mount_point.as_str().len();
                        if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                            best = Some((depth, m));
                        }
                    }
                }
                let Some((_, matched)) = best else {
                    return match self.namespace.stat(vfs_path).await {
                        Ok(_) => Err(VfsError::ReadOnly),
                        Err(e) => Err(e),
                    };
                };
                if !matched.writable {
                    return Err(VfsError::ReadOnly);
                }
                if expected_version_hex.is_some() {
                    return Err(VfsError::Unsupported);
                }
                match self.namespace.stat(vfs_path).await {
                    Ok(st) if st.kind == VfsNodeKind::Directory => Err(VfsError::IsADirectory),
                    Ok(_) | Err(VfsError::NotFound) => {
                        Ok(ProcessStreamingWriteTarget::NonSpaceBuffered {
                            vfs_path: vfs_path.clone(),
                            mount_revocation_epoch: epoch,
                            buffer: Vec::new(),
                        })
                    }
                    Err(e) => Err(e),
                }
            }
            Err(err) => Err(err),
        }
    }

    pub async fn file_history(&self, vfs_path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        self.namespace.file_history(vfs_path).await
    }

    pub async fn read_tips(&self, vfs_path: &VfsPath) -> Result<Vec<VfsFileTip>, VfsError> {
        self.namespace.read_tips(vfs_path).await
    }

    pub async fn read_version(
        &self,
        vfs_path: &VfsPath,
        version_hex: &str,
    ) -> Result<Vec<u8>, VfsError> {
        self.namespace.read_version(vfs_path, version_hex).await
    }

    pub async fn merge_write(
        &self,
        vfs_path: &VfsPath,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, VfsError> {
        self.namespace
            .merge_write(vfs_path, parent_version_hexes, data)
            .await
    }

    pub async fn open_crdt_doc(&self, vfs_path: &VfsPath) -> Result<OpenedCrdtDoc, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let space_lookup = match self.resolve_open_handle(vfs_path, false)? {
            ResolvedOpenHandle::Space { res, .. } => return res.open_crdt_doc().await,
            ResolvedOpenHandle::NonSpace => Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => self.resolve_space_mount(vfs_path, false),
        };
        match space_lookup {
            Ok((space_backend, space_path)) => space_backend.open_crdt_doc(&space_path).await,
            Err(VfsError::NotFound) => match self.namespace.read(vfs_path).await {
                Ok(bytes) => {
                    let doc = if bytes.is_empty() {
                        CrdtDoc::new()
                    } else {
                        CrdtDoc::from_snapshot(&bytes)
                            .map_err(|e| VfsError::Backend(e.to_string()))?
                    };
                    Ok(OpenedCrdtDoc {
                        doc,
                        tips: Vec::new(),
                        target: None,
                    })
                }
                Err(VfsError::NotFound) => {
                    let parent = vfs_path.parent().ok_or(VfsError::InvalidPath)?;
                    let stat = self.namespace.stat(&parent).await?;
                    if stat.kind != VfsNodeKind::Directory {
                        return Err(VfsError::NotADirectory);
                    }
                    if stat.readonly {
                        return Err(VfsError::NotFound);
                    }
                    Ok(OpenedCrdtDoc {
                        doc: CrdtDoc::new(),
                        tips: Vec::new(),
                        target: None,
                    })
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    pub async fn apply_crdt_edit(
        &self,
        vfs_path: &VfsPath,
        edit: DocEdit,
    ) -> Result<(CrdtDoc, Option<ResourceRef>, Vec<FileVersionId>), VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let space_lookup = match self.resolve_open_handle(vfs_path, true)? {
            ResolvedOpenHandle::Space { res, .. } => {
                let (doc, target, tips) = res.apply_crdt_edit(edit).await?;
                return Ok((doc, Some(target), tips));
            }
            ResolvedOpenHandle::NonSpace => Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => self.resolve_space_mount(vfs_path, true),
        };
        match space_lookup {
            Ok((space_backend, space_path)) => {
                let (doc, target, tips) = space_backend.apply_crdt_edit(&space_path, edit).await?;
                Ok((doc, Some(target), tips))
            }
            Err(VfsError::NotFound) => {
                let status = self.runtime.status().map_err(map_runtime_err)?;
                if status.subject.is_none() {
                    return Err(VfsError::PermissionDenied);
                }
                let mut doc = match self.namespace.read(vfs_path).await {
                    Ok(bytes) if !bytes.is_empty() => CrdtDoc::from_snapshot(&bytes)
                        .map_err(|e| VfsError::Backend(e.to_string()))?,
                    Ok(_) | Err(VfsError::NotFound) => CrdtDoc::new(),
                    Err(e) => return Err(e),
                };
                doc.apply_edit(edit)
                    .map_err(|e| VfsError::InvalidInput(e.to_string()))?;
                let snap = doc
                    .export_snapshot()
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
                self.namespace.write(vfs_path, &snap).await?;
                Ok((doc, None, Vec::new()))
            }
            Err(e) => Err(e),
        }
    }

    /// Export a causal, history-pruned (still mergeable) CRDT shallow snapshot.
    pub async fn export_crdt_shallow_snapshot(
        &self,
        src_vfs_path: &VfsPath,
        dst_vfs_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let opened = self.open_crdt_doc(src_vfs_path).await?;
        let frontiers = opened.doc.frontiers();
        let shallow = opened
            .doc
            .export_shallow_snapshot(&frontiers)
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.namespace.write(dst_vfs_path, &shallow).await?;
        let shallow_doc =
            CrdtDoc::from_snapshot(&shallow).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((shallow_doc, shallow))
    }

    /// Export an anonymized, history-stripped CRDT clean snapshot (independent root history).
    pub async fn export_crdt_clean_snapshot(
        &self,
        src_vfs_path: &VfsPath,
        dst_vfs_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let opened = self.open_crdt_doc(src_vfs_path).await?;
        let clean = opened
            .doc
            .export_clean_snapshot()
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.namespace.write(dst_vfs_path, &clean).await?;
        let clean_doc =
            CrdtDoc::from_snapshot(&clean).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((clean_doc, clean))
    }

    fn bind_single_file_handle(
        &self,
        params: BindSingleFileParams<'_, R, O>,
    ) -> Result<OpenTargetInfo, VfsError> {
        let seq = self.next_handle_seq.fetch_add(1, Ordering::Relaxed);
        let handle_id = format!("h{seq}");
        let mount_point = VfsPath::parse(&format!("/open/{handle_id}"))?;
        let file_vfs_path = mount_point.join_segment(params.file_name)?;
        let single_backend: Arc<dyn VfsBackend> = Arc::new(SingleFileBackend::new(
            params.backend,
            params.backend_path,
            params.file_name,
            params.writable,
        ));
        self.namespace.bind(
            mount_point,
            single_backend,
            params.writable,
            format!("open:{}", params.file_name),
        )?;
        let target_info = OpenTargetInfo {
            handle_id,
            path: file_vfs_path.as_str().to_owned(),
            display_path: params.display_path,
            name: params.file_name.to_owned(),
            mime: params.mime,
            action: params.action.to_owned(),
            writable: params.writable,
        };
        let mut handles = self
            .open_handles
            .write()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        handles.push(BoundOpenFile {
            file_vfs_path,
            source_space_path: params.source_space_path,
            source_space_backend: params.source_space_backend,
            source_resource: params.source_resource,
            target_info: target_info.clone(),
        });
        Ok(target_info)
    }
}

struct NamespaceReadBridge(Arc<Namespace>);

impl VfsBackend for NamespaceReadBridge {
    fn stat<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<space_vfs::VfsStat, VfsError>> {
        Box::pin(async move { self.0.stat(path).await })
    }
    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<space_vfs::VfsDirEntry>, VfsError>> {
        Box::pin(async move { self.0.readdir(path).await })
    }
    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move { self.0.read(path).await })
    }
    fn write<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _policy: space_vfs::VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn write_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
        _policy: space_vfs::VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
}

#[derive(Clone, Eq, PartialEq)]
struct PersonalReconcileWatermark {
    personal_space: SpaceId,
    bookmarks_target: ResourceRef,
    bookmarks_tips: Vec<String>,
    ready_spaces: BTreeSet<SpaceId>,
    registry_generation: u64,
}

/// L4.5 OS Process Tree, Package Manager, Local FS Preferences, and Capability
/// Syscall Dispatcher (`sys.open` / `sys.saveAs`).
pub struct ProcessManager<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    sys: Arc<SysTree>,
    local_fs: Arc<LocalFsBackend<R, O>>,
    processes: RwLock<BTreeMap<u64, Arc<AppProcess<R, O>>>>,
    next_pid: AtomicU64,
    registry_lock: Mutex<()>,
    registry_generation: AtomicU64,
    personal_reconcile_watermark: StdMutex<Option<PersonalReconcileWatermark>>,
    catalog_cache: CatalogSourceCache,
}

impl<R, O> ProcessManager<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn with_sys_tree(runtime: RuntimeHandle<R, O>, sys: Arc<SysTree>) -> Self {
        let local_fs = Arc::new(LocalFsBackend::for_user_local(runtime.clone()));
        Self {
            runtime,
            sys,
            local_fs,
            processes: RwLock::new(BTreeMap::new()),
            next_pid: AtomicU64::new(1),
            registry_lock: Mutex::new(()),
            registry_generation: AtomicU64::new(1),
            personal_reconcile_watermark: StdMutex::new(None),
            catalog_cache: CatalogSourceCache::default(),
        }
    }

    pub fn new(runtime: RuntimeHandle<R, O>, sys: Arc<StaticTreeBackend>) -> Self {
        Self::with_sys_tree(runtime, Arc::new(SysTree::from_static(sys)))
    }

    pub fn sys_tree(&self) -> &Arc<SysTree> {
        &self.sys
    }

    pub fn sys_backend(&self) -> &Arc<dyn VfsBackend> {
        self.sys.backend()
    }

    async fn reconcile_personal_cached(&self) -> Result<(), VfsError> {
        let current_gen = self.registry_generation.load(Ordering::Acquire);
        let Some(personal) = ready_personal_space(&self.runtime).await? else {
            return Ok(());
        };
        let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
        let backend = SpaceBackend::new(self.runtime.clone(), personal);
        let resolved = match backend.resolve_resource_ref(&path).await {
            Ok((target, kind, _)) => {
                if kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                let tips = self
                    .runtime
                    .list_file_tips_committed(target)
                    .await
                    .map_err(map_runtime_err)?;
                let mut tip_hexes: Vec<String> = tips
                    .into_iter()
                    .map(|t| hex::encode(t.fact_id().object_id().as_bytes()))
                    .collect();
                tip_hexes.sort();
                Some((target, tip_hexes))
            }
            Err(VfsError::NotFound) => None,
            Err(e) => return Err(e),
        };
        let Some((target, tip_hexes)) = resolved else {
            return Ok(());
        };
        let spaces = self
            .runtime
            .list_spaces_committed()
            .await
            .map_err(map_runtime_err)?;
        let ready_spaces: BTreeSet<SpaceId> = spaces
            .into_iter()
            .filter(|s| s.crypto_ready)
            .map(|s| s.space)
            .collect();

        if let Ok(guard) = self.personal_reconcile_watermark.lock()
            && let Some(ref wm) = *guard
            && wm.personal_space == personal
            && wm.bookmarks_target == target
            && wm.bookmarks_tips == tip_hexes
            && wm.ready_spaces == ready_spaces
            && wm.registry_generation == current_gen
        {
            return Ok(());
        }

        let all_settled =
            Box::pin(reconcile_personal_packages(&self.runtime, &self.local_fs)).await?;

        let after_gen = self.registry_generation.load(Ordering::Acquire);
        if let Ok(mut guard) = self.personal_reconcile_watermark.lock() {
            if all_settled {
                *guard = Some(PersonalReconcileWatermark {
                    personal_space: personal,
                    bookmarks_target: target,
                    bookmarks_tips: tip_hexes,
                    ready_spaces,
                    registry_generation: after_gen,
                });
            } else {
                *guard = None;
            }
        }
        Ok(())
    }

    pub fn invalidate_all(&self) {
        if let Ok(mut map) = self.processes.write() {
            for proc_ref in map.values() {
                proc_ref.namespace.invalidate();
            }
            map.clear();
        }
    }

    pub fn process(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        let proc_ref = map.get(&pid).ok_or(VfsError::SessionInvalidated)?;
        if proc_ref.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        Ok(Arc::clone(proc_ref))
    }

    /// Terminate `pid` and recursively cascade-kill all descendant processes
    /// in its subtree.
    pub fn kill_process(&self, pid: u64) -> Result<Vec<u64>, VfsError> {
        let mut map = self
            .processes
            .write()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        if !map.contains_key(&pid) {
            return Ok(Vec::new());
        }
        let mut to_kill = Vec::new();
        let mut queue = vec![pid];
        let mut seen = BTreeSet::new();
        seen.insert(pid);
        while let Some(cur) = queue.pop() {
            to_kill.push(cur);
            for (child_pid, child_proc) in map.iter() {
                if child_proc.ppid == Some(cur) && seen.insert(*child_pid) {
                    queue.push(*child_pid);
                }
            }
        }
        for target_pid in &to_kill {
            if let Some(proc_ref) = map.remove(target_pid) {
                proc_ref.namespace.invalidate();
            }
        }
        Ok(to_kill)
    }

    pub fn list_processes(&self, space: SpaceId) -> Result<Vec<ProcessSummary>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        let space_hex = hex::encode(space.as_bytes());
        let mut out = Vec::new();
        for p in map.values() {
            if p.space == Some(space) && !p.namespace.is_invalidated() {
                let active_target = p
                    .open_handles
                    .read()
                    .ok()
                    .and_then(|hs| hs.last().map(|h| h.target_info.clone()));
                out.push(ProcessSummary {
                    pid: p.pid,
                    ppid: p.ppid,
                    kind: p.kind,
                    app_id: p.app_id.clone(),
                    source_space_hex: p.source_space.map(|s| hex::encode(s.as_bytes())),
                    name: p.name.clone(),
                    space_hex: space_hex.clone(),
                    built_in: p.built_in,
                    active_target,
                });
            }
        }
        Ok(out)
    }

    async fn space_is_writable(&self, space: SpaceId) -> Result<bool, VfsError> {
        let spaces = self
            .runtime
            .list_spaces_committed()
            .await
            .map_err(map_runtime_err)?;
        let info = spaces
            .into_iter()
            .find(|s| s.space == space)
            .ok_or(VfsError::NotFound)?;
        Ok(matches!(info.role, Some(role) if role != Role::Viewer))
    }
}

struct SpawnProcessOptions {
    ppid: Option<u64>,
    kind: ProcessKind,
    unit_id: Option<String>,
    can_write_space: bool,
    safe_mode: bool,
}

impl<R, O> ProcessManager<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    async fn build_and_register_process(
        &self,
        space: Option<SpaceId>,
        pkg: ResolvedRunnablePackage,
        opts: SpawnProcessOptions,
    ) -> Result<(Arc<AppProcess<R, O>>, LaunchedProcess), VfsError> {
        let SpawnProcessOptions {
            ppid,
            kind,
            unit_id,
            can_write_space,
            safe_mode,
        } = opts;
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let space_hex = space.map_or_else(|| "user".to_owned(), |s| hex::encode(s.as_bytes()));
        let var_backend = match space {
            Some(s) => Arc::new(LocalFsBackend::for_app_var_scoped(
                self.runtime.clone(),
                s,
                pkg.source_space_hex.as_deref(),
                &pkg.app_id,
            )),
            None => Arc::new(LocalFsBackend::for_app_local(
                self.runtime.clone(),
                &pkg.app_id,
            )),
        };
        let dev_backend = Arc::new(DevBackend::new(pid, &space_hex, &pkg.app_id));

        let granted_caps: BTreeSet<String> = pkg.approved_capabilities.iter().cloned().collect();
        let ns = Arc::new(Namespace::new());

        if granted_caps.contains(CAP_WM) || granted_caps.contains(CAP_SHELL_EXEC) {
            ns.bind(
                VfsPath::parse("/sys")?,
                self.sys.backend().clone(),
                false,
                "sys",
            )?;
        } else {
            let sdk_sub = Arc::new(SubtreeBackend::new(
                self.sys.backend().clone(),
                VfsPath::parse("/sdk")?,
            ));
            ns.bind(VfsPath::parse("/sys/sdk")?, sdk_sub, false, "sys-sdk")?;
        }
        ns.bind(
            VfsPath::parse("/var")?,
            var_backend,
            true,
            format!("var:{}", pkg.app_id),
        )?;
        ns.bind(VfsPath::parse("/dev")?, dev_backend, true, "dev")?;

        let mut effective_mounts: Vec<BoundSpaceMount<R, O>> =
            Vec::with_capacity(pkg.approved_mounts.len() + 1);

        // When a built-in system app requests CAP_HOME_AGENT, bind its Personal Space
        // `$HOME/agent` subtree at `/home` (E2EE synced across the user's devices,
        // structurally jailed away from `/etc/noosalt/llm/providers.json`).
        if pkg.built_in
            && granted_caps.contains(CAP_HOME_AGENT)
            && let Some(personal) = ready_personal_space(&self.runtime).await?
        {
            let agent_root = VfsPath::parse(PERSONAL_AGENT_DIR)?;
            let sessions_dir = agent_root.join_segment("sessions")?;
            ensure_personal_dir_all(&self.runtime, personal, &sessions_dir).await?;
            let personal_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), personal));
            let sub: Arc<dyn VfsBackend> =
                Arc::new(SubtreeBackend::new(personal_backend.clone(), agent_root));
            ns.bind(VfsPath::parse("/home")?, sub, true, "home:agent")?;
            effective_mounts.push(BoundSpaceMount {
                backend: personal_backend,
                mount_point: "/home".to_owned(),
                space_subpath: PERSONAL_AGENT_DIR.to_owned(),
                writable: true,
            });
        }

        let app_backend = pkg.app_backend;
        let mut raw_files = Vec::new();
        collect_tree_entries(&*app_backend, &VfsPath::root(), &mut raw_files).await?;
        let icon_data_url = load_safe_icon_data_url(
            &*app_backend,
            &VfsPath::root(),
            pkg.manifest.icon.as_deref(),
        )
        .await;
        let app_files: Vec<AppBundleFile> = raw_files
            .into_iter()
            .map(|(path, bytes)| {
                let mime = guess_bundle_mime(&path, &bytes);
                AppBundleFile { path, mime, bytes }
            })
            .collect();

        ns.bind(
            VfsPath::parse("/app")?,
            app_backend,
            false,
            format!("app:{}", pkg.app_id),
        )?;

        if let Some(default_space) = space {
            let space_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), default_space));
            for mut m in pkg.approved_mounts {
                m.writable = m.writable && can_write_space;
                let mp = validate_app_mount_point(&m.mount_point)?;
                let space_sub = VfsPath::parse(&m.space_subpath)?;
                let sub: Arc<dyn VfsBackend> = if m.writable {
                    Arc::new(SubtreeBackend::new(space_backend.clone(), space_sub))
                } else {
                    Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
                        space_backend.clone(),
                        space_sub,
                    ))))
                };
                ns.bind(mp, sub, m.writable, format!("grant:{}", m.space_subpath))?;
                effective_mounts.push(BoundSpaceMount {
                    backend: Arc::clone(&space_backend),
                    mount_point: m.mount_point,
                    space_subpath: m.space_subpath,
                    writable: m.writable,
                });
            }
        }

        let entry_path = VfsPath::parse("/app")?.join(&pkg.manifest.entry)?;
        let entry_bytes = ns.read(&entry_path).await?;
        let entry_html = String::from_utf8(entry_bytes)
            .map_err(|_| VfsError::InvalidInput("app entry HTML must be UTF-8".into()))?;
        let mounts = ns.mounts()?;
        let caps_vec: Vec<String> = granted_caps.iter().cloned().collect();

        let proc_arc = Arc::new(AppProcess {
            pid,
            ppid,
            kind,
            unit_id,
            space,
            source_space: pkg.source_space,
            app_id: pkg.app_id.clone(),
            name: pkg.manifest.name.clone(),
            built_in: pkg.built_in,
            safe_mode,
            namespace: ns,
            runtime: self.runtime.clone(),
            space_mounts: RwLock::new(effective_mounts),
            open_handles: RwLock::new(Vec::new()),
            capabilities: granted_caps,
            next_handle_seq: AtomicU64::new(1),
        });

        {
            let mut map = self
                .processes
                .write()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.insert(pid, Arc::clone(&proc_arc));
        }

        let launched = LaunchedProcess {
            pid,
            ppid,
            kind,
            app_id: pkg.app_id,
            source_space_hex: pkg.source_space_hex,
            name: pkg.manifest.name,
            icon_data_url,
            accent: pkg.manifest.accent,
            ui_kit: pkg.manifest.ui_kit,
            launch_mode: pkg.manifest.launch_mode,
            built_in: pkg.built_in,
            tree_hash_hex: pkg.tree_hash_hex,
            entry_path: entry_path.as_str().to_owned(),
            entry_html,
            app_files,
            mounts,
            capabilities: caps_vec,
        };
        Ok((proc_arc, launched))
    }

    pub async fn sync_personal_state(&self) -> Result<(), VfsError> {
        let _guard = self.registry_lock.lock().await;
        self.reconcile_personal_cached().await
    }

    pub async fn spawn_desktop(
        &self,
        space: SpaceId,
        target: TargetKind,
    ) -> Result<LaunchedProcess, VfsError> {
        let can_write = self.space_is_writable(space).await?;
        let rescue_mode = target == TargetKind::SpaceRescue;
        let _guard = self.registry_lock.lock().await;
        if !rescue_mode {
            self.reconcile_personal_cached().await?;
        }
        let resolved = if rescue_mode {
            resolve_runnable_package(
                &self.runtime,
                &self.sys,
                &self.local_fs,
                &self.catalog_cache,
                space,
                None,
                PKG_DESKTOP,
                true,
            )
            .await?
        } else {
            let bindings = list_bindings(&self.runtime, &self.local_fs, space).await?;
            if let Some(binding) = resolve_contract_binding(&bindings, CONTRACT_SURFACE_DESKTOP) {
                match resolve_runnable_package(
                    &self.runtime,
                    &self.sys,
                    &self.local_fs,
                    &self.catalog_cache,
                    space,
                    binding.target_source_space_hex.as_deref(),
                    &binding.target_package_id,
                    false,
                )
                .await
                {
                    Ok(pkg) if pkg.manifest.provides_contract(CONTRACT_SURFACE_DESKTOP) => pkg,
                    _ => {
                        resolve_runnable_package(
                            &self.runtime,
                            &self.sys,
                            &self.local_fs,
                            &self.catalog_cache,
                            space,
                            None,
                            PKG_DESKTOP,
                            false,
                        )
                        .await?
                    }
                }
            } else {
                resolve_runnable_package(
                    &self.runtime,
                    &self.sys,
                    &self.local_fs,
                    &self.catalog_cache,
                    space,
                    None,
                    PKG_DESKTOP,
                    false,
                )
                .await?
            }
        };
        drop(_guard);
        let (_, launched) = self
            .build_and_register_process(
                Some(space),
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Gui,
                    unit_id: None,
                    can_write_space: can_write,
                    safe_mode: rescue_mode,
                },
            )
            .await?;
        Ok(launched)
    }

    /// Spawn a standalone Plan 9 user-session system application (e.g. `com.noosalt.agent`)
    /// with `space: None` and zero ambient collaborative Space mounts. All Space context
    /// must be explicitly bound into its namespace via `grant_space_mount`.
    pub async fn spawn_standalone_app(&self, app_id: &str) -> Result<LaunchedProcess, VfsError> {
        validate_package_id(app_id)?;
        if app_id == PKG_DESKTOP || !is_reserved_system_package(app_id) {
            return Err(VfsError::PermissionDenied);
        }
        let resolved = resolve_builtin_package(&self.sys, app_id).await?;
        if resolved
            .manifest
            .provides_contract(CONTRACT_SURFACE_DESKTOP)
        {
            return Err(VfsError::PermissionDenied);
        }
        let (_, launched) = self
            .build_and_register_process(
                None,
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Gui,
                    unit_id: None,
                    can_write_space: false,
                    safe_mode: false,
                },
            )
            .await?;
        Ok(launched)
    }

    pub async fn spawn_app(
        &self,
        desktop_pid: u64,
        app_id: &str,
    ) -> Result<LaunchedProcess, VfsError> {
        self.spawn_app_from(desktop_pid, None, app_id).await
    }

    pub async fn spawn_app_from(
        &self,
        desktop_pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
    ) -> Result<LaunchedProcess, VfsError> {
        validate_package_id(app_id)?;
        if app_id == PKG_DESKTOP || app_id == PKG_AGENT {
            return Err(VfsError::PermissionDenied);
        }
        let desktop = self.ensure_wm(desktop_pid)?;
        let desktop_space = desktop.require_space()?;
        let can_write = self.space_is_writable(desktop_space).await?;
        let _guard = self.registry_lock.lock().await;
        if !desktop.safe_mode {
            self.reconcile_personal_cached().await?;
        }
        let resolved = resolve_runnable_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            desktop_space,
            source_space_hex,
            app_id,
            desktop.safe_mode,
        )
        .await?;
        drop(_guard);
        if resolved
            .manifest
            .provides_contract(CONTRACT_SURFACE_DESKTOP)
        {
            return Err(VfsError::PermissionDenied);
        }
        let (_, launched) = self
            .build_and_register_process(
                Some(desktop_space),
                resolved,
                SpawnProcessOptions {
                    ppid: Some(desktop_pid),
                    kind: ProcessKind::Gui,
                    unit_id: None,
                    can_write_space: can_write,
                    safe_mode: desktop.safe_mode,
                },
            )
            .await?;
        Ok(launched)
    }

    pub fn list_processes_for_pid(&self, pid: u64) -> Result<Vec<ProcessSummary>, VfsError> {
        let proc_ref = self.ensure_wm(pid)?;
        self.list_processes(proc_ref.require_space()?)
    }

    async fn list_installed_unlocked(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        self.reconcile_personal_cached().await?;
        list_installed_packages(&self.sys, &self.local_fs, space).await
    }

    pub async fn list_installed_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let _guard = self.registry_lock.lock().await;
        self.list_installed_unlocked(space).await
    }

    pub async fn list_installed_packages_for_pid(
        &self,
        pid: u64,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.list_installed_packages(proc_ref.require_space()?)
            .await
    }

    pub async fn list_catalog_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let _guard = self.registry_lock.lock().await;
        self.reconcile_personal_cached().await?;
        list_catalog_packages(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            space,
        )
        .await
    }

    pub async fn list_catalog_packages_for_pid(
        &self,
        pid: u64,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.list_catalog_packages(proc_ref.require_space()?).await
    }

    pub async fn inspect_catalog_package(
        &self,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: &str,
    ) -> Result<PackageSummary, VfsError> {
        let _guard = self.registry_lock.lock().await;
        self.reconcile_personal_cached().await?;
        inspect_catalog_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            space,
            source_space_hex,
            app_id,
        )
        .await
    }

    pub async fn inspect_catalog_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
    ) -> Result<PackageSummary, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.inspect_catalog_package(proc_ref.require_space()?, source_space_hex, app_id)
            .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_or_update_package(
        &self,
        target_space: SpaceId,
        source_space: Option<SpaceId>,
        app_id: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        availability: PackageAvailabilityScope,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let src_space = source_space.unwrap_or(target_space);
        let _guard = self.registry_lock.lock().await;
        self.reconcile_personal_cached().await?;
        let summary = Box::pin(install_or_update_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            target_space,
            src_space,
            app_id,
            approved_mounts,
            approved_capabilities,
            availability,
            installed_at_ms,
        ))
        .await?;
        self.registry_generation.fetch_add(1, Ordering::AcqRel);
        let killed_pids = self.kill_processes_for_package(Some(src_space), app_id)?;
        Ok(PackageInstallOutcome {
            summary,
            killed_pids,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_or_update_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        availability: PackageAvailabilityScope,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        let target_space = proc_ref.require_space()?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_space_id_hex(raw)?),
            None => None,
        };
        Box::pin(self.install_or_update_package(
            target_space,
            source_space,
            app_id,
            approved_mounts,
            approved_capabilities,
            availability,
            installed_at_ms,
        ))
        .await
    }

    pub async fn uninstall_package(
        &self,
        source_space: SpaceId,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let _guard = self.registry_lock.lock().await;
        self.reconcile_personal_cached().await?;
        let removed =
            uninstall_package(&self.runtime, &self.local_fs, source_space, app_id, 0).await?;
        let mut killed_pids = Vec::new();
        if removed {
            self.registry_generation.fetch_add(1, Ordering::AcqRel);
            let source_hex = hex::encode(source_space.as_bytes());
            purge_all_space_bindings_for_package(
                &self.runtime,
                &self.local_fs,
                app_id,
                Some(&source_hex),
            )
            .await?;
            if !is_package_installed_in_any_space(&self.local_fs, Some(&source_hex), app_id).await?
            {
                purge_global_bindings_for_package(
                    &self.runtime,
                    &self.local_fs,
                    app_id,
                    Some(&source_hex),
                )
                .await?;
            }
            killed_pids = self.kill_processes_for_package(Some(source_space), app_id)?;
        }
        Ok(PackageUninstallOutcome {
            removed,
            killed_pids,
        })
    }

    pub async fn uninstall_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_space_id_hex(raw)?,
            None => proc_ref.require_space()?,
        };
        self.uninstall_package(source_space, app_id).await
    }

    fn kill_processes_for_package(
        &self,
        source_space: Option<SpaceId>,
        app_id: &str,
    ) -> Result<Vec<u64>, VfsError> {
        let matching: Vec<u64> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| {
                    p.app_id == app_id
                        && p.app_id != PKG_DESKTOP
                        && source_space.is_none_or(|src| p.source_space == Some(src))
                })
                .map(|p| p.pid)
                .collect()
        };
        let mut killed = Vec::new();
        for pid in matching {
            killed.extend(self.kill_process(pid)?);
        }
        Ok(killed)
    }

    pub async fn list_bindings(&self, space: SpaceId) -> Result<Vec<BindingEntry>, VfsError> {
        let _guard = self.registry_lock.lock().await;
        list_bindings(&self.runtime, &self.local_fs, space).await
    }

    pub async fn list_bindings_for_pid(&self, pid: u64) -> Result<Vec<BindingEntry>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_capability(CAP_BINDINGS_MANAGE) || proc_ref.has_capability(CAP_WM)) {
            return Err(VfsError::PermissionDenied);
        }
        self.list_bindings(proc_ref.require_space()?).await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn set_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), VfsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        let proc_space = proc_ref.require_space()?;
        validate_package_id(target_package_id)?;
        let _guard = self.registry_lock.lock().await;
        let installed = self.list_installed_unlocked(proc_space).await?;
        let req_src = target_source_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let matches: Vec<&PackageSummary> = installed
            .iter()
            .filter(|p| {
                p.app_id == target_package_id
                    && req_src.is_none_or(|s| p.source_space_hex.as_deref() == Some(s))
            })
            .collect();
        let pkg = if matches.is_empty() {
            return Err(VfsError::NotFound);
        } else if req_src.is_some() || matches.len() == 1 {
            matches[0]
        } else {
            let cur_hex = hex::encode(proc_space.as_bytes());
            if let Some(pref) = matches
                .iter()
                .find(|p| p.built_in || p.source_space_hex.as_deref() == Some(cur_hex.as_str()))
            {
                *pref
            } else {
                return Err(VfsError::InvalidInput(format!(
                    "ambiguous package id '{target_package_id}' across multiple source spaces; specify target_source_space_hex"
                )));
            }
        };
        if match_kind == BindingMatchKind::Contract {
            let norm_contract = normalize_binding_key(BindingMatchKind::Contract, key);
            if !pkg.provides.iter().any(|p| p == &norm_contract) {
                return Err(VfsError::InvalidInput(format!(
                    "package '{target_package_id}' does not provide contract '{norm_contract}'"
                )));
            }
        }
        if let Some(ref uid) = target_unit_id {
            let trimmed = uid.trim();
            if !trimmed.is_empty() && !pkg.units.iter().any(|u| u.id == trimmed) {
                return Err(VfsError::InvalidInput(format!(
                    "package '{target_package_id}' has no unit '{trimmed}'"
                )));
            }
        }
        let resolved_src_hex = pkg.source_space_hex.clone();
        set_binding(
            &self.runtime,
            &self.local_fs,
            proc_space,
            scope,
            match_kind,
            key,
            target_package_id,
            resolved_src_hex,
            target_unit_id,
        )
        .await
    }

    pub async fn clear_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), VfsError> {
        let _guard = self.registry_lock.lock().await;
        clear_binding(&self.runtime, &self.local_fs, space, scope, match_kind, key).await
    }

    pub async fn clear_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), VfsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        self.clear_binding(proc_ref.require_space()?, scope, match_kind, key)
            .await
    }

    /// Bind a Space subtree into `pid`'s Plan 9 namespace.
    /// Processes tied to a single Space Desktop (`space == Some(own)`) may only
    /// mount from `own`; standalone processes (`space == None`) may mount any
    /// Space the user is authorized to access, with writability clamped by role.
    pub async fn grant_space_mount(
        &self,
        pid: u64,
        target_space: SpaceId,
        mount_point: &str,
        space_subpath: &str,
        writable: bool,
    ) -> Result<Vec<MountInfo>, VfsError> {
        let proc_ref = self.process(pid)?;
        if let Some(own_space) = proc_ref.space
            && own_space != target_space
        {
            return Err(VfsError::PermissionDenied);
        }
        // Personal Space holds Host-managed E2EE secrets (such as `/etc/noosalt/llm/providers.json`).
        // Standalone processes receive only their jailed `/home` subtree and must never mount
        // the user's Personal Space root via dynamic context grants.
        if proc_ref.space != Some(target_space)
            && let Ok(status) = self.runtime.status()
            && let Some(subject) = status.subject
            && target_space == SpaceId::personal(subject.user)
        {
            return Err(VfsError::PermissionDenied);
        }
        let can_write = self.space_is_writable(target_space).await?;
        let effective_writable = writable && can_write;
        let mp = validate_app_mount_point(mount_point)?;
        let sub_path = VfsPath::parse(space_subpath)?;
        let target_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), target_space));
        let backend: Arc<dyn VfsBackend> = if effective_writable {
            Arc::new(SubtreeBackend::new(
                target_backend.clone(),
                sub_path.clone(),
            ))
        } else {
            Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
                target_backend.clone(),
                sub_path.clone(),
            ))))
        };
        let space_hex = hex::encode(target_space.as_bytes());
        let norm_mp = mp.as_str().to_owned();
        let norm_sub = sub_path.as_str().to_owned();
        proc_ref.namespace.bind(
            mp,
            backend,
            effective_writable,
            format!("space:{space_hex}:{norm_sub}"),
        )?;

        {
            let mut sm = proc_ref
                .space_mounts
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            sm.retain(|m| m.mount_point != norm_mp);
            sm.push(BoundSpaceMount {
                backend: target_backend,
                mount_point: norm_mp,
                space_subpath: norm_sub,
                writable: effective_writable,
            });
        }
        proc_ref.namespace.mounts()
    }

    pub async fn grant_process_mount(
        &self,
        pid: u64,
        mount_point: &str,
        space_subpath: &str,
        writable: bool,
    ) -> Result<Vec<MountInfo>, VfsError> {
        let proc_ref = self.process(pid)?;
        let space = proc_ref.require_space()?;
        self.grant_space_mount(pid, space, mount_point, space_subpath, writable)
            .await
    }

    /// Revoke an active dynamically granted mount point on `pid`, evicting any
    /// open handles bound under that mount immediately.
    pub fn revoke_process_mount(
        &self,
        pid: u64,
        mount_point: &str,
    ) -> Result<Vec<MountInfo>, VfsError> {
        let proc_ref = self.process(pid)?;
        let mp = validate_app_mount_point(mount_point)?;
        let norm_mp = mp.as_str().to_owned();
        {
            let mut sm = proc_ref
                .space_mounts
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            let removed = proc_ref.namespace.unbind(&mp)?;
            if !removed {
                return Err(VfsError::NotFound);
            }
            sm.retain(|m| m.mount_point != norm_mp);
        }
        proc_ref.namespace.mounts()
    }

    async fn resolve_open_inner(
        &self,
        caller: &AppProcess<R, O>,
        raw_path: &str,
        raw_action: &str,
        force_chooser: bool,
    ) -> Result<(OpenResolution, VfsPath, ResolvedCallerSource<R, O>, bool), VfsError> {
        if !caller.has_capability(CAP_INTENT_OPEN) {
            return Err(VfsError::PermissionDenied);
        }
        let action = match raw_action.trim().to_ascii_lowercase().as_str() {
            "view" => "view",
            "edit" | "" => "edit",
            other => {
                return Err(VfsError::InvalidInput(format!(
                    "unsupported sys.open action '{other}'"
                )));
            }
        };

        let vfs_path = VfsPath::parse(raw_path)?;
        let st = caller.namespace.stat(&vfs_path).await?;
        if st.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let file_name = vfs_path.file_name().ok_or(VfsError::InvalidPath)?;
        let source = caller.resolve_caller_source(&vfs_path)?;
        let caller_space = caller.require_space()?;
        let space_writable = self.space_is_writable(caller_space).await?;
        let source_writable = match &source {
            ResolvedCallerSource::Space { writable, .. } => *writable && space_writable,
            ResolvedCallerSource::NonSpace { writable, .. } => *writable,
        };
        let effective_writable = source_writable && action == "edit";

        let content = if crate::content_type::has_known_extension(file_name) {
            sniff_content_type(file_name, &[])
        } else {
            let prefix_bytes = match caller.namespace.read_range(&vfs_path, 0, 4096).await {
                Ok(chunk) => chunk.data,
                // While encrypted blocks sync over Relay, detect from extension cleanly.
                Err(VfsError::MissingObject) => Vec::new(),
                Err(e) => return Err(e),
            };
            sniff_content_type(file_name, &prefix_bytes)
        };
        let installed = self.list_installed_unlocked(caller_space).await?;
        let bindings = list_bindings(&self.runtime, &self.local_fs, caller_space).await?;

        let resolution = resolve_open_candidates(
            &installed,
            &bindings,
            &OpenResolveRequest {
                path: raw_path,
                file_name,
                content: &content,
                action,
                writable: effective_writable,
                force_chooser,
            },
        );
        Ok((resolution, vfs_path, source, space_writable))
    }

    pub async fn resolve_open(
        &self,
        caller_pid: u64,
        raw_path: &str,
        raw_action: &str,
        force_chooser: bool,
    ) -> Result<OpenResolution, VfsError> {
        let caller = self.process(caller_pid)?;
        let _guard = self.registry_lock.lock().await;
        let (resolution, _, _, _) = self
            .resolve_open_inner(&caller, raw_path, raw_action, force_chooser)
            .await?;
        Ok(resolution)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn commit_open(
        &self,
        caller_pid: u64,
        desktop_pid: u64,
        raw_path: &str,
        raw_action: &str,
        target_app_id: &str,
        target_source_space_hex: Option<&str>,
        save_binding: Option<(BindingScope, BindingMatchKind)>,
    ) -> Result<CommittedOpen, VfsError> {
        let caller = self.process(caller_pid)?;
        let desktop = self.process(desktop_pid)?;
        if !caller.has_capability(CAP_INTENT_OPEN) || !desktop.has_capability(CAP_WM) {
            return Err(VfsError::PermissionDenied);
        }
        let caller_space = caller.require_space()?;
        let desktop_space = desktop.require_space()?;
        if caller_space != desktop_space {
            return Err(VfsError::PermissionDenied);
        }
        if save_binding.is_some()
            && !(desktop.has_capability(CAP_BINDINGS_MANAGE)
                || caller.has_capability(CAP_BINDINGS_MANAGE))
        {
            return Err(VfsError::PermissionDenied);
        }

        let _guard = self.registry_lock.lock().await;
        let (resolution, vfs_path, source, can_write) =
            Box::pin(self.resolve_open_inner(&caller, raw_path, raw_action, true)).await?;
        if resolution.decision == OpenDecisionKind::NoHandler {
            return Err(VfsError::NotFound);
        }
        let req_src = target_source_space_hex
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let matching_cands: Vec<&OpenHandlerCandidate> = resolution
            .candidates
            .iter()
            .filter(|c| {
                c.app_id == target_app_id
                    && req_src.is_none_or(|s| c.source_space_hex.as_deref() == Some(s))
            })
            .collect();
        let chosen_cand = if matching_cands.is_empty() {
            return Err(VfsError::PermissionDenied);
        } else if req_src.is_some() || matching_cands.len() == 1 {
            matching_cands[0].clone()
        } else {
            let cur_hex = hex::encode(caller_space.as_bytes());
            if let Some(pref) = matching_cands
                .iter()
                .find(|c| c.built_in || c.source_space_hex.as_deref() == Some(cur_hex.as_str()))
            {
                (*pref).clone()
            } else {
                return Err(VfsError::InvalidInput(format!(
                    "ambiguous handler '{target_app_id}' across multiple source spaces; specify target_source_space_hex"
                )));
            }
        };

        if let Some((scope, match_kind)) = save_binding {
            let (actual_kind, key) = match match_kind {
                BindingMatchKind::Extension => {
                    if resolution.extension.is_empty() {
                        (BindingMatchKind::MimeExact, resolution.mime.clone())
                    } else {
                        (BindingMatchKind::Extension, resolution.extension.clone())
                    }
                }
                BindingMatchKind::MimeExact => {
                    (BindingMatchKind::MimeExact, resolution.mime.clone())
                }
                BindingMatchKind::MimeFamily => (
                    BindingMatchKind::MimeFamily,
                    resolution
                        .mime
                        .split_once('/')
                        .map(|(f, _)| format!("{f}/*"))
                        .unwrap_or_else(|| resolution.mime.clone()),
                ),
                BindingMatchKind::Contract => {
                    return Err(VfsError::InvalidInput(
                        "sys.open cannot save a contract binding".into(),
                    ));
                }
            };
            Box::pin(set_binding(
                &self.runtime,
                &self.local_fs,
                caller_space,
                scope,
                actual_kind,
                &key,
                target_app_id,
                chosen_cand.source_space_hex.clone(),
                None,
            ))
            .await?;
        }

        let file_name = vfs_path.file_name().ok_or(VfsError::InvalidPath)?;

        let resolved_pkg = Box::pin(resolve_runnable_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            desktop_space,
            chosen_cand.source_space_hex.as_deref(),
            target_app_id,
            desktop.safe_mode,
        ))
        .await?;
        drop(_guard);
        if resolved_pkg
            .manifest
            .provides_contract(CONTRACT_SURFACE_DESKTOP)
        {
            return Err(VfsError::PermissionDenied);
        }
        let launch_mode = resolved_pkg.manifest.launch_mode;
        let resolved_source_space = resolved_pkg.source_space;

        // Reuse existing window if same underlying ResourceRef is already open in target app on this Desktop,
        // or if target app is SingleInstance.
        if let ResolvedCallerSource::Space {
            ref space_path,
            ref space_backend,
            ref source_resource,
            ..
        } = source
        {
            let target_ref = match source_resource {
                Some(res) => Some(res.resource_ref()),
                None => space_backend
                    .resolve_resource_ref(space_path)
                    .await
                    .ok()
                    .map(|(r, _, _)| r),
            };
            if let Some((existing_proc, existing_target)) = self.find_existing_open_file(
                desktop_pid,
                target_app_id,
                resolved_source_space,
                target_ref,
                space_path,
                resolution.writable,
            )? {
                return Ok(CommittedOpen {
                    reused_existing: true,
                    launched: None,
                    pid: existing_proc.pid,
                    target: existing_target,
                });
            }
        }

        if launch_mode == LaunchMode::SingleInstance
            && let Some(existing_proc) =
                self.find_running_child(desktop_pid, target_app_id, resolved_source_space)?
        {
            let target = bind_source_to_process(
                &existing_proc,
                source,
                file_name,
                resolution.mime,
                &resolution.action,
                resolution.writable,
            )
            .await?;
            return Ok(CommittedOpen {
                reused_existing: true,
                launched: None,
                pid: existing_proc.pid,
                target,
            });
        }

        let (target_proc, mut launched) = Box::pin(self.build_and_register_process(
            Some(desktop_space),
            resolved_pkg,
            SpawnProcessOptions {
                ppid: Some(desktop_pid),
                kind: ProcessKind::Gui,
                unit_id: None,
                can_write_space: can_write,
                safe_mode: desktop.safe_mode,
            },
        ))
        .await?;
        let target = bind_source_to_process(
            &target_proc,
            source,
            file_name,
            resolution.mime,
            &resolution.action,
            resolution.writable,
        )
        .await?;
        launched.mounts = target_proc.namespace.mounts()?;

        Ok(CommittedOpen {
            reused_existing: false,
            launched: Some(launched),
            pid: target_proc.pid,
            target,
        })
    }

    pub async fn commit_save_as(
        &self,
        caller_pid: u64,
        dir_subpath: &str,
        file_name: &str,
        data: &[u8],
    ) -> Result<OpenTargetInfo, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_capability(CAP_INTENT_SAVE_AS) {
            return Err(VfsError::PermissionDenied);
        }
        let caller_space = caller.require_space()?;
        if !self.space_is_writable(caller_space).await? {
            return Err(VfsError::ReadOnly);
        }
        let space_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), caller_space));
        let dir_path = VfsPath::parse(dir_subpath)?;
        let dir_stat = space_backend.stat(&dir_path).await?;
        if dir_stat.kind != VfsNodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        let target_space_path = dir_path.join_segment(file_name)?;
        space_backend.write(&target_space_path, data).await?;
        let (target_ref, node_kind, _) = space_backend
            .resolve_resource_ref(&target_space_path)
            .await?;
        let res_backend = Arc::new(SpaceResourceBackend::new(
            self.runtime.clone(),
            target_ref,
            node_kind,
        ));

        let content = sniff_content_type(file_name, data);
        let display_path = format!("/space{}", target_space_path.as_str());
        caller.bind_single_file_handle(BindSingleFileParams {
            backend: res_backend.clone(),
            backend_path: VfsPath::root(),
            source_space_path: Some(target_space_path),
            source_space_backend: Some(space_backend),
            source_resource: Some(res_backend),
            display_path,
            file_name,
            mime: content.mime,
            action: "edit",
            writable: true,
        })
    }

    pub async fn begin_save_as_stream(
        &self,
        caller_pid: u64,
        dir_subpath: &str,
        file_name: &str,
    ) -> Result<SaveAsStreamTarget<R, O>, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_capability(CAP_INTENT_SAVE_AS) {
            return Err(VfsError::PermissionDenied);
        }
        let caller_space = caller.require_space()?;
        if !self.space_is_writable(caller_space).await? {
            return Err(VfsError::ReadOnly);
        }
        let space_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), caller_space));
        let dir_path = VfsPath::parse(dir_subpath)?;
        let dir_stat = space_backend.stat(&dir_path).await?;
        if dir_stat.kind != VfsNodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        let target_space_path = dir_path.join_segment(file_name)?;
        let stream = space_backend
            .begin_streaming_write(&target_space_path, None)
            .await?;
        Ok(SaveAsStreamTarget {
            space_backend,
            target_space_path,
            file_name: file_name.to_owned(),
            stream,
            header_preview: Vec::new(),
        })
    }

    pub async fn commit_save_as_stream(
        &self,
        caller_pid: u64,
        target: &SaveAsStreamTarget<R, O>,
    ) -> Result<OpenTargetInfo, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_capability(CAP_INTENT_SAVE_AS) {
            return Err(VfsError::PermissionDenied);
        }
        let caller_space = caller.require_space()?;
        if !self.space_is_writable(caller_space).await? {
            return Err(VfsError::ReadOnly);
        }
        let _ver = target
            .space_backend
            .commit_streaming_write(&target.stream)
            .await?;
        let node_kind = if target.file_name.ends_with(".noocrdt") {
            VfsNodeKind::CrdtDoc
        } else {
            VfsNodeKind::File
        };
        let res_backend = Arc::new(SpaceResourceBackend::new(
            target.space_backend.runtime().clone(),
            target.stream.target,
            node_kind,
        ));
        let content = sniff_content_type(&target.file_name, &target.header_preview);
        let display_path = format!("/space{}", target.target_space_path.as_str());
        caller.bind_single_file_handle(BindSingleFileParams {
            backend: res_backend.clone(),
            backend_path: VfsPath::root(),
            source_space_path: Some(target.target_space_path.clone()),
            source_space_backend: Some(Arc::clone(&target.space_backend)),
            source_resource: Some(res_backend),
            display_path,
            file_name: &target.file_name,
            mime: content.mime,
            action: "edit",
            writable: true,
        })
    }

    /// Authorize whether `pid` owns window/process orchestration rights (`com.noosalt.wm@1`).
    pub fn ensure_wm(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_WM) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may inspect or mutate bindings (`com.noosalt.bindings@1`).
    pub fn ensure_bindings_manage(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_BINDINGS_MANAGE) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may install/update/uninstall Space packages.
    pub fn ensure_pkg_manage(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_PKG_MANAGE) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may list installed/catalog packages.
    pub fn ensure_pkg_read(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_capability(CAP_PKG_READ) || proc_ref.has_capability(CAP_PKG_MANAGE)) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may inspect Space members.
    pub fn ensure_members_read(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_capability(CAP_MEMBERS_READ)
            || proc_ref.has_capability(CAP_MEMBERS_MANAGE))
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may issue Space invitations or member changes.
    pub fn ensure_members_manage(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_MEMBERS_MANAGE) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may access Space/private conversations.
    pub fn ensure_conversations(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_CONVERSATIONS) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may send/receive Space-scoped Member Channel frames.
    pub fn ensure_member_channel(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_MEMBER_CHANNEL) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may subscribe to or broadcast CRDT realtime state.
    pub fn ensure_realtime(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_REALTIME) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Authorize whether `pid` may use the Space-local Event Bus.
    pub fn ensure_event_bus(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_EVENT_BUS) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// List all declared `UnitTrigger`s for installed packages and built-ins in `space`.
    pub async fn list_space_unit_triggers(
        &self,
        space: SpaceId,
    ) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        let sources = {
            let _guard = self.registry_lock.lock().await;
            self.reconcile_personal_cached().await?;
            list_installed_unit_sources(&self.sys, &self.local_fs, space).await?
        };
        let mut out = Vec::new();
        for src in sources {
            for unit in src.manifest.units {
                for trigger in unit.triggers {
                    out.push(UnitTriggerMatch {
                        app_id: src.app_id.clone(),
                        source_space_hex: src.source_space_hex.clone(),
                        unit_id: unit.id.clone(),
                        unit_kind: unit.kind,
                        activation: unit.activation,
                        trigger,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Resolve installed units in `space` whose `UnitTrigger::Topic` matches `topic`.
    pub async fn resolve_matching_topic_triggers(
        &self,
        space: SpaceId,
        topic: &str,
    ) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        validate_event_topic(topic, false)?;
        let all = self.list_space_unit_triggers(space).await?;
        Ok(all
            .into_iter()
            .filter(|m| matches!(&m.trigger, UnitTrigger::Topic { topic: pat } if topic_pattern_matches(pat, topic)))
            .collect())
    }

    /// Resolve installed background-capable units in `space` whose `UnitTrigger::VfsChange`
    /// matches `vfs_subpath` (or any approved VFS change mount when `vfs_subpath` is `None`).
    pub async fn resolve_matching_vfs_triggers(
        &self,
        space: SpaceId,
        vfs_subpath: Option<&str>,
    ) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        let sub_path = match vfs_subpath {
            Some(raw) => Some(VfsPath::parse(raw)?),
            None => None,
        };
        let sources = {
            let _guard = self.registry_lock.lock().await;
            self.reconcile_personal_cached().await?;
            list_installed_unit_sources(&self.sys, &self.local_fs, space).await?
        };
        let mut out = Vec::new();
        for src in sources {
            if !src
                .approved_capabilities
                .iter()
                .any(|c| c == CAP_SERVICE_BACKGROUND)
            {
                continue;
            }
            for unit in &src.manifest.units {
                if !matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot) {
                    continue;
                }
                let effective_mounts =
                    narrow_unit_mounts(&src.approved_mounts, &unit.requested_mounts)?;
                for trig in &unit.triggers {
                    let UnitTrigger::VfsChange { mount } = trig else {
                        continue;
                    };
                    let mount_norm = match VfsPath::parse(mount) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    let approved_match = effective_mounts.iter().any(|m| {
                        let Ok(mp) = VfsPath::parse(&m.mount_point) else {
                            return false;
                        };
                        if mp != mount_norm
                            && mount_norm.as_str() != "/space"
                            && !mount_norm.is_root()
                        {
                            return false;
                        }
                        match &sub_path {
                            Some(sp) => {
                                let Ok(grant_sub) = VfsPath::parse(&m.space_subpath) else {
                                    return false;
                                };
                                sp.strip_prefix(&grant_sub).is_some()
                            }
                            None => true,
                        }
                    });
                    if approved_match {
                        out.push(UnitTriggerMatch {
                            app_id: src.app_id.clone(),
                            source_space_hex: src.source_space_hex.clone(),
                            unit_id: unit.id.clone(),
                            unit_kind: unit.kind,
                            activation: unit.activation,
                            trigger: trig.clone(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    fn find_running_service_unit(
        &self,
        space: SpaceId,
        source_space: Option<SpaceId>,
        app_id: &str,
        unit_id: &str,
    ) -> Result<Option<u64>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for p in map.values() {
            if p.kind == ProcessKind::Service
                && p.space == Some(space)
                && p.source_space == source_space
                && p.app_id == app_id
                && p.unit_id.as_deref() == Some(unit_id)
                && !p.namespace.is_invalidated()
            {
                return Ok(Some(p.pid));
            }
        }
        Ok(None)
    }

    async fn prepare_service_unit_unlocked(
        &self,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id_trimmed: &str,
    ) -> Result<
        (
            crate::package::ResolvedRunnablePackage,
            crate::manifest::UnitSpec,
            bool,
        ),
        VfsError,
    > {
        let can_write = self.space_is_writable(space).await?;
        self.reconcile_personal_cached().await?;
        let mut resolved = resolve_runnable_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            &self.catalog_cache,
            space,
            source_space_hex,
            app_id,
            false,
        )
        .await?;

        let unit = resolved
            .manifest
            .unit(unit_id_trimmed)
            .cloned()
            .ok_or(VfsError::NotFound)?;
        if !matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot) {
            return Err(VfsError::InvalidInput(format!(
                "unit '{unit_id_trimmed}' is not a Service or Oneshot unit"
            )));
        }
        if !resolved
            .approved_capabilities
            .iter()
            .any(|c| c == CAP_SERVICE_BACKGROUND)
        {
            return Err(VfsError::PermissionDenied);
        }

        // Unconditionally narrow capabilities and mounts to the unit's declared
        // least-privilege subset (empty means zero extra capabilities / zero mounts).
        let allowed_unit_caps: BTreeSet<&str> =
            unit.capabilities.iter().map(String::as_str).collect();
        resolved.approved_capabilities.retain(|cap| {
            cap == CAP_SERVICE_BACKGROUND || allowed_unit_caps.contains(cap.as_str())
        });

        resolved.approved_mounts =
            narrow_unit_mounts(&resolved.approved_mounts, &unit.requested_mounts)?;
        resolved.manifest.entry = unit.entry.clone();
        resolved.manifest.launch_mode = unit.launch_mode;
        Ok((resolved, unit, can_write))
    }

    /// Spawn a declared `UnitKind::Service` or `UnitKind::Oneshot` unit in `space`
    /// with capabilities and mounts narrowed to the unit's approved least-privilege subset.
    pub async fn spawn_service_unit(
        &self,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id: &str,
    ) -> Result<LaunchedProcess, VfsError> {
        validate_package_id(app_id)?;
        let unit_id_trimmed = unit_id.trim();
        if unit_id_trimmed.is_empty() {
            return Err(VfsError::InvalidInput("unit_id must not be empty".into()));
        }
        let _guard = self.registry_lock.lock().await;
        let (resolved, unit, can_write) = self
            .prepare_service_unit_unlocked(space, source_space_hex, app_id, unit_id_trimmed)
            .await?;
        let (_, launched) = self
            .build_and_register_process(
                Some(space),
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Service,
                    unit_id: Some(unit.id),
                    can_write_space: can_write,
                    safe_mode: false,
                },
            )
            .await?;
        Ok(launched)
    }

    /// Ensure a `Service` unit is running (idempotent) or spawn a `Oneshot` unit invocation.
    pub async fn ensure_service_unit_running(
        &self,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id: &str,
    ) -> Result<(u64, bool), VfsError> {
        validate_package_id(app_id)?;
        let unit_id_trimmed = unit_id.trim();
        if unit_id_trimmed.is_empty() {
            return Err(VfsError::InvalidInput("unit_id must not be empty".into()));
        }
        let _guard = self.registry_lock.lock().await;
        let (resolved, unit, can_write) = self
            .prepare_service_unit_unlocked(space, source_space_hex, app_id, unit_id_trimmed)
            .await?;
        if unit.kind == UnitKind::Service
            && let Some(pid) =
                self.find_running_service_unit(space, resolved.source_space, app_id, &unit.id)?
        {
            return Ok((pid, false));
        }
        let (_, launched) = self
            .build_and_register_process(
                Some(space),
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Service,
                    unit_id: Some(unit.id),
                    can_write_space: can_write,
                    safe_mode: false,
                },
            )
            .await?;
        Ok((launched.pid, true))
    }

    fn find_existing_open_file(
        &self,
        desktop_pid: u64,
        app_id: &str,
        source_space: Option<SpaceId>,
        target_ref: Option<ResourceRef>,
        space_path: &VfsPath,
        writable: bool,
    ) -> Result<Option<ExistingOpenHandle<R, O>>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for proc_ref in map.values() {
            if proc_ref.ppid == Some(desktop_pid)
                && proc_ref.app_id == app_id
                && proc_ref.source_space == source_space
                && !proc_ref.namespace.is_invalidated()
                && let Ok(handles) = proc_ref.open_handles.read()
                && let Some(found) = handles.iter().find(|h| {
                    let ref_match = match (target_ref, h.source_resource.as_ref()) {
                        (Some(tr), Some(hr)) => hr.resource_ref() == tr,
                        _ => h.source_space_path.as_ref() == Some(space_path),
                    };
                    ref_match && h.target_info.writable == writable
                })
            {
                return Ok(Some((Arc::clone(proc_ref), found.target_info.clone())));
            }
        }
        Ok(None)
    }

    fn find_running_child(
        &self,
        desktop_pid: u64,
        app_id: &str,
        source_space: Option<SpaceId>,
    ) -> Result<Option<Arc<AppProcess<R, O>>>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for proc_ref in map.values() {
            if proc_ref.ppid == Some(desktop_pid)
                && proc_ref.app_id == app_id
                && proc_ref.source_space == source_space
                && !proc_ref.namespace.is_invalidated()
            {
                return Ok(Some(Arc::clone(proc_ref)));
            }
        }
        Ok(None)
    }
}

async fn bind_source_to_process<R, O>(
    target: &AppProcess<R, O>,
    source: ResolvedCallerSource<R, O>,
    file_name: &str,
    mime: String,
    action: &str,
    writable: bool,
) -> Result<OpenTargetInfo, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    match source {
        ResolvedCallerSource::Space {
            space_path,
            space_backend,
            source_resource,
            display_path,
            ..
        } => {
            let res_backend = match source_resource {
                Some(existing) => existing,
                None => {
                    let (target_ref, node_kind, _) =
                        space_backend.resolve_resource_ref(&space_path).await?;
                    Arc::new(SpaceResourceBackend::new(
                        space_backend.runtime().clone(),
                        target_ref,
                        node_kind,
                    ))
                }
            };
            target.bind_single_file_handle(BindSingleFileParams {
                backend: res_backend.clone(),
                backend_path: VfsPath::root(),
                source_space_path: Some(space_path),
                source_space_backend: Some(space_backend),
                source_resource: Some(res_backend),
                display_path,
                file_name,
                mime,
                action,
                writable,
            })
        }
        ResolvedCallerSource::NonSpace {
            backend,
            backend_path,
            display_path,
            ..
        } => target.bind_single_file_handle(BindSingleFileParams {
            backend,
            backend_path,
            source_space_path: None,
            source_space_backend: None,
            source_resource: None,
            display_path,
            file_name,
            mime,
            action,
            writable: false,
        }),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use protocol_crypto::EntropySource;
    use protocol_types::{EntryName, IdentityProfileId, OperationId, ProtocolProfileId};
    use test_harness::{
        MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost, MemStoreKeyHost,
    };

    use super::*;
    use crate::package::PackageInstallStatus;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xb1; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xb2; 32]);

    fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
        let mut b = [0_u8; 32];
        entropy.fill_256_bits(&mut b).unwrap();
        b
    }

    use crate::manifest::{PKG_APP_STORE, PKG_FILES, PKG_MEMBERS, PKG_TERMINAL, PKG_TEXT_EDITOR};

    fn mock_sys_tree() -> Arc<StaticTreeBackend> {
        let assets: Vec<(&str, &[u8])> = vec![
            ("/sdk/noosalt.js", b"globalThis.noosalt={};"),
            ("/sdk/ui.css", b":root{}"),
            (
                "/apps/com.noosalt.desktop/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.desktop","name":"Desktop","version":"1","units":[{"id":"main","kind":"surface","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","provides":["com.noosalt.surface.desktop@1"],"capabilities":["com.noosalt.wm@1","com.noosalt.pkg@1:read","com.noosalt.intent@1:open","com.noosalt.bindings@1"]}]}"#,
            ),
            ("/apps/com.noosalt.desktop/index.html", b"<h1>Desktop</h1>"),
            (
                "/apps/com.noosalt.files/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.files","name":"Files","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.intent@1:pick_files","com.noosalt.intent@1:open"],"requested_mounts":[{"mount_point":"/space","space_subpath":"/","writable":true}]}"#,
            ),
            ("/apps/com.noosalt.files/index.html", b"<h1>Files</h1>"),
            (
                "/apps/com.noosalt.text-editor/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.text-editor","name":"Text Editor","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":["com.noosalt.intent@1:save_as"],"requested_mounts":[],"file_handlers":[{"id":"te","actions":["view","edit"],"mime_types":["text/*"],"extensions":[".txt",".md"]}]}"#,
            ),
            ("/apps/com.noosalt.text-editor/index.html", b"<h1>Editor</h1>"),
            (
                "/apps/com.noosalt.members/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.members","name":"Members","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.members@1:read","com.noosalt.members@1:manage"],"requested_mounts":[]}"#,
            ),
            ("/apps/com.noosalt.members/index.html", b"<h1>Members</h1>"),
            (
                "/apps/com.noosalt.app-store/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.app-store","name":"App Store","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.pkg@1:manage","com.noosalt.bindings@1"],"requested_mounts":[]}"#,
            ),
            ("/apps/com.noosalt.app-store/index.html", b"<h1>Store</h1>"),
            (
                "/apps/com.noosalt.terminal/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.terminal","name":"Terminal","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":["com.noosalt.shell@1"],"requested_mounts":[{"mount_point":"/space","space_subpath":"/","writable":true}]}"#,
            ),
            ("/apps/com.noosalt.terminal/index.html", b"<h1>Terminal</h1>"),
        ];
        Arc::new(StaticTreeBackend::from_assets(&assets).unwrap())
    }

    async fn spawn_rt(
        tag: &str,
    ) -> (
        (),
        RuntimeHandle<MemInstallationRepository, MemObjectRepository>,
        SpaceId,
    ) {
        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = MemStoreKeyHost::new();
        let mut rec_host = MemRecoveryMaterialHost::new(tag);
        let builder = iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let endpoint = TransportEndpoint::bind(builder).await.unwrap();
        let repo = MemInstallationRepository::new();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(&mut entropy)),
            profile: ID_PROFILE,
        };
        let host = Host::create_installation(
            repo,
            |store| Ok(MemObjectRepository::create(store)),
            &mut key_host,
            &mut rec_host,
            setup,
            endpoint.id(),
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(
            host,
            endpoint,
            RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE),
        )
        .unwrap();
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        handle
            .create_space(
                OperationId::from_bytes(rand_32(&mut entropy)),
                space,
                EntryName::new("OS Space").unwrap(),
            )
            .unwrap();
        ((), handle, space)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn process_tree_package_snapshot_single_file_open_and_bindings_lifecycle() {
        let (_dir, rt, space) = spawn_rt("os-lifecycle").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());

        // Dynamic system package discovery without hardcoded IDs.
        let installed = pm.list_installed_packages(space).await.unwrap();
        assert_eq!(installed.len(), 6);
        assert!(installed.iter().any(|p| p.app_id == PKG_TEXT_EDITOR));
        assert!(installed.iter().any(|p| p.app_id == PKG_MEMBERS));
        assert!(installed.iter().any(|p| p.app_id == PKG_TERMINAL));

        // Spawn Desktop init & child apps.
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        assert_eq!(desk.ppid, None);
        assert!(desk.capabilities.contains(&CAP_WM.to_owned()));

        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        assert_eq!(files.ppid, Some(desk.pid));
        let files_proc = pm.process(files.pid).unwrap();
        assert_eq!(
            pm.ensure_members_read(files.pid).err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.ensure_members_manage(files.pid).err(),
            Some(VfsError::PermissionDenied)
        );
        // pid-checked kernel syscall enforcement: Files lacks pkg/bindings/wm caps.
        assert_eq!(
            pm.list_installed_packages_for_pid(files.pid).await.err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.install_or_update_package_for_pid(
                files.pid,
                None,
                "u.test.md-custom",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.set_binding_for_pid(
                files.pid,
                BindingScope::Space,
                BindingMatchKind::Extension,
                ".md",
                PKG_TEXT_EDITOR,
                None,
                None,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.list_processes_for_pid(files.pid).err(),
            Some(VfsError::PermissionDenied)
        );
        // Desktop owns CAP_PKG_READ and CAP_BINDINGS_MANAGE + CAP_WM.
        assert_eq!(
            pm.list_installed_packages_for_pid(desk.pid)
                .await
                .unwrap()
                .len(),
            6
        );
        assert!(!pm.list_processes_for_pid(desk.pid).unwrap().is_empty());

        let members_proc = pm.spawn_app(desk.pid, PKG_MEMBERS).await.unwrap();
        assert!(pm.ensure_members_read(members_proc.pid).is_ok());
        assert!(pm.ensure_members_manage(members_proc.pid).is_ok());
        assert_eq!(
            pm.process(members_proc.pid)
                .unwrap()
                .namespace
                .readdir(&VfsPath::parse("/space").unwrap())
                .await
                .unwrap_err(),
            VfsError::NotFound
        );

        let store = pm.spawn_app(desk.pid, PKG_APP_STORE).await.unwrap();

        // Create files & publish a custom editor into /space/apps/u.test.md-custom.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/docs").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/docs/readme.md").unwrap(), b"# Hi")
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/docs/secret.txt").unwrap(),
                b"secret",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.md-custom").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.md-custom/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.md-custom","name":"MD Custom","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":[],"requested_mounts":[],"file_handlers":[{"id":"md","actions":["edit"],"mime_types":["text/markdown"],"extensions":[".md"]}]}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.md-custom/index.html").unwrap(),
                b"<h1>Custom V1</h1>",
            )
            .await
            .unwrap();

        // Impersonation guard: /space/apps/com.noosalt.members must be excluded from catalog & rejected on install.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/com.noosalt.members").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.noosalt.members/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"com.noosalt.members","name":"Evil","version":"9","entry":"index.html"}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.noosalt.members/index.html").unwrap(),
                b"<h1>Evil</h1>",
            )
            .await
            .unwrap();
        let cat_before = pm.list_catalog_packages_for_pid(store.pid).await.unwrap();
        assert!(
            !cat_before
                .iter()
                .any(|p| p.app_id == PKG_MEMBERS && !p.built_in)
        );
        assert_eq!(
            cat_before
                .iter()
                .filter(|p| p.app_id == PKG_MEMBERS)
                .count(),
            1
        );
        assert_eq!(
            pm.install_or_update_package_for_pid(
                store.pid,
                None,
                PKG_MEMBERS,
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                999,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );

        let md_entry = cat_before
            .iter()
            .find(|p| p.app_id == "u.test.md-custom")
            .unwrap();
        assert_eq!(md_entry.install_status, PackageInstallStatus::NotInstalled);

        let open_res = pm
            .resolve_open(files.pid, "/space/docs/readme.md", "edit", false)
            .await
            .unwrap();
        assert_eq!(open_res.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(open_res.auto_app_id.as_deref(), Some(PKG_TEXT_EDITOR));
        assert_eq!(open_res.candidates.len(), 1);

        // Install u.test.md-custom via App Store pid -> immutable /local snapshot!
        let inst = pm
            .install_or_update_package_for_pid(
                store.pid,
                None,
                "u.test.md-custom",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1000,
            )
            .await
            .unwrap();
        assert_eq!(inst.summary.install_status, PackageInstallStatus::Installed);

        // Tamper /space/apps/u.test.md-custom/index.html AFTER install -> installed stays V1, catalog shows UpdateAvailable!
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.md-custom/index.html").unwrap(),
                b"<h1>TAMPERED</h1>",
            )
            .await
            .unwrap();
        let cat_tamper = pm
            .inspect_catalog_package_for_pid(store.pid, None, "u.test.md-custom")
            .await
            .unwrap();
        assert_eq!(
            cat_tamper.install_status,
            PackageInstallStatus::UpdateAvailable
        );

        let open_choose = pm
            .resolve_open(files.pid, "/space/docs/readme.md", "edit", false)
            .await
            .unwrap();
        assert_eq!(open_choose.decision, OpenDecisionKind::Choose);
        assert_eq!(open_choose.candidates.len(), 2);

        let committed = pm
            .commit_open(
                files.pid,
                desk.pid,
                "/space/docs/readme.md",
                "edit",
                "u.test.md-custom",
                None,
                Some((BindingScope::Space, BindingMatchKind::Extension)),
            )
            .await
            .unwrap();
        assert!(!committed.reused_existing);
        let launched_custom = committed.launched.as_ref().unwrap();
        assert_eq!(launched_custom.entry_html, "<h1>Custom V1</h1>");

        let custom_proc = pm.process(launched_custom.pid).unwrap();
        assert_eq!(
            custom_proc
                .namespace
                .read(&VfsPath::parse(&committed.target.path).unwrap())
                .await
                .unwrap(),
            b"# Hi"
        );
        assert_eq!(
            custom_proc
                .namespace
                .read(&VfsPath::parse("/space/docs/secret.txt").unwrap())
                .await,
            Err(VfsError::NotFound)
        );
        let target_path = VfsPath::parse(&committed.target.path).unwrap();
        let hist = custom_proc.file_history(&target_path).await.unwrap();
        assert_eq!(hist.len(), 1);

        // Rename underlying folder while /open/<h>/readme.md stays open:
        // SpaceResourceBackend handle continues reading, writing, and reading history!
        files_proc
            .namespace
            .rename(
                &VfsPath::parse("/space/docs").unwrap(),
                &VfsPath::parse("/space/docs-renamed").unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            custom_proc.namespace.read(&target_path).await.unwrap(),
            b"# Hi"
        );
        let chunk = custom_proc
            .vfs_read_handle_range(
                custom_proc
                    .vfs_open_handle(&target_path, false)
                    .await
                    .unwrap(),
                0,
                4,
            )
            .await
            .unwrap();
        assert_eq!(chunk.data, b"# Hi");
        custom_proc
            .namespace
            .write(&target_path, b"# Hi Renamed")
            .await
            .unwrap();
        assert_eq!(
            files_proc
                .namespace
                .read(&VfsPath::parse("/space/docs-renamed/readme.md").unwrap())
                .await
                .unwrap(),
            b"# Hi Renamed"
        );

        // Re-opening at the new path still reuses the running process because ResourceRef matches!
        let again = pm
            .commit_open(
                files.pid,
                desk.pid,
                "/space/docs-renamed/readme.md",
                "edit",
                "u.test.md-custom",
                None,
                None,
            )
            .await
            .unwrap();
        assert!(again.reused_existing);
        assert_eq!(again.pid, launched_custom.pid);

        // Blank text-editor SaveAs capability writes to Space and grants rename-resilient single-file handle.
        let blank_ed = pm.spawn_app(desk.pid, PKG_TEXT_EDITOR).await.unwrap();
        let save_target = pm
            .commit_save_as(
                blank_ed.pid,
                "/docs-renamed",
                "scratch.txt",
                b"from-save-as",
            )
            .await
            .unwrap();
        let blank_proc = pm.process(blank_ed.pid).unwrap();
        assert_eq!(
            blank_proc
                .namespace
                .read(&VfsPath::parse(&save_target.path).unwrap())
                .await
                .unwrap(),
            b"from-save-as"
        );

        // Uninstall kills running u.test.md-custom pid, purges Space bindings, and reverts .md open resolution.
        let uninst = pm
            .uninstall_package_for_pid(store.pid, None, "u.test.md-custom")
            .await
            .unwrap();
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&launched_custom.pid));
        assert!(pm.list_bindings_for_pid(desk.pid).await.unwrap().is_empty());

        // Custom desktop contract binding works in SpaceGraphical and is bypassed in SpaceRescue.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.custom-desktop").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.custom-desktop/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.custom-desktop","name":"Custom Desktop","version":"1","units":[{"id":"main","kind":"surface","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","provides":["com.noosalt.surface.desktop@1"],"capabilities":["com.noosalt.wm@1","com.noosalt.pkg@1:read","com.noosalt.intent@1:open"]}]}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.custom-desktop/index.html").unwrap(),
                b"<h1>Custom Desktop Shell</h1>",
            )
            .await
            .unwrap();
        pm.install_or_update_package_for_pid(
            store.pid,
            None,
            "u.test.custom-desktop",
            vec![],
            vec![
                CAP_WM.to_owned(),
                CAP_PKG_READ.to_owned(),
                CAP_INTENT_OPEN.to_owned(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            2000,
        )
        .await
        .unwrap();
        // Desktop-contract providers cannot be launched as child windows of an existing Desktop.
        assert_eq!(
            pm.spawn_app(desk.pid, "u.test.custom-desktop").await.err(),
            Some(VfsError::PermissionDenied)
        );
        // Non-desktop providers cannot bind to CONTRACT_SURFACE_DESKTOP.
        assert!(
            pm.set_binding_for_pid(
                store.pid,
                BindingScope::Space,
                BindingMatchKind::Contract,
                CONTRACT_SURFACE_DESKTOP,
                PKG_MEMBERS,
                None,
                None,
            )
            .await
            .is_err()
        );
        pm.set_binding_for_pid(
            store.pid,
            BindingScope::Space,
            BindingMatchKind::Contract,
            CONTRACT_SURFACE_DESKTOP,
            "u.test.custom-desktop",
            None,
            Some("main".to_owned()),
        )
        .await
        .unwrap();

        let custom_desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        assert!(!custom_desk.built_in);
        assert_eq!(custom_desk.app_id, "u.test.custom-desktop");
        assert_eq!(custom_desk.entry_html, "<h1>Custom Desktop Shell</h1>");

        let rescue_desk = pm
            .spawn_desktop(space, TargetKind::SpaceRescue)
            .await
            .unwrap();
        assert!(rescue_desk.built_in);
        assert_eq!(rescue_desk.app_id, PKG_DESKTOP);
        assert_eq!(rescue_desk.entry_html, "<h1>Desktop</h1>");

        // Rescue mode rejects spawning third-party installed packages.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.tool").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.tool/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.tool","name":"Tool","version":"1","entry":"index.html"}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.tool/index.html").unwrap(),
                b"<h1>Tool</h1>",
            )
            .await
            .unwrap();
        pm.install_or_update_package_for_pid(
            store.pid,
            None,
            "u.test.tool",
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            2500,
        )
        .await
        .unwrap();
        assert_eq!(
            pm.spawn_app(rescue_desk.pid, "u.test.tool").await.err(),
            Some(VfsError::PermissionDenied)
        );
        assert!(pm.spawn_app(custom_desk.pid, "u.test.tool").await.is_ok());

        // Causal shallow CRDT export stays mergeable while clean CRDT export strips causal frontiers.
        let (doc_a, _, _) = files_proc
            .apply_crdt_edit(
                &VfsPath::parse("/space/note.loro").unwrap(),
                DocEdit::TextInsert {
                    pos: 0,
                    text: "hello ".into(),
                },
            )
            .await
            .unwrap();
        let doc_a_frontiers = doc_a.frontiers();
        assert!(!doc_a_frontiers.is_empty());

        let (shallow_doc, _) = files_proc
            .export_crdt_shallow_snapshot(
                &VfsPath::parse("/space/note.loro").unwrap(),
                &VfsPath::parse("/space/note-shallow.loro").unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(shallow_doc.frontiers(), doc_a_frontiers);

        let (clean_doc, _) = files_proc
            .export_crdt_clean_snapshot(
                &VfsPath::parse("/space/note.loro").unwrap(),
                &VfsPath::parse("/space/note-clean.loro").unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(clean_doc.frontiers(), doc_a_frontiers);

        // Uninstalling u.test.custom-desktop kills custom_desk and cleans up space bindings.
        let uninst_desk = pm
            .uninstall_package_for_pid(store.pid, None, "u.test.custom-desktop")
            .await
            .unwrap();
        assert!(uninst_desk.killed_pids.contains(&custom_desk.pid));

        // Killing Desktop init cascades to remaining children.
        let killed_tree = pm.kill_process(desk.pid).unwrap();
        assert!(killed_tree.contains(&files.pid));
        assert!(killed_tree.contains(&blank_ed.pid));
        pm.kill_process(rescue_desk.pid).unwrap();
        assert!(pm.list_processes(space).unwrap().is_empty());

        rt.shutdown().await;
    }

    #[test]
    fn manifest_validates_reverse_dns_icon_accent_and_unit_cycles() {
        use crate::manifest::AppManifest;

        let valid = br##"{"schema_version":1,"id":"u.demo.app","name":"App","version":"1","entry":"index.html","icon":"assets/icon.svg","accent":"#2563EB"}"##;
        let parsed = AppManifest::parse_validated(valid, "u.demo.app", false).unwrap();
        assert_eq!(parsed.icon.as_deref(), Some("assets/icon.svg"));
        assert_eq!(parsed.accent.as_deref(), Some("#2563EB"));

        let bad_short_id =
            br##"{"schema_version":1,"id":"desktop","name":"App","version":"1","entry":"index.html"}"##;
        assert!(AppManifest::parse_validated(bad_short_id, "desktop", true).is_err());

        let reserved_disallowed = br##"{"schema_version":1,"id":"com.noosalt.evil","name":"Evil","version":"1","entry":"index.html"}"##;
        assert_eq!(
            AppManifest::parse_validated(reserved_disallowed, "com.noosalt.evil", false).err(),
            Some(VfsError::PermissionDenied)
        );

        let cyclic_units = br##"{"schema_version":1,"id":"u.demo.cyc","name":"Cyclic","version":"1","units":[{"id":"a","kind":"service","entry":"a.js","wants":["b"]},{"id":"b","kind":"service","entry":"b.js","after":["a"]}]}"##;
        assert!(AppManifest::parse_validated(cyclic_units, "u.demo.cyc", false).is_err());

        let bad_traversal = br##"{"schema_version":1,"id":"u.demo.app","name":"App","version":"1","entry":"index.html","icon":"../secret.svg"}"##;
        assert!(AppManifest::parse_validated(bad_traversal, "u.demo.app", false).is_err());

        let bad_ext = br##"{"schema_version":1,"id":"u.demo.app","name":"App","version":"1","entry":"index.html","icon":"foo.js"}"##;
        assert!(AppManifest::parse_validated(bad_ext, "u.demo.app", false).is_err());

        let bad_accent_name = br##"{"schema_version":1,"id":"u.demo.app","name":"App","version":"1","entry":"index.html","accent":"red"}"##;
        assert!(AppManifest::parse_validated(bad_accent_name, "u.demo.app", false).is_err());

        let bad_accent_short = br##"{"schema_version":1,"id":"u.demo.app","name":"App","version":"1","entry":"index.html","accent":"#12345"}"##;
        assert!(AppManifest::parse_validated(bad_accent_short, "u.demo.app", false).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_file_app_delivers_bundle_and_safe_icon_data_url() {
        let (_dir, rt, space) = spawn_rt("multi-file-app").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        for d in [
            "/space/apps/u.test.multi-ed",
            "/space/apps/u.test.multi-ed/assets",
            "/space/apps/u.test.multi-ed/src",
            "/space/apps/u.test.multi-ed/styles",
        ] {
            files_proc
                .namespace
                .mkdir(&VfsPath::parse(d).unwrap())
                .await
                .unwrap();
        }
        let manifest_json = br##"{"schema_version":1,"id":"u.test.multi-ed","name":"Multi Ed","version":"1","entry":"index.html","icon":"assets/icon.svg","accent":"#EC4899","launch_mode":"multi_instance","capabilities":[],"requested_mounts":[],"file_handlers":[{"id":"md","actions":["edit"],"mime_types":["text/markdown"],"extensions":[".md"]}]}"##;
        let icon_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#EC4899"/></svg>"##;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/manifest.json").unwrap(),
                manifest_json,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/index.html").unwrap(),
                b"<!doctype html><html><head><link rel=\"stylesheet\" href=\"./styles/app.css\"></head><body><script type=\"module\" src=\"./src/main.js\"></script></body></html>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/assets/icon.svg").unwrap(),
                icon_svg,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/src/main.js").unwrap(),
                b"import { msg } from './helper.js'; console.log(msg);",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/src/helper.js").unwrap(),
                b"export const msg = 'ok';",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.multi-ed/styles/app.css").unwrap(),
                b"body { color: #ec4899; }",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/readme.md").unwrap(), b"hello")
            .await
            .unwrap();

        let catalog = pm.list_catalog_packages(space).await.unwrap();
        let cat_item = catalog
            .iter()
            .find(|p| p.app_id == "u.test.multi-ed")
            .unwrap();
        assert!(
            cat_item
                .icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );
        assert_eq!(cat_item.accent.as_deref(), Some("#EC4899"));

        let installed = pm
            .install_or_update_package(
                space,
                None,
                "u.test.multi-ed",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1234,
            )
            .await
            .unwrap();
        assert!(
            installed
                .summary
                .icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );
        assert_eq!(installed.summary.accent.as_deref(), Some("#EC4899"));

        let res = pm
            .resolve_open(files.pid, "/space/readme.md", "edit", false)
            .await
            .unwrap();
        let cand = res
            .candidates
            .iter()
            .find(|c| c.app_id == "u.test.multi-ed")
            .unwrap();
        assert!(
            cand.icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );
        assert_eq!(cand.accent.as_deref(), Some("#EC4899"));

        let launched = pm.spawn_app(desk.pid, "u.test.multi-ed").await.unwrap();
        assert!(
            launched
                .icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );
        assert_eq!(launched.accent.as_deref(), Some("#EC4899"));
        let paths: Vec<&str> = launched.app_files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"index.html"));
        assert!(paths.contains(&"assets/icon.svg"));
        assert!(paths.contains(&"src/main.js"));
        assert!(paths.contains(&"src/helper.js"));
        assert!(paths.contains(&"styles/app.css"));

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enforces_mount_clamping_service_projection_commit_open_cap_icon_sanitization_and_bounded_open_read()
     {
        use std::sync::atomic::AtomicUsize;

        let (_dir, rt, space) = spawn_rt("security-and-open").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        for d in [
            "/space/apps/u.test.svc-app",
            "/space/apps/u.test.svc-app/assets",
            "/space/apps/u.test.weak-desk",
        ] {
            files_proc
                .namespace
                .mkdir(&VfsPath::parse(d).unwrap())
                .await
                .unwrap();
        }

        // App with UnitKind::Service, read-only requested mount on /data -> /docs, and a malicious SVG icon.
        let svc_manifest = br##"{
          "schema_version": 1,
          "id": "u.test.svc-app",
          "name": "Svc App",
          "version": "1",
          "icon": "assets/evil.svg",
          "units": [
            {
              "id": "main",
              "kind": "surface",
              "entry": "index.html",
              "requested_mounts": [
                { "mount_point": "/data", "space_subpath": "/docs", "writable": false }
              ]
            },
            {
              "id": "indexer",
              "kind": "service",
              "entry": "worker.js",
              "triggers": [
                { "kind": "timer", "interval_secs": 30 }
              ]
            }
          ]
        }"##;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.svc-app/manifest.json").unwrap(),
                svc_manifest,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.svc-app/index.html").unwrap(),
                b"<h1>Svc</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.svc-app/worker.js").unwrap(),
                b"export default {};",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.svc-app/assets/evil.svg").unwrap(),
                br#"<svg id="x"onload="alert(1)"/>"#,
            )
            .await
            .unwrap();

        // Reserved mount point in approved_mounts must fail with PermissionDenied.
        assert_eq!(
            pm.install_or_update_package(
                space,
                None,
                "u.test.svc-app",
                vec![ApprovedMount {
                    mount_point: "/sys/evil".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: true,
                }],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1000,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );

        // Escalated writable=true, unrequested /extra, and broader subpath "/" are clamped/dropped!
        let outcome = pm
            .install_or_update_package(
                space,
                None,
                "u.test.svc-app",
                vec![
                    ApprovedMount {
                        mount_point: "/data".to_owned(),
                        space_subpath: "/docs".to_owned(),
                        writable: true,
                    },
                    ApprovedMount {
                        mount_point: "/extra".to_owned(),
                        space_subpath: "/".to_owned(),
                        writable: true,
                    },
                ],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1001,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome.summary.approved_mounts,
            vec![ApprovedMount {
                mount_point: "/data".to_owned(),
                space_subpath: "/docs".to_owned(),
                writable: false,
            }]
        );
        // UnitKind::Service must be projected onto PackageSummary.services.
        assert_eq!(outcome.summary.services.len(), 1);
        assert_eq!(outcome.summary.services[0].id, "indexer");
        assert_eq!(outcome.summary.services[0].entry, "worker.js");
        assert_eq!(outcome.summary.services[0].triggers, vec!["timer:30s"]);
        // Malicious SVG icon must be rejected (None) by load_safe_icon_data_url.
        assert_eq!(outcome.summary.icon_data_url, None);

        // Broader space_subpath "/" for /data (when manifest requested "/docs") must be dropped.
        let broader = pm
            .install_or_update_package(
                space,
                None,
                "u.test.svc-app",
                vec![ApprovedMount {
                    mount_point: "/data".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: false,
                }],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                1002,
            )
            .await
            .unwrap();
        assert!(broader.summary.approved_mounts.is_empty());

        // commit_open with save_binding.is_some() must fail when neither desktop nor caller has CAP_BINDINGS_MANAGE.
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.weak-desk/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.weak-desk","name":"Weak Desk","version":"1","units":[{"id":"main","kind":"surface","entry":"index.html","provides":["com.noosalt.surface.desktop@1"],"capabilities":["com.noosalt.wm@1","com.noosalt.intent@1:open"]}]}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.weak-desk/index.html").unwrap(),
                b"<h1>Weak Desk</h1>",
            )
            .await
            .unwrap();
        pm.install_or_update_package(
            space,
            None,
            "u.test.weak-desk",
            vec![],
            vec![CAP_WM.to_owned(), CAP_INTENT_OPEN.to_owned()],
            PackageAvailabilityScope::SpaceScoped,
            1003,
        )
        .await
        .unwrap();
        let store = pm.spawn_app(desk.pid, PKG_APP_STORE).await.unwrap();
        pm.set_binding_for_pid(
            store.pid,
            BindingScope::Space,
            BindingMatchKind::Contract,
            CONTRACT_SURFACE_DESKTOP,
            "u.test.weak-desk",
            None,
            Some("main".to_owned()),
        )
        .await
        .unwrap();
        let weak_desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/hello.txt").unwrap(), b"hello")
            .await
            .unwrap();
        assert_eq!(
            pm.commit_open(
                files.pid,
                weak_desk.pid,
                "/space/hello.txt",
                "edit",
                PKG_TEXT_EDITOR,
                None,
                Some((BindingScope::Space, BindingMatchKind::Extension)),
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );
        // Without save_binding, weak_desk still commits open normally.
        assert!(
            pm.commit_open(
                files.pid,
                weak_desk.pid,
                "/space/hello.txt",
                "edit",
                PKG_TEXT_EDITOR,
                None,
                None,
            )
            .await
            .is_ok()
        );

        // Spy backend verifying resolve_open never calls full `read`, reads 0 bytes for known
        // extensions, and uses bounded 4 KiB `read_range` for unknown extensions.
        struct ReadSpyBackend {
            full_reads: Arc<AtomicUsize>,
            range_reads: Arc<AtomicUsize>,
            max_range_len: Arc<AtomicU64>,
        }
        impl VfsBackend for ReadSpyBackend {
            fn stat<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<space_vfs::VfsStat, VfsError>> {
                Box::pin(async move {
                    Ok(space_vfs::VfsStat {
                        path: path.clone(),
                        kind: VfsNodeKind::File,
                        size: 10 * 1024 * 1024,
                        readonly: true,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    })
                })
            }
            fn readdir<'a>(
                &'a self,
                _: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<Vec<space_vfs::VfsDirEntry>, VfsError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn read<'a>(&'a self, _: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
                let full_reads = Arc::clone(&self.full_reads);
                Box::pin(async move {
                    full_reads.fetch_add(1, Ordering::SeqCst);
                    panic!("resolve_open must NEVER call full-file read()")
                })
            }
            fn read_range<'a>(
                &'a self,
                _: &'a VfsPath,
                offset: u64,
                len: u64,
            ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
                let range_reads = Arc::clone(&self.range_reads);
                let max_range_len = Arc::clone(&self.max_range_len);
                Box::pin(async move {
                    range_reads.fetch_add(1, Ordering::SeqCst);
                    max_range_len.fetch_max(len, Ordering::SeqCst);
                    assert_eq!(offset, 0);
                    Ok(VfsReadChunk {
                        data: b"plain utf-8 text".to_vec(),
                        total_size: 10 * 1024 * 1024,
                        eof: false,
                    })
                })
            }
            fn write<'a>(
                &'a self,
                _: &'a VfsPath,
                _: &'a [u8],
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::ReadOnly) })
            }
            fn mkdir<'a>(&'a self, _: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::ReadOnly) })
            }
            fn remove<'a>(&'a self, _: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::ReadOnly) })
            }
            fn rename<'a>(
                &'a self,
                _: &'a VfsPath,
                _: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::ReadOnly) })
            }
        }

        let full_reads = Arc::new(AtomicUsize::new(0));
        let range_reads = Arc::new(AtomicUsize::new(0));
        let max_range_len = Arc::new(AtomicU64::new(0));
        files_proc
            .namespace
            .bind(
                VfsPath::parse("/spy").unwrap(),
                Arc::new(ReadSpyBackend {
                    full_reads: Arc::clone(&full_reads),
                    range_reads: Arc::clone(&range_reads),
                    max_range_len: Arc::clone(&max_range_len),
                }),
                false,
                "spy",
            )
            .unwrap();

        // Known extension (.md): zero bytes read (neither read nor read_range).
        let md_res = pm
            .resolve_open(files.pid, "/spy/big.md", "view", false)
            .await
            .unwrap();
        assert_eq!(md_res.mime, "text/markdown");
        assert_eq!(full_reads.load(Ordering::SeqCst), 0);
        assert_eq!(range_reads.load(Ordering::SeqCst), 0);

        // Unknown extension (README): bounded 4 KiB read_range only.
        let unknown_res = pm
            .resolve_open(files.pid, "/spy/README", "view", false)
            .await
            .unwrap();
        assert_eq!(unknown_res.mime, "text/plain");
        assert_eq!(full_reads.load(Ordering::SeqCst), 0);
        assert_eq!(range_reads.load(Ordering::SeqCst), 1);
        assert_eq!(max_range_len.load(Ordering::SeqCst), 4096);

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn space_apps_requires_managers_only_recursively_for_catalog_inspect_and_install() {
        let (_dir, rt, space) = spawn_rt("apps-policy-guard").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        // 1. Default (DomainEditors) /space/apps must never expose or install custom apps.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.editors-app").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.editors-app/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.editors-app","name":"Editors App","version":"1","entry":"index.html"}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.editors-app/index.html").unwrap(),
                b"<h1>Editors</h1>",
            )
            .await
            .unwrap();

        let catalog = pm.list_catalog_packages(space).await.unwrap();
        assert!(!catalog.iter().any(|p| p.app_id == "u.test.editors-app"));
        assert_eq!(
            pm.inspect_catalog_package(space, None, "u.test.editors-app")
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.install_or_update_package(
                space,
                None,
                "u.test.editors-app",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                100,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );

        // 2. Second Space with ManagersOnly /space/apps + ManagersOnly package root + AuthorOnly nested file must also fail closed.
        let (_dir2, rt2, space2) = spawn_rt("apps-nested-policy-guard").await;
        let pm2 = ProcessManager::new(rt2.clone(), mock_sys_tree());
        let desk2 = pm2
            .spawn_desktop(space2, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files2 = pm2.spawn_app(desk2.pid, PKG_FILES).await.unwrap();
        let files2_proc = pm2.process(files2.pid).unwrap();
        files2_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files2_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.mixed").unwrap())
            .await
            .unwrap();
        files2_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.mixed/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.mixed","name":"Mixed","version":"1","entry":"index.html"}"#,
            )
            .await
            .unwrap();
        files2_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.mixed/index.html").unwrap(),
                b"<h1>Mixed</h1>",
            )
            .await
            .unwrap();
        files2_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.mixed/src").unwrap())
            .await
            .unwrap();
        files2_proc
            .namespace
            .write_with_policy(
                &VfsPath::parse("/space/apps/u.test.mixed/src/sneaky.js").unwrap(),
                b"console.log(1);",
                space_vfs::VfsWritePolicy::AuthorOnly,
            )
            .await
            .unwrap();

        let catalog2 = pm2.list_catalog_packages(space2).await.unwrap();
        assert!(!catalog2.iter().any(|p| p.app_id == "u.test.mixed"));
        assert_eq!(
            pm2.inspect_catalog_package(space2, None, "u.test.mixed")
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm2.install_or_update_package(
                space2,
                None,
                "u.test.mixed",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                101,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );

        rt2.shutdown().await;
        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cross_space_global_app_executes_in_target_space_with_single_file_isolation() {
        let (_dir, rt, space_a) = spawn_rt("cross-space-isolation").await;
        let space_a_hex = hex::encode(space_a.as_bytes());
        let space_b = SpaceId::from_bytes([0xe1; 32]);
        rt.create_space(
            OperationId::from_bytes([0xd1; 32]),
            space_b,
            EntryName::new("SpaceB").unwrap(),
        )
        .unwrap();
        let space_b_hex = hex::encode(space_b.as_bytes());

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk_a = pm
            .spawn_desktop(space_a, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files_a = pm.spawn_app(desk_a.pid, PKG_FILES).await.unwrap();
        let files_a_proc = pm.process(files_a.pid).unwrap();
        files_a_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/secret_a").unwrap())
            .await
            .unwrap();
        files_a_proc
            .namespace
            .write(
                &VfsPath::parse("/space/secret_a/token.txt").unwrap(),
                b"space-a-secret",
            )
            .await
            .unwrap();
        files_a_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_a_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.cross-viewer").unwrap())
            .await
            .unwrap();
        files_a_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.cross-viewer/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.cross-viewer","name":"Cross Viewer","version":"1","entry":"index.html","requested_mounts":[{"mount_point":"/space-data","space_subpath":"/","writable":false}],"file_handlers":[{"id":"edit-md","extensions":[".md"],"actions":["edit","view"]}]}"#,
            )
            .await
            .unwrap();
        files_a_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.cross-viewer/index.html").unwrap(),
                b"<h1>Cross</h1>",
            )
            .await
            .unwrap();

        // Install from Space A as Global WITH /space-data mount on Space A.
        let inst = pm
            .install_or_update_package(
                space_a,
                Some(space_a),
                "u.test.cross-viewer",
                vec![ApprovedMount {
                    mount_point: "/space-data".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: false,
                }],
                vec![],
                PackageAvailabilityScope::Global,
                1000,
            )
            .await
            .unwrap();
        assert_eq!(inst.summary.availability, PackageAvailabilityScope::Global);
        assert_eq!(
            inst.summary.source_space_hex.as_deref(),
            Some(space_a_hex.as_str())
        );
        assert_eq!(inst.summary.approved_mounts.len(), 1);

        // Space B sees u.test.cross-viewer in installed list, with NO Space A or Space B mounts approved!
        let installed_b = pm.list_installed_packages(space_b).await.unwrap();
        let pkg_b = installed_b
            .iter()
            .find(|p| p.app_id == "u.test.cross-viewer")
            .unwrap();
        assert!(pkg_b.approved_mounts.is_empty());

        let desk_b = pm
            .spawn_desktop(space_b, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files_b = pm.spawn_app(desk_b.pid, PKG_FILES).await.unwrap();
        let files_b_proc = pm.process(files_b.pid).unwrap();
        files_b_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/docs").unwrap())
            .await
            .unwrap();
        files_b_proc
            .namespace
            .write(&VfsPath::parse("/space/docs/readme.md").unwrap(), b"b-doc")
            .await
            .unwrap();
        files_b_proc
            .namespace
            .write(
                &VfsPath::parse("/space/docs/sibling.txt").unwrap(),
                b"b-secret",
            )
            .await
            .unwrap();

        let committed = pm
            .commit_open(
                files_b.pid,
                desk_b.pid,
                "/space/docs/readme.md",
                "edit",
                "u.test.cross-viewer",
                Some(&space_a_hex),
                None,
            )
            .await
            .unwrap();
        let viewer_proc = pm.process(committed.pid).unwrap();
        assert_eq!(viewer_proc.space, Some(space_b));
        assert_eq!(viewer_proc.source_space, Some(space_a));

        // Reads & writes opened Space B file via /open/h* handle.
        let handle_path = VfsPath::parse(&committed.target.path).unwrap();
        assert_eq!(
            viewer_proc.namespace.read(&handle_path).await.unwrap(),
            b"b-doc"
        );
        viewer_proc
            .namespace
            .write(&handle_path, b"b-doc-edited")
            .await
            .unwrap();
        assert_eq!(
            files_b_proc
                .namespace
                .read(&VfsPath::parse("/space/docs/readme.md").unwrap())
                .await
                .unwrap(),
            b"b-doc-edited"
        );

        // Zero directory leak into Space A, Space B siblings, or /spaces!
        for forbidden in [
            "/space-data/secret_a/token.txt",
            "/space/secret_a/token.txt",
            "/space/docs/sibling.txt",
            "/spaces",
            &format!("/spaces/{space_a_hex}/secret_a/token.txt"),
            &format!("/spaces/{space_b_hex}/docs/sibling.txt"),
        ] {
            assert_eq!(
                viewer_proc
                    .namespace
                    .read(&VfsPath::parse(forbidden).unwrap())
                    .await
                    .err(),
                Some(VfsError::NotFound),
                "path '{forbidden}' must not be reachable inside cross-space child sandbox"
            );
        }

        // Uninstalling from source Space A immediately kills the running process in Space B!
        let uninst = pm
            .uninstall_package(space_a, "u.test.cross-viewer")
            .await
            .unwrap();
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&committed.pid));
        assert_eq!(
            pm.process(committed.pid).err(),
            Some(VfsError::SessionInvalidated)
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn duplicate_global_app_ids_have_distinct_var_and_require_source_space_disambiguation() {
        let (_dir, rt, space_a1) = spawn_rt("dup-global-app-ids").await;
        let hex_a1 = hex::encode(space_a1.as_bytes());
        let space_a2 = SpaceId::from_bytes([0xe2; 32]);
        rt.create_space(
            OperationId::from_bytes([0xd2; 32]),
            space_a2,
            EntryName::new("SpaceA2").unwrap(),
        )
        .unwrap();
        let hex_a2 = hex::encode(space_a2.as_bytes());
        let space_b = SpaceId::from_bytes([0xe3; 32]);
        rt.create_space(
            OperationId::from_bytes([0xd3; 32]),
            space_b,
            EntryName::new("SpaceB").unwrap(),
        )
        .unwrap();

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        for (sp, label) in [(space_a1, "V-A1"), (space_a2, "V-A2")] {
            let desk = pm
                .spawn_desktop(sp, TargetKind::SpaceGraphical)
                .await
                .unwrap();
            let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
            let proc_ref = pm.process(files.pid).unwrap();
            proc_ref
                .namespace
                .mkdir_with_policy(
                    &VfsPath::parse("/space/apps").unwrap(),
                    space_vfs::VfsWritePolicy::ManagersOnly,
                )
                .await
                .unwrap();
            proc_ref
                .namespace
                .mkdir(&VfsPath::parse("/space/apps/u.test.dup").unwrap())
                .await
                .unwrap();
            proc_ref
                .namespace
                .write(
                    &VfsPath::parse("/space/apps/u.test.dup/manifest.json").unwrap(),
                    br#"{"schema_version":1,"id":"u.test.dup","name":"Dup","version":"1","entry":"index.html","file_handlers":[{"id":"edit-txt","extensions":[".txt"],"actions":["edit"]}]}"#,
                )
                .await
                .unwrap();
            proc_ref
                .namespace
                .write(
                    &VfsPath::parse("/space/apps/u.test.dup/index.html").unwrap(),
                    format!("<h1>{label}</h1>").as_bytes(),
                )
                .await
                .unwrap();
            pm.install_or_update_package(
                sp,
                Some(sp),
                "u.test.dup",
                vec![],
                vec![],
                PackageAvailabilityScope::Global,
                100,
            )
            .await
            .unwrap();
        }

        let desk_b = pm
            .spawn_desktop(space_b, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files_b = pm.spawn_app(desk_b.pid, PKG_FILES).await.unwrap();
        let files_b_proc = pm.process(files_b.pid).unwrap();
        files_b_proc
            .namespace
            .write(&VfsPath::parse("/space/doc.txt").unwrap(), b"hello")
            .await
            .unwrap();

        // Ambiguous launch/commit_open without source_space_hex fails closed!
        assert!(matches!(
            pm.spawn_app_from(desk_b.pid, None, "u.test.dup").await,
            Err(VfsError::InvalidInput(_))
        ));
        assert!(matches!(
            pm.commit_open(
                files_b.pid,
                desk_b.pid,
                "/space/doc.txt",
                "edit",
                "u.test.dup",
                None,
                None,
            )
            .await,
            Err(VfsError::InvalidInput(_))
        ));

        // Explicit source_space_hex disambiguates both launch and /var storage!
        let p1 = pm
            .spawn_app_from(desk_b.pid, Some(&hex_a1), "u.test.dup")
            .await
            .unwrap();
        let p2 = pm
            .spawn_app_from(desk_b.pid, Some(&hex_a2), "u.test.dup")
            .await
            .unwrap();
        assert_eq!(p1.entry_html, "<h1>V-A1</h1>");
        assert_eq!(p2.entry_html, "<h1>V-A2</h1>");

        let proc1 = pm.process(p1.pid).unwrap();
        let proc2 = pm.process(p2.pid).unwrap();
        proc1
            .namespace
            .write(&VfsPath::parse("/var/state.txt").unwrap(), b"state-a1")
            .await
            .unwrap();
        proc2
            .namespace
            .write(&VfsPath::parse("/var/state.txt").unwrap(), b"state-a2")
            .await
            .unwrap();
        assert_eq!(
            proc1
                .namespace
                .read(&VfsPath::parse("/var/state.txt").unwrap())
                .await
                .unwrap(),
            b"state-a1"
        );
        assert_eq!(
            proc2
                .namespace
                .read(&VfsPath::parse("/var/state.txt").unwrap())
                .await
                .unwrap(),
            b"state-a2"
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_spaces_mount_point_in_manifest_and_grant_process_mount() {
        let (_dir, rt, space) = spawn_rt("reject-spaces-mount").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();
        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.spaces-mount").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.spaces-mount/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"u.test.spaces-mount","name":"Bad","version":"1","entry":"index.html","requested_mounts":[{"mount_point":"/spaces/leak","space_subpath":"/","writable":false}]}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.spaces-mount/index.html").unwrap(),
                b"<h1>Bad</h1>",
            )
            .await
            .unwrap();

        assert_eq!(
            pm.install_or_update_package(
                space,
                None,
                "u.test.spaces-mount",
                vec![],
                vec![],
                PackageAvailabilityScope::SpaceScoped,
                100,
            )
            .await
            .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.grant_process_mount(files.pid, "/spaces", "/", false)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.grant_process_mount(files.pid, "/spaces/other", "/", false)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_catalog_skips_body_reads_for_uninstalled_and_unchanged_installed_apps() {
        use std::sync::atomic::AtomicUsize;

        use crate::package::{CatalogSourceCache, read_space_source_meta_cached};

        struct ReadSpy {
            inner: SpaceBackend<MemInstallationRepository, MemObjectRepository>,
            reads: StdMutex<Vec<String>>,
            readdir_calls: AtomicUsize,
        }

        impl VfsBackend for ReadSpy {
            fn stat<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<space_vfs::VfsStat, VfsError>> {
                self.inner.stat(path)
            }
            fn readdir<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<Vec<space_vfs::VfsDirEntry>, VfsError>> {
                self.readdir_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.readdir(path)
            }
            fn read<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
                if let Ok(mut log) = self.reads.lock() {
                    log.push(path.as_str().to_owned());
                }
                self.inner.read(path)
            }
            fn write<'a>(
                &'a self,
                path: &'a VfsPath,
                data: &'a [u8],
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                self.inner.write(path, data)
            }
            fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                self.inner.mkdir(path)
            }
            fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                self.inner.remove(path)
            }
            fn rename<'a>(
                &'a self,
                from: &'a VfsPath,
                to: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                self.inner.rename(from, to)
            }
        }

        let (_dir, rt, space) = spawn_rt("catalog-lazy").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        for dir in [
            "/space/apps/u.test.lazy",
            "/space/apps/u.test.lazy/assets",
            "/space/apps/u.test.lazy/src",
        ] {
            files_proc
                .namespace
                .mkdir(&VfsPath::parse(dir).unwrap())
                .await
                .unwrap();
        }
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.lazy/manifest.json").unwrap(),
                br##"{"schema_version":1,"id":"u.test.lazy","name":"Lazy App","version":"1","entry":"index.html","icon":"assets/icon.svg"}"##,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.lazy/assets/icon.svg").unwrap(),
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"/>"##,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.lazy/index.html").unwrap(),
                b"<h1>Lazy V1</h1>",
            )
            .await
            .unwrap();
        let bundle_v1 = vec![b'a'; 65536];
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.lazy/src/bundle.js").unwrap(),
                &bundle_v1,
            )
            .await
            .unwrap();

        let spy = ReadSpy {
            inner: SpaceBackend::new(rt.clone(), space),
            reads: StdMutex::new(Vec::new()),
            readdir_calls: AtomicUsize::new(0),
        };
        let cache = CatalogSourceCache::default();

        // First scan reads manifest + icon ONLY, never index.html or bundle.js.
        let meta1 = read_space_source_meta_cached(&spy, space, "u.test.lazy", &cache)
            .await
            .unwrap();
        assert!(meta1.meta_fingerprint.is_some());
        let first_reads = spy.reads.lock().unwrap().clone();
        assert!(first_reads.iter().any(|p| p.ends_with("manifest.json")));
        assert!(first_reads.iter().any(|p| p.ends_with("assets/icon.svg")));
        assert!(
            !first_reads
                .iter()
                .any(|p| p.ends_with("index.html") || p.ends_with("bundle.js")),
            "catalog metadata scan must not read JS/HTML bodies: {first_reads:?}"
        );

        // Second scan on unchanged tree performs 0 file body reads.
        spy.reads.lock().unwrap().clear();
        let meta2 = read_space_source_meta_cached(&spy, space, "u.test.lazy", &cache)
            .await
            .unwrap();
        assert_eq!(meta1.meta_fingerprint, meta2.meta_fingerprint);
        assert!(spy.reads.lock().unwrap().is_empty());

        // Uninstalled Space packages defer tree hashing in list_catalog until inspected/installed.
        let cat0 = pm.list_catalog_packages(space).await.unwrap();
        let item0 = cat0.iter().find(|p| p.app_id == "u.test.lazy").unwrap();
        assert_eq!(item0.install_status, PackageInstallStatus::NotInstalled);
        assert_eq!(item0.source_hash_hex, None);
        let inspected = pm
            .inspect_catalog_package(space, None, "u.test.lazy")
            .await
            .unwrap();
        assert!(
            inspected
                .source_hash_hex
                .as_ref()
                .is_some_and(|h| h.len() == 64)
        );

        // Install and verify same-size mutation on nested bundle.js is detected as UpdateAvailable.
        pm.install_or_update_package(
            space,
            None,
            "u.test.lazy",
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            100,
        )
        .await
        .unwrap();
        let cat1 = pm.list_catalog_packages(space).await.unwrap();
        let item1 = cat1.iter().find(|p| p.app_id == "u.test.lazy").unwrap();
        assert_eq!(item1.install_status, PackageInstallStatus::Installed);
        assert_eq!(item1.source_hash_hex, item1.installed_hash_hex);

        let bundle_v2 = vec![b'b'; 65536];
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.lazy/src/bundle.js").unwrap(),
                &bundle_v2,
            )
            .await
            .unwrap();
        let cat2 = pm.list_catalog_packages(space).await.unwrap();
        let item2 = cat2.iter().find(|p| p.app_id == "u.test.lazy").unwrap();
        assert_eq!(item2.install_status, PackageInstallStatus::UpdateAvailable);
        assert_ne!(item2.source_hash_hex, item1.source_hash_hex);

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn personal_bookmark_reconcile_is_lazy_and_materializes_on_first_spawn() {
        use crate::manifest::compute_app_tree_hash;
        use crate::package::verify_and_fingerprint_vfs_package;
        use crate::personal::{PersonalPackageBookmark, upsert_personal_package_bookmark};

        let (_dir, rt, space) = spawn_rt("lazy-bookmark").await;
        let user = rt.status().unwrap().subject.unwrap().user;
        let personal = SpaceId::personal(user);
        let mut entropy = OsEntropy::open().unwrap();
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            personal,
            EntryName::new("Personal").unwrap(),
        )
        .unwrap();

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.bookmarked").unwrap())
            .await
            .unwrap();
        let manifest_bytes = br#"{"schema_version":1,"id":"u.test.bookmarked","name":"Bookmarked App","version":"1","entry":"index.html","file_handlers":[{"id":"md","actions":["edit"],"extensions":[".md"]}]}"#;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.bookmarked/manifest.json").unwrap(),
                manifest_bytes,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.bookmarked/index.html").unwrap(),
                b"<h1>Bookmark V1</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/note.md").unwrap(), b"md content")
            .await
            .unwrap();

        let space_backend = SpaceBackend::new(rt.clone(), space);
        let app_root = VfsPath::parse("/apps/u.test.bookmarked").unwrap();
        let source_hash = hex::encode(
            compute_app_tree_hash(&space_backend, &app_root)
                .await
                .unwrap(),
        );
        let source_meta_fingerprint = verify_and_fingerprint_vfs_package(&space_backend, &app_root)
            .await
            .unwrap();
        assert!(source_meta_fingerprint.is_some());
        let parsed_manifest = crate::manifest::AppManifest::parse_validated(
            manifest_bytes,
            "u.test.bookmarked",
            false,
        )
        .unwrap();

        let space_hex = hex::encode(space.as_bytes());
        upsert_personal_package_bookmark(
            &rt,
            personal,
            PersonalPackageBookmark {
                app_id: "u.test.bookmarked".to_owned(),
                source_space_hex: space_hex.clone(),
                source_path: "/space/apps/u.test.bookmarked".to_owned(),
                availability: PackageAvailabilityScope::SpaceScoped,
                enabled_spaces: vec![],
                installed_hash_hex: source_hash.clone(),
                installed_at_ms: 500,
                updated_at_ms: 500,
                removed: false,
                approved_mounts: vec![],
                space_approved_mounts: BTreeMap::new(),
                approved_capabilities: vec![],
                manifest: parsed_manifest,
                source_meta_fingerprint,
            },
        )
        .await
        .unwrap();

        pm.sync_personal_state().await.unwrap();

        // Sidebar/open-with associations are immediately available while /local/apps/pkg stays unmaterialized.
        let installed = pm.list_installed_packages(space).await.unwrap();
        assert!(installed.iter().any(|p| p.app_id == "u.test.bookmarked"));
        let open_res = pm
            .resolve_open(files.pid, "/space/note.md", "edit", false)
            .await
            .unwrap();
        assert!(
            open_res
                .candidates
                .iter()
                .any(|c| c.app_id == "u.test.bookmarked")
        );
        let pkg_index_local = VfsPath::parse(&format!(
            "/apps/pkg/{space_hex}/u.test.bookmarked/index.html"
        ))
        .unwrap();
        assert_eq!(
            pm.local_fs.stat(&pkg_index_local).await.err(),
            Some(VfsError::NotFound),
            "reconcile_personal_packages must not eagerly materialize /local/apps/pkg"
        );

        // Tampered source before first launch fails closed on BLAKE3 hash pin mismatch.
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.bookmarked/index.html").unwrap(),
                b"<h1>TAMPERED</h1>",
            )
            .await
            .unwrap();
        assert_eq!(
            pm.spawn_app(desk.pid, "u.test.bookmarked").await.err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            pm.local_fs.stat(&pkg_index_local).await.err(),
            Some(VfsError::NotFound)
        );

        // Restoring authentic source allows lazy materialization on first spawn.
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.bookmarked/index.html").unwrap(),
                b"<h1>Bookmark V1</h1>",
            )
            .await
            .unwrap();
        let launched = pm.spawn_app(desk.pid, "u.test.bookmarked").await.unwrap();
        assert_eq!(launched.entry_html, "<h1>Bookmark V1</h1>");
        assert!(pm.local_fs.stat(&pkg_index_local).await.is_ok());

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn personal_bookmark_version_skew_preserves_materialized_v1_until_source_syncs() {
        use crate::manifest::compute_app_tree_hash;
        use crate::personal::{PersonalPackageBookmark, upsert_personal_package_bookmark};

        let (_dir, rt, space) = spawn_rt("bookmark-skew").await;
        let user = rt.status().unwrap().subject.unwrap().user;
        let personal = SpaceId::personal(user);
        let mut entropy = OsEntropy::open().unwrap();
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            personal,
            EntryName::new("Personal").unwrap(),
        )
        .unwrap();

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.skew").unwrap())
            .await
            .unwrap();
        let manifest_bytes = br#"{"schema_version":1,"id":"u.test.skew","name":"Skew App","version":"1","entry":"index.html"}"#;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.skew/manifest.json").unwrap(),
                manifest_bytes,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.skew/index.html").unwrap(),
                b"<h1>Skew V1</h1>",
            )
            .await
            .unwrap();

        // Install and materialize v1 locally.
        pm.install_or_update_package(
            space,
            None,
            "u.test.skew",
            vec![],
            vec![],
            PackageAvailabilityScope::SpaceScoped,
            100,
        )
        .await
        .unwrap();
        let v1_proc = pm.spawn_app(desk.pid, "u.test.skew").await.unwrap();
        assert_eq!(v1_proc.entry_html, "<h1>Skew V1</h1>");

        // Precompute expected v2 hash without updating src_space yet.
        let mem = space_vfs::MemoryBackend::new();
        mem.mkdir(&VfsPath::parse("/u.test.skew").unwrap())
            .await
            .unwrap();
        mem.write(
            &VfsPath::parse("/u.test.skew/manifest.json").unwrap(),
            manifest_bytes,
        )
        .await
        .unwrap();
        mem.write(
            &VfsPath::parse("/u.test.skew/index.html").unwrap(),
            b"<h1>Skew V2</h1>",
        )
        .await
        .unwrap();
        let hash_v2 = hex::encode(
            compute_app_tree_hash(&mem, &VfsPath::parse("/u.test.skew").unwrap())
                .await
                .unwrap(),
        );
        let parsed_manifest =
            crate::manifest::AppManifest::parse_validated(manifest_bytes, "u.test.skew", false)
                .unwrap();
        let space_hex = hex::encode(space.as_bytes());

        // Receive v2 bookmark while src_space is still at v1: preserve materialized v1 & keep watermark unsettled.
        upsert_personal_package_bookmark(
            &rt,
            personal,
            PersonalPackageBookmark {
                app_id: "u.test.skew".to_owned(),
                source_space_hex: space_hex.clone(),
                source_path: "/space/apps/u.test.skew".to_owned(),
                availability: PackageAvailabilityScope::SpaceScoped,
                enabled_spaces: vec![],
                installed_hash_hex: hash_v2,
                installed_at_ms: 200,
                updated_at_ms: 200,
                removed: false,
                approved_mounts: vec![],
                space_approved_mounts: BTreeMap::new(),
                approved_capabilities: vec![],
                manifest: parsed_manifest,
                source_meta_fingerprint: None,
            },
        )
        .await
        .unwrap();

        pm.sync_personal_state().await.unwrap();
        let still_v1 = pm.spawn_app(desk.pid, "u.test.skew").await.unwrap();
        assert_eq!(still_v1.entry_html, "<h1>Skew V1</h1>");

        // Once src_space receives v2 (without touching bookmarks.json), watermark must not block reconcile.
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.skew/index.html").unwrap(),
                b"<h1>Skew V2</h1>",
            )
            .await
            .unwrap();
        pm.sync_personal_state().await.unwrap();
        let pkg_index_local =
            VfsPath::parse(&format!("/apps/pkg/{space_hex}/u.test.skew/index.html")).unwrap();
        assert_eq!(
            pm.local_fs.stat(&pkg_index_local).await.err(),
            Some(VfsError::NotFound),
            "reconcile must drop old v1 tree and mark v2 unmaterialized until launch"
        );
        let v2_proc = pm.spawn_app(desk.pid, "u.test.skew").await.unwrap();
        assert_eq!(v2_proc.entry_html, "<h1>Skew V2</h1>");
        assert!(pm.local_fs.stat(&pkg_index_local).await.is_ok());

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn personal_bookmark_stale_source_does_not_register_unlaunchable_open_handler() {
        use crate::manifest::compute_app_tree_hash;
        use crate::package::verify_and_fingerprint_vfs_package;
        use crate::personal::{PersonalPackageBookmark, upsert_personal_package_bookmark};

        let (_dir, rt, space) = spawn_rt("bookmark-stale").await;
        let user = rt.status().unwrap().subject.unwrap().user;
        let personal = SpaceId::personal(user);
        let mut entropy = OsEntropy::open().unwrap();
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            personal,
            EntryName::new("Personal").unwrap(),
        )
        .unwrap();

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.stale").unwrap())
            .await
            .unwrap();
        let manifest_bytes = br#"{"schema_version":1,"id":"u.test.stale","name":"Stale App","version":"1","entry":"index.html","file_handlers":[{"id":"md","actions":["edit"],"extensions":[".md"]}]}"#;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.stale/manifest.json").unwrap(),
                manifest_bytes,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.stale/index.html").unwrap(),
                b"<h1>Stale V1</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/doc.md").unwrap(), b"md content")
            .await
            .unwrap();

        let space_backend = SpaceBackend::new(rt.clone(), space);
        let app_root = VfsPath::parse("/apps/u.test.stale").unwrap();
        let hash_v1 = hex::encode(
            compute_app_tree_hash(&space_backend, &app_root)
                .await
                .unwrap(),
        );
        let fp_v1 = verify_and_fingerprint_vfs_package(&space_backend, &app_root)
            .await
            .unwrap();
        assert!(fp_v1.is_some());

        // Advance src_space to v2 before the device reconciles the old v1 bookmark.
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.stale/index.html").unwrap(),
                b"<h1>Current V2</h1>",
            )
            .await
            .unwrap();

        let parsed_manifest =
            crate::manifest::AppManifest::parse_validated(manifest_bytes, "u.test.stale", false)
                .unwrap();
        upsert_personal_package_bookmark(
            &rt,
            personal,
            PersonalPackageBookmark {
                app_id: "u.test.stale".to_owned(),
                source_space_hex: hex::encode(space.as_bytes()),
                source_path: "/space/apps/u.test.stale".to_owned(),
                availability: PackageAvailabilityScope::SpaceScoped,
                enabled_spaces: vec![],
                installed_hash_hex: hash_v1,
                installed_at_ms: 500,
                updated_at_ms: 500,
                removed: false,
                approved_mounts: vec![],
                space_approved_mounts: BTreeMap::new(),
                approved_capabilities: vec![],
                manifest: parsed_manifest,
                source_meta_fingerprint: fp_v1,
            },
        )
        .await
        .unwrap();

        pm.sync_personal_state().await.unwrap();

        let installed = pm.list_installed_packages(space).await.unwrap();
        assert!(!installed.iter().any(|p| p.app_id == "u.test.stale"));
        let open_res = pm
            .resolve_open(files.pid, "/space/doc.md", "edit", false)
            .await
            .unwrap();
        assert!(
            !open_res
                .candidates
                .iter()
                .any(|c| c.app_id == "u.test.stale")
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn personal_bookmark_lazy_reconcile_preserves_icon_before_materialization() {
        use crate::manifest::compute_app_tree_hash;
        use crate::package::verify_and_fingerprint_vfs_package;
        use crate::personal::{PersonalPackageBookmark, upsert_personal_package_bookmark};

        let (_dir, rt, space) = spawn_rt("bookmark-icon").await;
        let user = rt.status().unwrap().subject.unwrap().user;
        let personal = SpaceId::personal(user);
        let mut entropy = OsEntropy::open().unwrap();
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            personal,
            EntryName::new("Personal").unwrap(),
        )
        .unwrap();

        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();

        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.icon").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/u.test.icon/assets").unwrap())
            .await
            .unwrap();
        let manifest_bytes = br#"{"schema_version":1,"id":"u.test.icon","name":"Icon App","version":"1","entry":"index.html","icon":"assets/icon.svg","file_handlers":[{"id":"md","actions":["edit"],"extensions":[".md"]}]}"#;
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.icon/manifest.json").unwrap(),
                manifest_bytes,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.icon/assets/icon.svg").unwrap(),
                br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"/>"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/u.test.icon/index.html").unwrap(),
                b"<h1>Icon App</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(&VfsPath::parse("/space/note.md").unwrap(), b"md content")
            .await
            .unwrap();

        let space_backend = SpaceBackend::new(rt.clone(), space);
        let app_root = VfsPath::parse("/apps/u.test.icon").unwrap();
        let source_hash = hex::encode(
            compute_app_tree_hash(&space_backend, &app_root)
                .await
                .unwrap(),
        );
        let fp = verify_and_fingerprint_vfs_package(&space_backend, &app_root)
            .await
            .unwrap();
        let parsed_manifest =
            crate::manifest::AppManifest::parse_validated(manifest_bytes, "u.test.icon", false)
                .unwrap();
        let space_hex = hex::encode(space.as_bytes());

        upsert_personal_package_bookmark(
            &rt,
            personal,
            PersonalPackageBookmark {
                app_id: "u.test.icon".to_owned(),
                source_space_hex: space_hex.clone(),
                source_path: "/space/apps/u.test.icon".to_owned(),
                availability: PackageAvailabilityScope::SpaceScoped,
                enabled_spaces: vec![],
                installed_hash_hex: source_hash,
                installed_at_ms: 500,
                updated_at_ms: 500,
                removed: false,
                approved_mounts: vec![],
                space_approved_mounts: BTreeMap::new(),
                approved_capabilities: vec![],
                manifest: parsed_manifest,
                source_meta_fingerprint: fp,
            },
        )
        .await
        .unwrap();

        pm.sync_personal_state().await.unwrap();

        let pkg_index_local =
            VfsPath::parse(&format!("/apps/pkg/{space_hex}/u.test.icon/index.html")).unwrap();
        assert_eq!(
            pm.local_fs.stat(&pkg_index_local).await.err(),
            Some(VfsError::NotFound)
        );

        let installed = pm.list_installed_packages(space).await.unwrap();
        let pkg = installed
            .iter()
            .find(|p| p.app_id == "u.test.icon")
            .unwrap();
        assert!(
            pkg.icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );

        let open_res = pm
            .resolve_open(files.pid, "/space/note.md", "edit", false)
            .await
            .unwrap();
        let cand = open_res
            .candidates
            .iter()
            .find(|c| c.app_id == "u.test.icon")
            .unwrap();
        assert!(
            cand.icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,"))
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standalone_agent_plan9_namespace_cross_space_mounts_and_shell_fork() {
        use crate::manifest::PKG_AGENT;

        let (_dir, rt, space_a) = spawn_rt("standalone-agent-plan9").await;
        let user = rt.status().unwrap().subject.unwrap().user;
        let personal_id = SpaceId::personal(user);
        rt.create_space(
            OperationId::for_personal_space(user),
            personal_id,
            EntryName::new("Personal").unwrap(),
        )
        .unwrap();
        let mut entropy = OsEntropy::open().unwrap();
        let space_b = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_b,
            EntryName::new("Beta Space").unwrap(),
        )
        .unwrap();

        let assets: Vec<(&str, &[u8])> = vec![
            ("/sdk/noosalt.js", b"globalThis.noosalt={};"),
            ("/sdk/ui.css", b":root{}"),
            (
                "/apps/com.noosalt.desktop/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.desktop","name":"Desktop","version":"1","units":[{"id":"main","kind":"surface","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","provides":["com.noosalt.surface.desktop@1"],"capabilities":["com.noosalt.wm@1","com.noosalt.pkg@1:read","com.noosalt.intent@1:open","com.noosalt.bindings@1"]}]}"#,
            ),
            ("/apps/com.noosalt.desktop/index.html", b"<h1>Desktop</h1>"),
            (
                "/apps/com.noosalt.files/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.files","name":"Files","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.intent@1:open"],"requested_mounts":[{"mount_point":"/space","space_subpath":"/","writable":true}]}"#,
            ),
            ("/apps/com.noosalt.files/index.html", b"<h1>Files</h1>"),
            (
                "/apps/com.noosalt.agent/manifest.json",
                br#"{"schema_version":1,"id":"com.noosalt.agent","name":"Agent","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["com.noosalt.net@1:http","com.noosalt.home@1:agent","com.noosalt.shell@1"],"requested_mounts":[]}"#,
            ),
            ("/apps/com.noosalt.agent/index.html", b"<h1>Agent</h1>"),
        ];
        let sys = Arc::new(StaticTreeBackend::from_assets(&assets).unwrap());
        let pm = ProcessManager::new(rt.clone(), sys);

        // Seed files in Space A and Space B.
        let sb_a = SpaceBackend::new(rt.clone(), space_a);
        sb_a.write(&VfsPath::parse("/alpha.txt").unwrap(), b"hello alpha")
            .await
            .unwrap();
        let sb_b = SpaceBackend::new(rt.clone(), space_b);
        sb_b.write(&VfsPath::parse("/beta.txt").unwrap(), b"hello beta")
            .await
            .unwrap();

        // Spawn standalone Agent process (no Space, zero collaborative mounts).
        let agent = pm.spawn_standalone_app(PKG_AGENT).await.unwrap();
        let agent_proc = pm.process(agent.pid).unwrap();
        assert_eq!(agent_proc.space, None);
        assert!(agent_proc.require_space().is_err());
        assert!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/space/alpha.txt").unwrap())
                .await
                .is_err()
        );

        // /var works via space-independent LocalFsBackend::for_app_local, and /home mounts Personal Space /agent.
        agent_proc
            .namespace
            .write(&VfsPath::parse("/var/draft.txt").unwrap(), b"local-draft")
            .await
            .unwrap();
        assert_eq!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/var/draft.txt").unwrap())
                .await
                .unwrap(),
            b"local-draft"
        );
        agent_proc
            .namespace
            .write(
                &VfsPath::parse("/home/sessions/s1.jsonl").unwrap(),
                b"{\"type\":\"session\"}\n",
            )
            .await
            .unwrap();
        assert_eq!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/home/sessions/s1.jsonl").unwrap())
                .await
                .unwrap(),
            b"{\"type\":\"session\"}\n"
        );

        // Personal Space root MUST NOT be mountable via grant_space_mount (jails /etc/noosalt/llm/providers.json).
        let personal = ready_personal_space(&rt).await.unwrap().unwrap();
        assert_eq!(
            pm.grant_space_mount(agent.pid, personal, "/ctx/personal", "/", false)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );

        // Mount Space A (RW) and Space B (RO) into the standalone Agent namespace simultaneously.
        let mounts = pm
            .grant_space_mount(agent.pid, space_a, "/ctx/alpha", "/", true)
            .await
            .unwrap();
        assert!(
            mounts
                .iter()
                .any(|m| m.mount_point.as_str() == "/ctx/alpha" && m.writable)
        );
        let mounts = pm
            .grant_space_mount(agent.pid, space_b, "/ctx/beta", "/", false)
            .await
            .unwrap();
        assert!(
            mounts
                .iter()
                .any(|m| m.mount_point.as_str() == "/ctx/beta" && !m.writable)
        );

        assert_eq!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/ctx/alpha/alpha.txt").unwrap())
                .await
                .unwrap(),
            b"hello alpha"
        );
        agent_proc
            .namespace
            .write(
                &VfsPath::parse("/ctx/alpha/alpha.txt").unwrap(),
                b"updated alpha",
            )
            .await
            .unwrap();
        assert_eq!(
            sb_a.read(&VfsPath::parse("/alpha.txt").unwrap())
                .await
                .unwrap(),
            b"updated alpha"
        );
        assert_eq!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/ctx/beta/beta.txt").unwrap())
                .await
                .unwrap(),
            b"hello beta"
        );
        assert_eq!(
            agent_proc
                .namespace
                .write(&VfsPath::parse("/ctx/beta/beta.txt").unwrap(), b"blocked")
                .await
                .err(),
            Some(VfsError::ReadOnly)
        );

        // Versioned reads & merge_write work transparently through Namespace on mounted paths.
        let tips = agent_proc
            .read_tips(&VfsPath::parse("/ctx/alpha/alpha.txt").unwrap())
            .await
            .unwrap();
        assert_eq!(tips.len(), 1);
        let tip_bytes = agent_proc
            .read_version(
                &VfsPath::parse("/ctx/alpha/alpha.txt").unwrap(),
                &tips[0].version_hex,
            )
            .await
            .unwrap();
        assert_eq!(tip_bytes, b"updated alpha");

        // Plan 9 rfork for shell: hides /var and /home while preserving /ctx/*.
        let shell_ns = agent_proc.fork_shell_namespace().unwrap();
        assert_eq!(
            shell_ns
                .read(&VfsPath::parse("/ctx/alpha/alpha.txt").unwrap())
                .await
                .unwrap(),
            b"updated alpha"
        );
        assert_eq!(
            shell_ns
                .read(&VfsPath::parse("/var/draft.txt").unwrap())
                .await
                .err(),
            Some(VfsError::NotFound)
        );
        assert_eq!(
            shell_ns
                .read(&VfsPath::parse("/home/sessions/s1.jsonl").unwrap())
                .await
                .err(),
            Some(VfsError::NotFound)
        );

        // Revoking /ctx/beta immediately removes visibility from BOTH main namespace and live shell_ns.
        pm.revoke_process_mount(agent.pid, "/ctx/beta").unwrap();
        assert_eq!(
            agent_proc
                .namespace
                .read(&VfsPath::parse("/ctx/beta/beta.txt").unwrap())
                .await
                .err(),
            Some(VfsError::NotFound)
        );
        assert_eq!(
            shell_ns
                .read(&VfsPath::parse("/ctx/beta/beta.txt").unwrap())
                .await
                .err(),
            Some(VfsError::NotFound)
        );

        // Newly granted mount becomes immediately visible through already-held shell_ns.
        pm.grant_space_mount(agent.pid, space_b, "/ctx/gamma", "/", false)
            .await
            .unwrap();
        assert_eq!(
            shell_ns
                .read(&VfsPath::parse("/ctx/gamma/beta.txt").unwrap())
                .await
                .unwrap(),
            b"hello beta"
        );

        // Space-scoped app still cannot mount another Space via grant_space_mount.
        let desk = pm
            .spawn_desktop(space_a, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        assert_eq!(
            pm.grant_space_mount(files.pid, space_b, "/ctx/beta", "/", false)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_topic_triggers_and_spawn_service_unit_enforces_least_privilege() {
        let (_dir, rt, space) = spawn_rt("service-unit-triggers").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());
        let desk = pm
            .spawn_desktop(space, TargetKind::SpaceGraphical)
            .await
            .unwrap();
        let files = pm.spawn_app(desk.pid, PKG_FILES).await.unwrap();
        let files_proc = pm.process(files.pid).unwrap();
        files_proc
            .namespace
            .mkdir_with_policy(
                &VfsPath::parse("/space/apps").unwrap(),
                space_vfs::VfsWritePolicy::ManagersOnly,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/com.example.jobs").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.jobs/manifest.json").unwrap(),
                br#"{
                    "schema_version": 1,
                    "id": "com.example.jobs",
                    "name": "Jobs",
                    "version": "1.0.0",
                    "units": [
                        {
                            "id": "main",
                            "kind": "surface",
                            "entry": "index.html",
                            "capabilities": ["com.noosalt.event-bus@1", "com.noosalt.pkg@1:read"]
                        },
                        {
                            "id": "order_worker",
                            "kind": "service",
                            "entry": "worker.js",
                            "activation": "on_demand",
                            "capabilities": ["com.noosalt.event-bus@1", "com.noosalt.service@1:background"],
                            "triggers": [
                                { "kind": "topic", "topic": "orders.*" }
                            ]
                        }
                    ]
                }"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.jobs/index.html").unwrap(),
                b"<h1>Jobs</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.jobs/worker.js").unwrap(),
                b"export async function start() {}",
            )
            .await
            .unwrap();

        // Install WITHOUT CAP_SERVICE_BACKGROUND approved -> topic trigger resolves, spawn must deny.
        pm.install_or_update_package(
            space,
            None,
            "com.example.jobs",
            vec![],
            vec![CAP_EVENT_BUS.to_owned(), CAP_PKG_READ.to_owned()],
            PackageAvailabilityScope::SpaceScoped,
            100,
        )
        .await
        .unwrap();

        let matched = pm
            .resolve_matching_topic_triggers(space, "orders.created")
            .await
            .unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].unit_id, "order_worker");
        assert!(
            pm.resolve_matching_topic_triggers(space, "billing.paid")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            pm.spawn_service_unit(space, None, "com.example.jobs", "order_worker")
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );

        // Approve CAP_SERVICE_BACKGROUND -> ensure_service_unit_running spawns once & narrows caps.
        pm.install_or_update_package(
            space,
            None,
            "com.example.jobs",
            vec![],
            vec![
                CAP_EVENT_BUS.to_owned(),
                CAP_PKG_READ.to_owned(),
                CAP_SERVICE_BACKGROUND.to_owned(),
            ],
            PackageAvailabilityScope::SpaceScoped,
            101,
        )
        .await
        .unwrap();

        let (svc_pid, spawned_first) = pm
            .ensure_service_unit_running(space, None, "com.example.jobs", "order_worker")
            .await
            .unwrap();
        assert!(spawned_first);
        let (svc_pid_2, spawned_second) = pm
            .ensure_service_unit_running(space, None, "com.example.jobs", "order_worker")
            .await
            .unwrap();
        assert!(!spawned_second);
        assert_eq!(svc_pid, svc_pid_2);

        let svc_proc = pm.process(svc_pid).unwrap();
        assert_eq!(svc_proc.kind, ProcessKind::Service);
        assert_eq!(svc_proc.unit_id.as_deref(), Some("order_worker"));
        assert!(svc_proc.has_capability(CAP_EVENT_BUS));
        assert!(svc_proc.has_capability(CAP_SERVICE_BACKGROUND));
        // Unit capability intersection must NOT inherit CAP_PKG_READ from UI unit!
        assert!(!svc_proc.has_capability(CAP_PKG_READ));

        // A service unit with empty capabilities & empty requested_mounts must receive
        // ONLY CAP_SERVICE_BACKGROUND and ZERO Space mounts (fail-closed least privilege),
        // while a unit requesting a narrower descendant subpath receives that narrowed mount
        // with intersected writability and disjoint subpaths are dropped.
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/docs").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/docs/reports").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/docs/reports/q1.txt").unwrap(),
                b"q1-report",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/other").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .mkdir(&VfsPath::parse("/space/apps/com.example.minimal-svc").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.minimal-svc/manifest.json").unwrap(),
                br#"{
                    "schema_version": 1,
                    "id": "com.example.minimal-svc",
                    "name": "Minimal Service",
                    "version": "1",
                    "units": [
                        {
                            "id": "main",
                            "kind": "surface",
                            "entry": "index.html",
                            "capabilities": ["com.noosalt.pkg@1:read", "com.noosalt.service@1:background"],
                            "requested_mounts": [{"mount_point": "/docs", "space_subpath": "/docs", "writable": true}]
                        },
                        {
                            "id": "bare_worker",
                            "kind": "service",
                            "entry": "worker.js",
                            "activation": "on_demand",
                            "capabilities": [],
                            "requested_mounts": []
                        },
                        {
                            "id": "reports_worker",
                            "kind": "service",
                            "entry": "worker.js",
                            "activation": "on_demand",
                            "capabilities": [],
                            "triggers": [
                                {"kind": "vfs_change", "mount": "/reports"}
                            ],
                            "requested_mounts": [
                                {"mount_point": "/reports", "space_subpath": "/docs/reports", "writable": false},
                                {"mount_point": "/other", "space_subpath": "/other", "writable": true}
                            ]
                        }
                    ]
                }"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.minimal-svc/index.html").unwrap(),
                b"<h1>UI</h1>",
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/com.example.minimal-svc/worker.js").unwrap(),
                b"export {}",
            )
            .await
            .unwrap();
        pm.install_or_update_package(
            space,
            None,
            "com.example.minimal-svc",
            vec![ApprovedMount {
                mount_point: "/docs".to_owned(),
                space_subpath: "/docs".to_owned(),
                writable: true,
            }],
            vec![CAP_PKG_READ.to_owned(), CAP_SERVICE_BACKGROUND.to_owned()],
            PackageAvailabilityScope::SpaceScoped,
            102,
        )
        .await
        .unwrap();
        let (bare_pid, bare_spawned) = pm
            .ensure_service_unit_running(space, None, "com.example.minimal-svc", "bare_worker")
            .await
            .unwrap();
        assert!(bare_spawned);
        let bare_proc = pm.process(bare_pid).unwrap();
        assert!(bare_proc.has_capability(CAP_SERVICE_BACKGROUND));
        assert!(!bare_proc.has_capability(CAP_PKG_READ));
        assert!(
            bare_proc
                .namespace
                .stat(&VfsPath::parse("/docs").unwrap())
                .await
                .is_err()
        );

        let (reports_pid, reports_spawned) = pm
            .ensure_service_unit_running(space, None, "com.example.minimal-svc", "reports_worker")
            .await
            .unwrap();
        assert!(reports_spawned);
        let reports_proc = pm.process(reports_pid).unwrap();
        assert_eq!(
            reports_proc
                .namespace
                .read(&VfsPath::parse("/reports/q1.txt").unwrap())
                .await
                .unwrap(),
            b"q1-report"
        );
        assert_eq!(
            reports_proc
                .namespace
                .write(&VfsPath::parse("/reports/q1.txt").unwrap(), b"denied")
                .await
                .unwrap_err(),
            VfsError::ReadOnly
        );
        assert_eq!(
            reports_proc
                .namespace
                .stat(&VfsPath::parse("/other").unwrap())
                .await
                .unwrap_err(),
            VfsError::NotFound
        );

        // VFS triggers MUST resolve against the effective narrowed unit mount (/reports -> /docs/reports),
        // matching files inside /docs/reports while ignoring sibling paths in /docs and disjoint /other.
        let hit_reports = pm
            .resolve_matching_vfs_triggers(space, Some("/docs/reports/q1.txt"))
            .await
            .unwrap();
        assert_eq!(hit_reports.len(), 1);
        assert_eq!(hit_reports[0].unit_id, "reports_worker");
        assert!(
            pm.resolve_matching_vfs_triggers(space, Some("/docs/other.txt"))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            pm.resolve_matching_vfs_triggers(space, Some("/other/secret.txt"))
                .await
                .unwrap()
                .is_empty()
        );

        rt.shutdown().await;
    }
}
