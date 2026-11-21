use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crdt_doc::{CrdtDoc, DocEdit};
use peer_runtime::RuntimeHandle;
use protocol_types::{FileVersionId, ResourceRef, SpaceId};
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{
    DevBackend, HandleId, MountInfo, Namespace, ReadOnlyBackend, ScopedFuture, SingleFileBackend,
    StaticTreeBackend, SubtreeBackend, VfsBackend, VfsError, VfsFileTip, VfsFileVersion,
    VfsNodeKind, VfsPath, VfsReadChunk,
};
use space_vfs_adapters::{
    LocalFsBackend, OpenedCrdtDoc, SpaceBackend, SpaceResourceBackend, map_runtime_err,
};
use tokio::sync::Mutex;

use crate::bindings::{
    BindingEntry, BindingMatchKind, BindingScope, clear_binding, list_bindings,
    normalize_binding_key, purge_global_bindings_for_package, purge_package_bindings_in_space,
    resolve_contract_binding, set_binding,
};
use crate::content_type::sniff_content_type;
use crate::manifest::{
    ApprovedMount, CAP_BINDINGS_MANAGE, CAP_INTENT_OPEN, CAP_INTENT_SAVE_AS, CAP_MEMBERS_MANAGE,
    CAP_MEMBERS_READ, CAP_PKG_MANAGE, CAP_PKG_READ, CAP_SHELL_EXEC, CAP_WM,
    CONTRACT_SURFACE_DESKTOP, LaunchMode, PKG_DESKTOP, collect_tree_entries, guess_bundle_mime,
    load_safe_icon_data_url, validate_app_mount_point, validate_package_id,
};
use crate::open::{OpenDecisionKind, OpenResolution, OpenResolveRequest, resolve_open_candidates};
use crate::package::{
    PackageSummary, ResolvedRunnablePackage, inspect_catalog_package, install_or_update_package,
    is_package_installed_in_any_space, list_catalog_packages, list_installed_packages,
    resolve_runnable_package, uninstall_package,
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

struct BoundOpenFile<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    file_vfs_path: VfsPath,
    source_space_path: Option<VfsPath>,
    source_resource: Option<Arc<SpaceResourceBackend<R, O>>>,
    target_info: OpenTargetInfo,
}

type ExistingOpenHandle<R, O> = (Arc<AppProcess<R, O>>, OpenTargetInfo);

struct BindSingleFileParams<'a, R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    backend: Arc<dyn VfsBackend>,
    backend_path: VfsPath,
    source_space_path: Option<VfsPath>,
    source_resource: Option<Arc<SpaceResourceBackend<R, O>>>,
    display_path: String,
    file_name: &'a str,
    mime: String,
    action: &'a str,
    writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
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

enum ResolvedOpenHandle<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    Space(Arc<SpaceResourceBackend<R, O>>),
    NonSpace,
    NotOpenHandle,
}

pub struct AppProcess<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub space: SpaceId,
    pub app_id: String,
    pub name: String,
    pub built_in: bool,
    pub safe_mode: bool,
    pub namespace: Arc<Namespace>,
    pub space_backend: Arc<SpaceBackend<R, O>>,
    space_mounts: RwLock<Vec<ApprovedMount>>,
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
                    Some(res) => ResolvedOpenHandle::Space(Arc::clone(res)),
                    None => ResolvedOpenHandle::NonSpace,
                });
            }
        }
        Ok(ResolvedOpenHandle::NotOpenHandle)
    }

    fn resolve_open_handle_space_path(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<Option<VfsPath>, VfsError> {
        let handles = self
            .open_handles
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        for h in handles.iter() {
            if &h.file_vfs_path == vfs_path {
                if require_writable && !h.target_info.writable {
                    return Err(VfsError::ReadOnly);
                }
                return Ok(Some(h.source_space_path.clone().ok_or(VfsError::NotFound)?));
            }
        }
        Ok(None)
    }

    /// Map a `/space/...` or `/open/<handle>/<name>` VFS path onto the
    /// underlying Space path according to the process's granted capabilities.
    pub fn resolve_space_path(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<VfsPath, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        if let Some(space_path) = self.resolve_open_handle_space_path(vfs_path, require_writable)? {
            return Ok(space_path);
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        let mut best: Option<(usize, &ApprovedMount, VfsPath)> = None;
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
        if rel.is_root() {
            Ok(sub)
        } else {
            sub.join(rel.as_str().trim_start_matches('/'))
        }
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
                    && (h.source_space_path.is_some() || h.source_resource.is_some())
                {
                    return Ok(ResolvedCallerSource::Space {
                        space_path: h.source_space_path.clone().unwrap_or_else(VfsPath::root),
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
        let mut best: Option<(usize, &ApprovedMount, VfsPath)> = None;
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
                "/space".to_owned()
            } else {
                format!("/space{}", space_path.as_str())
            };
            return Ok(ResolvedCallerSource::Space {
                space_path,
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

    pub async fn file_history(&self, vfs_path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        match self.resolve_open_handle(vfs_path, false)? {
            ResolvedOpenHandle::Space(res) => return res.file_history().await,
            ResolvedOpenHandle::NonSpace => return Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => {}
        }
        let space_path = self.resolve_space_path(vfs_path, false)?;
        self.space_backend.file_history(&space_path).await
    }

    pub async fn read_tips(&self, vfs_path: &VfsPath) -> Result<Vec<VfsFileTip>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        match self.resolve_open_handle(vfs_path, false)? {
            ResolvedOpenHandle::Space(res) => return res.read_tips().await,
            ResolvedOpenHandle::NonSpace => return Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => {}
        }
        let space_path = self.resolve_space_path(vfs_path, false)?;
        self.space_backend.read_tips(&space_path).await
    }

    pub async fn merge_write(
        &self,
        vfs_path: &VfsPath,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        match self.resolve_open_handle(vfs_path, true)? {
            ResolvedOpenHandle::Space(res) => {
                return res.merge_write(parent_version_hexes, data).await;
            }
            ResolvedOpenHandle::NonSpace => return Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => {}
        }
        let space_path = self.resolve_space_path(vfs_path, true)?;
        self.space_backend
            .merge_write(&space_path, parent_version_hexes, data)
            .await
    }

    pub async fn open_crdt_doc(&self, vfs_path: &VfsPath) -> Result<OpenedCrdtDoc, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let space_lookup = match self.resolve_open_handle(vfs_path, false)? {
            ResolvedOpenHandle::Space(res) => return res.open_crdt_doc().await,
            ResolvedOpenHandle::NonSpace => Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => self.resolve_space_path(vfs_path, false),
        };
        match space_lookup {
            Ok(space_path) => self.space_backend.open_crdt_doc(&space_path).await,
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
            ResolvedOpenHandle::Space(res) => {
                let (doc, target, tips) = res.apply_crdt_edit(edit).await?;
                return Ok((doc, Some(target), tips));
            }
            ResolvedOpenHandle::NonSpace => Err(VfsError::NotFound),
            ResolvedOpenHandle::NotOpenHandle => self.resolve_space_path(vfs_path, true),
        };
        match space_lookup {
            Ok(space_path) => {
                let (doc, target, tips) = self
                    .space_backend
                    .apply_crdt_edit(&space_path, edit)
                    .await?;
                Ok((doc, Some(target), tips))
            }
            Err(VfsError::NotFound) => {
                let status = self
                    .space_backend
                    .runtime()
                    .status()
                    .map_err(map_runtime_err)?;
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

/// L4.5 OS Process Tree, Package Manager, Local FS Preferences, and Capability
/// Syscall Dispatcher (`sys.open` / `sys.saveAs`).
pub struct ProcessManager<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    sys: Arc<StaticTreeBackend>,
    local_fs: Arc<LocalFsBackend<R, O>>,
    processes: RwLock<BTreeMap<u64, Arc<AppProcess<R, O>>>>,
    next_pid: AtomicU64,
    registry_lock: Mutex<()>,
}

impl<R, O> ProcessManager<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn new(runtime: RuntimeHandle<R, O>, sys: Arc<StaticTreeBackend>) -> Self {
        let local_fs = Arc::new(LocalFsBackend::for_user_local(runtime.clone()));
        Self {
            runtime,
            sys,
            local_fs,
            processes: RwLock::new(BTreeMap::new()),
            next_pid: AtomicU64::new(1),
            registry_lock: Mutex::new(()),
        }
    }

    pub fn sys_backend(&self) -> &Arc<StaticTreeBackend> {
        &self.sys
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
            if p.space == space && !p.namespace.is_invalidated() {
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
        Ok(info.role != Role::Viewer)
    }

    async fn build_and_register_process(
        &self,
        space: SpaceId,
        ppid: Option<u64>,
        kind: ProcessKind,
        pkg: ResolvedRunnablePackage,
        can_write_space: bool,
        safe_mode: bool,
    ) -> Result<(Arc<AppProcess<R, O>>, LaunchedProcess), VfsError> {
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let space_hex = hex::encode(space.as_bytes());
        let space_backend = Arc::new(SpaceBackend::new(self.runtime.clone(), space));
        let var_backend = Arc::new(LocalFsBackend::for_app_var(
            self.runtime.clone(),
            space,
            &pkg.app_id,
        ));
        let dev_backend = Arc::new(DevBackend::new(pid, &space_hex, &pkg.app_id));

        let granted_caps: BTreeSet<String> = pkg.approved_capabilities.iter().cloned().collect();
        let ns = Arc::new(Namespace::new());

        if granted_caps.contains(CAP_WM) || granted_caps.contains(CAP_SHELL_EXEC) {
            ns.bind(VfsPath::parse("/sys")?, self.sys.clone(), false, "sys")?;
        } else {
            let sdk_sub = Arc::new(SubtreeBackend::new(
                self.sys.clone(),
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

        let mut effective_mounts = Vec::with_capacity(pkg.approved_mounts.len());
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
            effective_mounts.push(m);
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
            space,
            app_id: pkg.app_id.clone(),
            name: pkg.manifest.name.clone(),
            built_in: pkg.built_in,
            safe_mode,
            namespace: ns,
            space_backend,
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

    pub async fn spawn_desktop(
        &self,
        space: SpaceId,
        target: TargetKind,
    ) -> Result<LaunchedProcess, VfsError> {
        let can_write = self.space_is_writable(space).await?;
        let rescue_mode = target == TargetKind::SpaceRescue;
        let chosen_id = if rescue_mode {
            PKG_DESKTOP.to_owned()
        } else {
            let bindings = list_bindings(&self.local_fs, space).await?;
            if let Some(binding) = resolve_contract_binding(&bindings, CONTRACT_SURFACE_DESKTOP) {
                match resolve_runnable_package(
                    &self.sys,
                    &self.local_fs,
                    space,
                    &binding.target_package_id,
                    false,
                )
                .await
                {
                    Ok(pkg) if pkg.manifest.provides_contract(CONTRACT_SURFACE_DESKTOP) => {
                        binding.target_package_id.clone()
                    }
                    _ => PKG_DESKTOP.to_owned(),
                }
            } else {
                PKG_DESKTOP.to_owned()
            }
        };
        let resolved =
            resolve_runnable_package(&self.sys, &self.local_fs, space, &chosen_id, rescue_mode)
                .await?;
        let (_, launched) = self
            .build_and_register_process(
                space,
                None,
                ProcessKind::Gui,
                resolved,
                can_write,
                rescue_mode,
            )
            .await?;
        Ok(launched)
    }

    pub async fn spawn_app(
        &self,
        desktop_pid: u64,
        app_id: &str,
    ) -> Result<LaunchedProcess, VfsError> {
        validate_package_id(app_id)?;
        if app_id == PKG_DESKTOP {
            return Err(VfsError::PermissionDenied);
        }
        let desktop = self.ensure_wm(desktop_pid)?;
        let can_write = self.space_is_writable(desktop.space).await?;
        let resolved = resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            desktop.space,
            app_id,
            desktop.safe_mode,
        )
        .await?;
        if resolved
            .manifest
            .provides_contract(CONTRACT_SURFACE_DESKTOP)
        {
            return Err(VfsError::PermissionDenied);
        }
        let (_, launched) = self
            .build_and_register_process(
                desktop.space,
                Some(desktop_pid),
                ProcessKind::Gui,
                resolved,
                can_write,
                desktop.safe_mode,
            )
            .await?;
        Ok(launched)
    }

    pub fn list_processes_for_pid(&self, pid: u64) -> Result<Vec<ProcessSummary>, VfsError> {
        let proc_ref = self.ensure_wm(pid)?;
        self.list_processes(proc_ref.space)
    }

    pub async fn list_installed_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        list_installed_packages(&self.sys, &self.local_fs, space).await
    }

    pub async fn list_installed_packages_for_pid(
        &self,
        pid: u64,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.list_installed_packages(proc_ref.space).await
    }

    pub async fn list_catalog_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        list_catalog_packages(&self.runtime, &self.sys, &self.local_fs, space).await
    }

    pub async fn list_catalog_packages_for_pid(
        &self,
        pid: u64,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.list_catalog_packages(proc_ref.space).await
    }

    pub async fn inspect_catalog_package(
        &self,
        space: SpaceId,
        app_id: &str,
    ) -> Result<PackageSummary, VfsError> {
        inspect_catalog_package(&self.runtime, &self.sys, &self.local_fs, space, app_id).await
    }

    pub async fn inspect_catalog_package_for_pid(
        &self,
        pid: u64,
        app_id: &str,
    ) -> Result<PackageSummary, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        self.inspect_catalog_package(proc_ref.space, app_id).await
    }

    pub async fn install_or_update_package(
        &self,
        space: SpaceId,
        app_id: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let _guard = self.registry_lock.lock().await;
        let summary = install_or_update_package(
            &self.runtime,
            &self.sys,
            &self.local_fs,
            space,
            app_id,
            approved_mounts,
            approved_capabilities,
            installed_at_ms,
        )
        .await?;
        let killed_pids = self.kill_processes_for_app_in_space(space, app_id)?;
        Ok(PackageInstallOutcome {
            summary,
            killed_pids,
        })
    }

    pub async fn install_or_update_package_for_pid(
        &self,
        pid: u64,
        app_id: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        self.install_or_update_package(
            proc_ref.space,
            app_id,
            approved_mounts,
            approved_capabilities,
            installed_at_ms,
        )
        .await
    }

    pub async fn uninstall_package(
        &self,
        space: SpaceId,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let _guard = self.registry_lock.lock().await;
        let removed = uninstall_package(&self.local_fs, space, app_id).await?;
        let mut killed_pids = Vec::new();
        if removed {
            purge_package_bindings_in_space(&self.local_fs, space, app_id).await?;
            if !is_package_installed_in_any_space(&self.local_fs, app_id).await? {
                purge_global_bindings_for_package(&self.local_fs, app_id).await?;
            }
            killed_pids = self.kill_processes_for_app_in_space(space, app_id)?;
        }
        Ok(PackageUninstallOutcome {
            removed,
            killed_pids,
        })
    }

    pub async fn uninstall_package_for_pid(
        &self,
        pid: u64,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        self.uninstall_package(proc_ref.space, app_id).await
    }

    fn kill_processes_for_app_in_space(
        &self,
        space: SpaceId,
        app_id: &str,
    ) -> Result<Vec<u64>, VfsError> {
        let matching: Vec<u64> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| p.space == space && p.app_id == app_id && p.app_id != PKG_DESKTOP)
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
        list_bindings(&self.local_fs, space).await
    }

    pub async fn list_bindings_for_pid(&self, pid: u64) -> Result<Vec<BindingEntry>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_capability(CAP_BINDINGS_MANAGE) || proc_ref.has_capability(CAP_WM)) {
            return Err(VfsError::PermissionDenied);
        }
        list_bindings(&self.local_fs, proc_ref.space).await
    }

    pub async fn set_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_unit_id: Option<String>,
    ) -> Result<(), VfsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        validate_package_id(target_package_id)?;
        let installed = self.list_installed_packages(proc_ref.space).await?;
        let pkg = installed
            .iter()
            .find(|p| p.app_id == target_package_id)
            .ok_or(VfsError::NotFound)?;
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
        let _guard = self.registry_lock.lock().await;
        set_binding(
            &self.local_fs,
            proc_ref.space,
            scope,
            match_kind,
            key,
            target_package_id,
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
        clear_binding(&self.local_fs, space, scope, match_kind, key).await
    }

    pub async fn clear_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), VfsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        self.clear_binding(proc_ref.space, scope, match_kind, key)
            .await
    }

    pub async fn grant_process_mount(
        &self,
        pid: u64,
        mount_point: &str,
        space_subpath: &str,
        writable: bool,
    ) -> Result<Vec<MountInfo>, VfsError> {
        let proc_ref = self.process(pid)?;
        let can_write = self.space_is_writable(proc_ref.space).await?;
        let effective_writable = writable && can_write;
        let mp = validate_app_mount_point(mount_point)?;
        let sub_path = VfsPath::parse(space_subpath)?;
        let backend: Arc<dyn VfsBackend> = if effective_writable {
            Arc::new(SubtreeBackend::new(
                proc_ref.space_backend.clone(),
                sub_path,
            ))
        } else {
            Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
                proc_ref.space_backend.clone(),
                sub_path,
            ))))
        };
        proc_ref.namespace.bind(
            mp,
            backend,
            effective_writable,
            format!("grant:{space_subpath}"),
        )?;

        {
            let mut sm = proc_ref
                .space_mounts
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            sm.retain(|m| m.mount_point != mount_point);
            sm.push(ApprovedMount {
                mount_point: mount_point.to_owned(),
                space_subpath: space_subpath.to_owned(),
                writable: effective_writable,
            });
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
        let space_writable = self.space_is_writable(caller.space).await?;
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
        let installed = self.list_installed_packages(caller.space).await?;
        let bindings = list_bindings(&self.local_fs, caller.space).await?;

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
        let (resolution, _, _, _) = self
            .resolve_open_inner(&caller, raw_path, raw_action, force_chooser)
            .await?;
        Ok(resolution)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_open(
        &self,
        caller_pid: u64,
        desktop_pid: u64,
        raw_path: &str,
        raw_action: &str,
        target_app_id: &str,
        save_binding: Option<(BindingScope, BindingMatchKind)>,
    ) -> Result<CommittedOpen, VfsError> {
        let caller = self.process(caller_pid)?;
        let desktop = self.process(desktop_pid)?;
        if !caller.has_capability(CAP_INTENT_OPEN) || !desktop.has_capability(CAP_WM) {
            return Err(VfsError::PermissionDenied);
        }
        if caller.space != desktop.space {
            return Err(VfsError::PermissionDenied);
        }
        if save_binding.is_some()
            && !(desktop.has_capability(CAP_BINDINGS_MANAGE)
                || caller.has_capability(CAP_BINDINGS_MANAGE))
        {
            return Err(VfsError::PermissionDenied);
        }

        let (resolution, vfs_path, source, can_write) = self
            .resolve_open_inner(&caller, raw_path, raw_action, true)
            .await?;
        if resolution.decision == OpenDecisionKind::NoHandler {
            return Err(VfsError::NotFound);
        }
        if !resolution
            .candidates
            .iter()
            .any(|c| c.app_id == target_app_id)
        {
            return Err(VfsError::PermissionDenied);
        }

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
            let _guard = self.registry_lock.lock().await;
            set_binding(
                &self.local_fs,
                caller.space,
                scope,
                actual_kind,
                &key,
                target_app_id,
                None,
            )
            .await?;
        }

        let file_name = vfs_path.file_name().ok_or(VfsError::InvalidPath)?;

        let resolved_pkg = resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            desktop.space,
            target_app_id,
            desktop.safe_mode,
        )
        .await?;
        if resolved_pkg
            .manifest
            .provides_contract(CONTRACT_SURFACE_DESKTOP)
        {
            return Err(VfsError::PermissionDenied);
        }
        let launch_mode = resolved_pkg.manifest.launch_mode;

        // Reuse existing window if same underlying ResourceRef is already open in target app on this Desktop,
        // or if target app is SingleInstance.
        if let ResolvedCallerSource::Space {
            ref space_path,
            ref source_resource,
            ..
        } = source
        {
            let target_ref = match source_resource {
                Some(res) => Some(res.resource_ref()),
                None => caller
                    .space_backend
                    .resolve_resource_ref(space_path)
                    .await
                    .ok()
                    .map(|(r, _, _)| r),
            };
            if let Some((existing_proc, existing_target)) = self.find_existing_open_file(
                desktop_pid,
                target_app_id,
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
            && let Some(existing_proc) = self.find_running_child(desktop_pid, target_app_id)?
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

        let (target_proc, mut launched) = self
            .build_and_register_process(
                desktop.space,
                Some(desktop_pid),
                ProcessKind::Gui,
                resolved_pkg,
                can_write,
                desktop.safe_mode,
            )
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
        if !self.space_is_writable(caller.space).await? {
            return Err(VfsError::ReadOnly);
        }
        let dir_path = VfsPath::parse(dir_subpath)?;
        let dir_stat = caller.space_backend.stat(&dir_path).await?;
        if dir_stat.kind != VfsNodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        let target_space_path = dir_path.join_segment(file_name)?;
        caller.space_backend.write(&target_space_path, data).await?;
        let (target_ref, node_kind, _) = caller
            .space_backend
            .resolve_resource_ref(&target_space_path)
            .await?;
        let res_backend = Arc::new(SpaceResourceBackend::new(
            caller.space_backend.runtime().clone(),
            target_ref,
            node_kind,
        ));

        let content = sniff_content_type(file_name, data);
        let display_path = format!("/space{}", target_space_path.as_str());
        caller.bind_single_file_handle(BindSingleFileParams {
            backend: res_backend.clone(),
            backend_path: VfsPath::root(),
            source_space_path: Some(target_space_path),
            source_resource: Some(res_backend),
            display_path,
            file_name,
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

    fn find_existing_open_file(
        &self,
        desktop_pid: u64,
        app_id: &str,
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
    ) -> Result<Option<Arc<AppProcess<R, O>>>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for proc_ref in map.values() {
            if proc_ref.ppid == Some(desktop_pid)
                && proc_ref.app_id == app_id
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
            source_resource,
            display_path,
            ..
        } => {
            let res_backend = match source_resource {
                Some(existing) => existing,
                None => {
                    let (target_ref, node_kind, _) = target
                        .space_backend
                        .resolve_resource_ref(&space_path)
                        .await?;
                    Arc::new(SpaceResourceBackend::new(
                        target.space_backend.runtime().clone(),
                        target_ref,
                        node_kind,
                    ))
                }
            };
            target.bind_single_file_handle(BindSingleFileParams {
                backend: res_backend.clone(),
                backend_path: VfsPath::root(),
                source_space_path: Some(space_path),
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::EntropySource;
    use protocol_types::{EntryName, IdentityProfileId, OperationId, ProtocolProfileId};

    use super::*;
    use crate::package::PackageInstallStatus;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xb1; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xb2; 32]);
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScratchDir(PathBuf);
    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "noosalt-apps-test-{}-{tag}-{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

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
        ScratchDir,
        RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
        SpaceId,
    ) {
        let dir = ScratchDir::new(tag);
        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = FileStoreKeyHost::approve_target(dir.0.join("store.key")).unwrap();
        let mut rec_host =
            FileRecoveryMaterialHost::approve_target(dir.0.join("recovery.card")).unwrap();
        let builder = iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let endpoint = TransportEndpoint::bind(builder).await.unwrap();
        let repo = SqliteRepository::discover(dir.0.join("store.sqlite"))
            .unwrap()
            .into_repository();
        let obj_path = dir.0.join("objects");
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(&mut entropy)),
            profile: ID_PROFILE,
        };
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&obj_path, store),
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
        (dir, handle, space)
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
            pm.install_or_update_package_for_pid(files.pid, "u.test.md-custom", vec![], vec![], 1)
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
            .mkdir(&VfsPath::parse("/space/apps").unwrap())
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
            pm.install_or_update_package_for_pid(store.pid, PKG_MEMBERS, vec![], vec![], 999)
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
            .install_or_update_package_for_pid(store.pid, "u.test.md-custom", vec![], vec![], 1000)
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
            .inspect_catalog_package_for_pid(store.pid, "u.test.md-custom")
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
            .uninstall_package_for_pid(store.pid, "u.test.md-custom")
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
            "u.test.custom-desktop",
            vec![],
            vec![
                CAP_WM.to_owned(),
                CAP_PKG_READ.to_owned(),
                CAP_INTENT_OPEN.to_owned(),
            ],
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
        pm.install_or_update_package_for_pid(store.pid, "u.test.tool", vec![], vec![], 2500)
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
            .uninstall_package_for_pid(store.pid, "u.test.custom-desktop")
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

        for d in [
            "/space/apps",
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
            .install_or_update_package(space, "u.test.multi-ed", vec![], vec![], 1234)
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

        for d in [
            "/space/apps",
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
                "u.test.svc-app",
                vec![ApprovedMount {
                    mount_point: "/sys/evil".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: true,
                }],
                vec![],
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
                "u.test.svc-app",
                vec![ApprovedMount {
                    mount_point: "/data".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: false,
                }],
                vec![],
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
            "u.test.weak-desk",
            vec![],
            vec![CAP_WM.to_owned(), CAP_INTENT_OPEN.to_owned()],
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
}
