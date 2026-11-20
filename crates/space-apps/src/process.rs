use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crdt_doc::{CrdtDoc, DocEdit, ReplicaId};
use peer_runtime::{OsEntropy, RuntimeHandle};
use protocol_crypto::EntropySource;
use protocol_types::{FileVersionId, ResourceRef, SpaceId};
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::backends::space::{OpenedCrdtDoc, map_runtime_err};
use space_vfs::{
    DevBackend, LocalFsBackend, MountInfo, Namespace, ReadOnlyBackend, SingleFileBackend,
    SpaceBackend, StaticTreeBackend, SubtreeBackend, VfsBackend, VfsError, VfsFileVersion,
    VfsNodeKind, VfsPath,
};
use tokio::sync::Mutex;

use crate::content_type::sniff_content_type;
use crate::manifest::{
    ApprovedMount, CAP_PKG_MANAGE, CAP_PKG_READ, CAP_PREFS_MANAGE, CAP_PROC_MANAGE, CAP_SHELL_EXEC,
    CAP_SYS_OPEN, CAP_SYS_SAVE_AS, LaunchMode, validate_app_mount_point,
};
use crate::open::{OpenDecisionKind, OpenResolution, OpenResolveRequest, resolve_open_candidates};
use crate::package::{
    PackageSummary, ResolvedRunnablePackage, inspect_catalog_package, install_or_update_package,
    list_catalog_packages, list_installed_packages, resolve_runnable_package, uninstall_package,
};
use crate::prefs::{
    OpenPrefMatchKind, OpenPrefScope, OpenWithPrefEntry, clear_open_with_pref,
    list_open_with_prefs, purge_app_prefs_in_space, purge_global_prefs_if_app, set_open_with_pref,
};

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

#[derive(Clone, Debug)]
struct BoundOpenFile {
    file_vfs_path: VfsPath,
    source_space_path: Option<VfsPath>,
    target_info: OpenTargetInfo,
}

type ExistingOpenHandle<R, O> = (Arc<AppProcess<R, O>>, OpenTargetInfo);

struct BindSingleFileParams<'a> {
    backend: Arc<dyn VfsBackend>,
    backend_path: VfsPath,
    source_space_path: Option<VfsPath>,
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
pub struct LaunchedProcess {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
    pub name: String,
    pub ui_kit: bool,
    pub launch_mode: LaunchMode,
    pub built_in: bool,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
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

enum ResolvedCallerSource {
    Space {
        space_path: VfsPath,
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
    pub namespace: Arc<Namespace>,
    pub space_backend: Arc<SpaceBackend<R, O>>,
    space_mounts: RwLock<Vec<ApprovedMount>>,
    open_handles: RwLock<Vec<BoundOpenFile>>,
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
    fn resolve_caller_source(&self, vfs_path: &VfsPath) -> Result<ResolvedCallerSource, VfsError> {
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
                    && let Some(space_path) = &h.source_space_path
                {
                    return Ok(ResolvedCallerSource::Space {
                        space_path: space_path.clone(),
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

    pub async fn file_history(&self, vfs_path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let space_path = self.resolve_space_path(vfs_path, false)?;
        self.space_backend.file_history(&space_path).await
    }

    pub async fn open_crdt_doc(&self, vfs_path: &VfsPath) -> Result<OpenedCrdtDoc, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        match self.resolve_space_path(vfs_path, false) {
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
        match self.resolve_space_path(vfs_path, true) {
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
                let replica = status
                    .subject
                    .map(|s| ReplicaId::from_device(s.device))
                    .ok_or(VfsError::PermissionDenied)?;
                let mut doc = match self.namespace.read(vfs_path).await {
                    Ok(bytes) if !bytes.is_empty() => CrdtDoc::from_snapshot(&bytes)
                        .map_err(|e| VfsError::Backend(e.to_string()))?,
                    Ok(_) | Err(VfsError::NotFound) => CrdtDoc::new(),
                    Err(e) => return Err(e),
                };
                doc.apply_edit(replica, edit)
                    .map_err(|e| VfsError::InvalidInput(e.to_string()))?;
                let snap = doc.export_snapshot();
                self.namespace.write(vfs_path, &snap).await?;
                Ok((doc, None, Vec::new()))
            }
            Err(e) => Err(e),
        }
    }

    pub async fn export_crdt_shallow_snapshot(
        &self,
        src_vfs_path: &VfsPath,
        dst_vfs_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let opened = self.open_crdt_doc(src_vfs_path).await?;
        let mut entropy =
            OsEntropy::open().map_err(|e| VfsError::Backend(format!("open entropy: {e}")))?;
        let mut fresh_bytes = [0_u8; 32];
        entropy
            .fill_256_bits(&mut fresh_bytes)
            .map_err(|_| VfsError::Backend("entropy unavailable".into()))?;
        let shallow = opened
            .doc
            .export_shallow_snapshot(ReplicaId::from_bytes(fresh_bytes))
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.namespace.write(dst_vfs_path, &shallow).await?;
        let clean_doc =
            CrdtDoc::from_snapshot(&shallow).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((clean_doc, shallow))
    }

    fn bind_single_file_handle(
        &self,
        params: BindSingleFileParams<'_>,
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
    ) -> net_transport::ScopedFuture<'a, Result<space_vfs::VfsStat, VfsError>> {
        Box::pin(async move { self.0.stat(path).await })
    }
    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<Vec<space_vfs::VfsDirEntry>, VfsError>> {
        Box::pin(async move { self.0.readdir(path).await })
    }
    fn read<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move { self.0.read(path).await })
    }
    fn write<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn mkdir<'a>(
        &'a self,
        _path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn remove<'a>(
        &'a self,
        _path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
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

        if granted_caps.contains(CAP_PROC_MANAGE) || granted_caps.contains(CAP_SHELL_EXEC) {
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
        ns.bind(
            VfsPath::parse("/app")?,
            pkg.app_backend,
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
            ui_kit: pkg.manifest.ui_kit,
            launch_mode: pkg.manifest.launch_mode,
            built_in: pkg.built_in,
            tree_hash_hex: pkg.tree_hash_hex,
            entry_path: entry_path.as_str().to_owned(),
            entry_html,
            mounts,
            capabilities: caps_vec,
        };
        Ok((proc_arc, launched))
    }

    pub async fn spawn_desktop(
        &self,
        space: SpaceId,
        force_builtin: bool,
    ) -> Result<LaunchedProcess, VfsError> {
        let can_write = self.space_is_writable(space).await?;
        let resolved =
            resolve_runnable_package(&self.sys, &self.local_fs, space, "desktop", force_builtin)
                .await?;
        let (_, launched) = self
            .build_and_register_process(space, None, ProcessKind::Gui, resolved, can_write)
            .await?;
        Ok(launched)
    }

    pub async fn spawn_app(
        &self,
        desktop_pid: u64,
        app_id: &str,
    ) -> Result<LaunchedProcess, VfsError> {
        if app_id == "desktop" || app_id.trim().is_empty() {
            return Err(VfsError::PermissionDenied);
        }
        let desktop = self.process(desktop_pid)?;
        if !desktop.has_capability(CAP_PROC_MANAGE) {
            return Err(VfsError::PermissionDenied);
        }
        let can_write = self.space_is_writable(desktop.space).await?;
        let resolved =
            resolve_runnable_package(&self.sys, &self.local_fs, desktop.space, app_id, false)
                .await?;
        let (_, launched) = self
            .build_and_register_process(
                desktop.space,
                Some(desktop_pid),
                ProcessKind::Gui,
                resolved,
                can_write,
            )
            .await?;
        Ok(launched)
    }

    pub async fn list_installed_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        list_installed_packages(&self.sys, &self.local_fs, space).await
    }

    pub async fn list_catalog_packages(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        list_catalog_packages(&self.runtime, &self.sys, &self.local_fs, space).await
    }

    pub async fn inspect_catalog_package(
        &self,
        space: SpaceId,
        app_id: &str,
    ) -> Result<PackageSummary, VfsError> {
        inspect_catalog_package(&self.runtime, &self.sys, &self.local_fs, space, app_id).await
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

    pub async fn uninstall_package(
        &self,
        space: SpaceId,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let _guard = self.registry_lock.lock().await;
        let removed = uninstall_package(&self.local_fs, space, app_id).await?;
        let mut killed_pids = Vec::new();
        if removed {
            purge_app_prefs_in_space(&self.local_fs, space, app_id).await?;
            purge_global_prefs_if_app(&self.runtime, &self.local_fs, app_id).await?;
            killed_pids = self.kill_processes_for_app_in_space(space, app_id)?;
        }
        Ok(PackageUninstallOutcome {
            removed,
            killed_pids,
        })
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
                .filter(|p| p.space == space && p.app_id == app_id && p.ppid.is_some())
                .map(|p| p.pid)
                .collect()
        };
        let mut killed = Vec::new();
        for pid in matching {
            killed.extend(self.kill_process(pid)?);
        }
        Ok(killed)
    }

    pub async fn list_open_with_prefs(
        &self,
        space: SpaceId,
    ) -> Result<Vec<OpenWithPrefEntry>, VfsError> {
        list_open_with_prefs(&self.local_fs, space).await
    }

    pub async fn clear_open_with_pref(
        &self,
        space: SpaceId,
        scope: OpenPrefScope,
        match_kind: OpenPrefMatchKind,
        key: &str,
    ) -> Result<(), VfsError> {
        clear_open_with_pref(&self.local_fs, space, scope, match_kind, key).await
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

    pub async fn resolve_open(
        &self,
        caller_pid: u64,
        raw_path: &str,
        raw_action: &str,
        force_chooser: bool,
    ) -> Result<OpenResolution, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_capability(CAP_SYS_OPEN) {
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

        let prefix_bytes = match caller.namespace.read(&vfs_path).await {
            Ok(bytes) => bytes,
            // While encrypted blocks sync over Relay, detect from extension cleanly.
            Err(VfsError::MissingObject) => Vec::new(),
            Err(e) => return Err(e),
        };
        let content = sniff_content_type(file_name, &prefix_bytes);
        let installed = self.list_installed_packages(caller.space).await?;
        let prefs = list_open_with_prefs(&self.local_fs, caller.space).await?;

        Ok(resolve_open_candidates(
            &installed,
            &prefs,
            &OpenResolveRequest {
                path: raw_path,
                file_name,
                content: &content,
                action,
                writable: effective_writable,
                force_chooser,
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_open(
        &self,
        caller_pid: u64,
        desktop_pid: u64,
        raw_path: &str,
        raw_action: &str,
        target_app_id: &str,
        save_pref: Option<(OpenPrefScope, OpenPrefMatchKind)>,
    ) -> Result<CommittedOpen, VfsError> {
        let caller = self.process(caller_pid)?;
        let desktop = self.process(desktop_pid)?;
        if !caller.has_capability(CAP_SYS_OPEN) || !desktop.has_capability(CAP_PROC_MANAGE) {
            return Err(VfsError::PermissionDenied);
        }
        if caller.space != desktop.space {
            return Err(VfsError::PermissionDenied);
        }

        let resolution = self
            .resolve_open(caller_pid, raw_path, raw_action, true)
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

        if let Some((scope, match_kind)) = save_pref {
            let key = match match_kind {
                OpenPrefMatchKind::Extension => {
                    if resolution.extension.is_empty() {
                        resolution.mime.clone()
                    } else {
                        resolution.extension.clone()
                    }
                }
                OpenPrefMatchKind::MimeExact => resolution.mime.clone(),
                OpenPrefMatchKind::MimeFamily => resolution
                    .mime
                    .split_once('/')
                    .map(|(f, _)| format!("{f}/*"))
                    .unwrap_or_else(|| resolution.mime.clone()),
            };
            let actual_kind =
                if match_kind == OpenPrefMatchKind::Extension && resolution.extension.is_empty() {
                    OpenPrefMatchKind::MimeExact
                } else {
                    match_kind
                };
            set_open_with_pref(
                &self.local_fs,
                caller.space,
                scope,
                actual_kind,
                &key,
                target_app_id,
            )
            .await?;
        }

        let vfs_path = VfsPath::parse(raw_path)?;
        let file_name = vfs_path.file_name().ok_or(VfsError::InvalidPath)?;
        let source = caller.resolve_caller_source(&vfs_path)?;

        let resolved_pkg = resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            desktop.space,
            target_app_id,
            false,
        )
        .await?;
        let launch_mode = resolved_pkg.manifest.launch_mode;

        // Reuse existing window if same file is already open in target app on this Desktop,
        // or if target app is SingleInstance.
        if let ResolvedCallerSource::Space { ref space_path, .. } = source
            && let Some((existing_proc, existing_target)) = self.find_existing_open_file(
                desktop_pid,
                target_app_id,
                space_path,
                resolution.writable,
            )?
        {
            return Ok(CommittedOpen {
                reused_existing: true,
                launched: None,
                pid: existing_proc.pid,
                target: existing_target,
            });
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
            )?;
            return Ok(CommittedOpen {
                reused_existing: true,
                launched: None,
                pid: existing_proc.pid,
                target,
            });
        }

        let can_write = self.space_is_writable(desktop.space).await?;
        let (target_proc, mut launched) = self
            .build_and_register_process(
                desktop.space,
                Some(desktop_pid),
                ProcessKind::Gui,
                resolved_pkg,
                can_write,
            )
            .await?;
        let target = bind_source_to_process(
            &target_proc,
            source,
            file_name,
            resolution.mime,
            &resolution.action,
            resolution.writable,
        )?;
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
        if !caller.has_capability(CAP_SYS_SAVE_AS) {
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

        let content = sniff_content_type(file_name, data);
        let display_path = format!("/space{}", target_space_path.as_str());
        caller.bind_single_file_handle(BindSingleFileParams {
            backend: caller.space_backend.clone(),
            backend_path: target_space_path.clone(),
            source_space_path: Some(target_space_path),
            display_path,
            file_name,
            mime: content.mime,
            action: "edit",
            writable: true,
        })
    }

    /// Authorize whether `pid` may inspect or mutate OpenWith defaults.
    pub fn ensure_prefs_manage(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_capability(CAP_PREFS_MANAGE) {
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

    /// Authorize whether `pid` may list installed packages.
    pub fn ensure_pkg_read(&self, pid: u64) -> Result<Arc<AppProcess<R, O>>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_capability(CAP_PKG_READ) || proc_ref.has_capability(CAP_PKG_MANAGE)) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    fn find_existing_open_file(
        &self,
        desktop_pid: u64,
        app_id: &str,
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
                    h.source_space_path.as_ref() == Some(space_path)
                        && h.target_info.writable == writable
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

fn bind_source_to_process<R, O>(
    target: &AppProcess<R, O>,
    source: ResolvedCallerSource,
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
            display_path,
            ..
        } => target.bind_single_file_handle(BindSingleFileParams {
            backend: target.space_backend.clone(),
            backend_path: space_path.clone(),
            source_space_path: Some(space_path),
            display_path,
            file_name,
            mime,
            action,
            writable,
        }),
        ResolvedCallerSource::NonSpace {
            backend,
            backend_path,
            display_path,
            ..
        } => target.bind_single_file_handle(BindSingleFileParams {
            backend,
            backend_path,
            source_space_path: None,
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

    fn mock_sys_tree() -> Arc<StaticTreeBackend> {
        let assets: Vec<(&str, &[u8])> = vec![
            (
                "/sdk/noosalt.js",
                b"globalThis.noosalt={};",
            ),
            ("/sdk/ui.css", b":root{}"),
            (
                "/apps/desktop/manifest.json",
                br#"{"schema_version":1,"id":"desktop","name":"Desktop","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["proc.manage","pkg.read","sys.open","prefs.manage"],"requested_mounts":[]}"#,
            ),
            ("/apps/desktop/index.html", b"<h1>Desktop</h1>"),
            (
                "/apps/files/manifest.json",
                br#"{"schema_version":1,"id":"files","name":"Files","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["host.pick_files","sys.open"],"requested_mounts":[{"mount_point":"/space","space_subpath":"/","writable":true}]}"#,
            ),
            ("/apps/files/index.html", b"<h1>Files</h1>"),
            (
                "/apps/text-editor/manifest.json",
                br#"{"schema_version":1,"id":"text-editor","name":"Text Editor","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":["sys.save_as"],"requested_mounts":[],"file_handlers":[{"id":"te","actions":["view","edit"],"mime_types":["text/*"],"extensions":[".txt",".md"]}]}"#,
            ),
            ("/apps/text-editor/index.html", b"<h1>Editor</h1>"),
            (
                "/apps/app-store/manifest.json",
                br#"{"schema_version":1,"id":"app-store","name":"App Store","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"single_instance","capabilities":["pkg.manage","prefs.manage"],"requested_mounts":[]}"#,
            ),
            ("/apps/app-store/index.html", b"<h1>Store</h1>"),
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
    async fn process_tree_package_snapshot_single_file_open_and_prefs_lifecycle() {
        let (_dir, rt, space) = spawn_rt("os-lifecycle").await;
        let pm = ProcessManager::new(rt.clone(), mock_sys_tree());

        // Dynamic system package discovery without hardcoded IDs.
        let installed = pm.list_installed_packages(space).await.unwrap();
        assert_eq!(installed.len(), 4);
        assert!(installed.iter().any(|p| p.app_id == "text-editor"));

        // Spawn Desktop init & Files child.
        let desk = pm.spawn_desktop(space, false).await.unwrap();
        assert_eq!(desk.ppid, None);
        assert!(desk.capabilities.contains(&CAP_PROC_MANAGE.to_owned()));

        let files = pm.spawn_app(desk.pid, "files").await.unwrap();
        assert_eq!(files.ppid, Some(desk.pid));
        let files_proc = pm.process(files.pid).unwrap();

        // Create files & publish a custom editor into /space/apps/md-custom.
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
            .mkdir(&VfsPath::parse("/space/apps/md-custom").unwrap())
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/md-custom/manifest.json").unwrap(),
                br#"{"schema_version":1,"id":"md-custom","name":"MD Custom","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":[],"requested_mounts":[],"file_handlers":[{"id":"md","actions":["edit"],"mime_types":["text/markdown"],"extensions":[".md"]}]}"#,
            )
            .await
            .unwrap();
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/md-custom/index.html").unwrap(),
                b"<h1>Custom V1</h1>",
            )
            .await
            .unwrap();

        // Before install: md-custom is NotInstalled, invisible in installed list, and NEVER hijacks sys.open!
        let installed_before = pm.list_installed_packages(space).await.unwrap();
        assert!(!installed_before.iter().any(|p| p.app_id == "md-custom"));
        let cat_before = pm.list_catalog_packages(space).await.unwrap();
        let md_entry = cat_before.iter().find(|p| p.app_id == "md-custom").unwrap();
        assert_eq!(md_entry.install_status, PackageInstallStatus::NotInstalled);

        let open_res = pm
            .resolve_open(files.pid, "/space/docs/readme.md", "edit", false)
            .await
            .unwrap();
        assert_eq!(open_res.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(open_res.auto_app_id.as_deref(), Some("text-editor"));
        assert_eq!(open_res.candidates.len(), 1);

        // Install md-custom into /local -> immutable snapshot!
        let inst = pm
            .install_or_update_package(space, "md-custom", vec![], vec![], 1000)
            .await
            .unwrap();
        assert_eq!(inst.summary.install_status, PackageInstallStatus::Installed);

        // Tamper /space/apps/md-custom/index.html AFTER install -> installed copy stays immune while catalog reports UpdateAvailable!
        files_proc
            .namespace
            .write(
                &VfsPath::parse("/space/apps/md-custom/index.html").unwrap(),
                b"<h1>TAMPERED</h1>",
            )
            .await
            .unwrap();
        let cat_tamper = pm
            .inspect_catalog_package(space, "md-custom")
            .await
            .unwrap();
        assert_eq!(
            cat_tamper.install_status,
            PackageInstallStatus::UpdateAvailable
        );

        // Opening readme.md now has two installed handlers -> Choose, and saving Space pref auto-launches md-custom (serving V1!).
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
                "md-custom",
                Some((OpenPrefScope::Space, OpenPrefMatchKind::Extension)),
            )
            .await
            .unwrap();
        assert!(!committed.reused_existing);
        let launched_custom = committed.launched.as_ref().unwrap();
        assert_eq!(launched_custom.entry_html, "<h1>Custom V1</h1>");

        // Opened custom editor can ONLY see /open/<h>/readme.md, NOT /space/docs/secret.txt!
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
        // History works over /open/<h>/readme.md without broad /space mount.
        let hist = custom_proc
            .file_history(&VfsPath::parse(&committed.target.path).unwrap())
            .await
            .unwrap();
        assert_eq!(hist.len(), 1);

        // Re-opening the same file reuses existing process pid instead of opening duplicates.
        let again = pm
            .commit_open(
                files.pid,
                desk.pid,
                "/space/docs/readme.md",
                "edit",
                "md-custom",
                None,
            )
            .await
            .unwrap();
        assert!(again.reused_existing);
        assert_eq!(again.pid, launched_custom.pid);

        // Blank text-editor SaveAs capability writes to Space and grants single-file handle back.
        let blank_ed = pm.spawn_app(desk.pid, "text-editor").await.unwrap();
        let save_target = pm
            .commit_save_as(blank_ed.pid, "/docs", "scratch.txt", b"from-save-as")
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

        // Uninstall md-custom kills running md-custom pid, purges /local prefs, and reverts .md open resolution.
        let uninst = pm.uninstall_package(space, "md-custom").await.unwrap();
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&launched_custom.pid));
        assert!(pm.list_open_with_prefs(space).await.unwrap().is_empty());

        // Killing Desktop init cascades to all remaining children (Files + Text Editor).
        let killed_tree = pm.kill_process(desk.pid).unwrap();
        assert!(killed_tree.contains(&files.pid));
        assert!(killed_tree.contains(&blank_ed.pid));
        assert!(pm.list_processes(space).unwrap().is_empty());

        rt.shutdown().await;
    }
}
