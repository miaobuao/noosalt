mod app_process;
mod lifecycle;
mod mounts;
mod network_guard;
mod package_ops;
mod permissions;
mod portals;
mod streaming_targets;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, FabricDataPlane, FabricFacade, ObjectId, SpaceId};
use serde::{Deserialize, Serialize};
use space_fs::{
    FsBackend, FsError, FsPath, FsSegment, MountInfo, Namespace, ScopedFuture, StaticTreeBackend,
};
use tokio::sync::Mutex;

use crate::fs::{
    LocalFsBackend, SpaceControlWatchPolicy, SpaceFsBackend, SpaceResourceBackend, SpaceWatchHub,
    map_fabric_err,
};
use crate::runtime_services::bindings::BindingsStore;
use crate::runtime_services::grants::{
    GrantPersistence, GrantState, GrantStore, HandleGrant, HandleResourceKind, HostGrantDecision,
    HttpEndpointScheme, ResourceRef, SpaceBinding,
};
use crate::runtime_services::host::StagedSpaceRegistry;
use crate::runtime_services::instances::{InstanceCloseReason, InstanceRegistry};
use crate::runtime_services::manifest::{
    GrantedCapability, LaunchType, PackageRef, UnitActivation, UnitKind, UnitSpec, UnitTrigger,
};
use crate::runtime_services::model::{
    FsMountInfo, HandleResourceKindInfo, HttpSchemeKind, PermissionCommitInfo,
    PermissionDecisionKind, PermissionPersistenceKind, PermissionProcessUpdateInfo,
    PermissionQueryInfo, PermissionStateKind, PermissionTargetInput, PickedHandleInfo,
    SpaceBindingInfo, SubjectGrantItemInfo,
};
use crate::runtime_services::open::OpenAction;
use crate::runtime_services::package::{
    PackageRegistryStore, PackageSummary, UpdateIfNotExpandedOutcome,
};
use crate::runtime_services::sys_tree::SysTree;
use crate::runtime_services::sys_views::{
    SysNamespaceBackend, SysRuntimeContext, SysWatchHub, SysWatchTopic,
};

pub use app_process::AppProcess;
#[cfg(kani)]
pub(crate) use network_guard::{assemble_whatwg_ipv4_parts, parse_whatwg_ipv4_literal};
pub use network_guard::{
    is_loopback_or_private_literal, is_non_public_ip, is_non_public_ipv4, is_non_public_ipv6,
};
pub use streaming_targets::ProcessStreamingWriteTarget;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TargetKind {
    SessionGraphical,
    SessionRescue,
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
    pub action: OpenAction,
    pub writable: bool,
}

type ResolvedSpaceMountWithEpoch = (Arc<SpaceFsBackend>, FsPath, u64);

enum BoundOpenSource {
    Space {
        space_path: FsPath,
        space_backend: Arc<SpaceFsBackend>,
        resource: Option<Arc<SpaceResourceBackend>>,
    },
    NonSpace,
}

struct BoundOpenFile {
    file_fs_path: FsPath,
    source: BoundOpenSource,
    target_info: OpenTargetInfo,
}

#[derive(Clone)]
struct BoundSpaceMount {
    backend: Arc<SpaceFsBackend>,
    mount_point: String,
    space_subpath: String,
    writable: bool,
}

type ExistingOpenHandle = (Arc<AppProcess>, OpenTargetInfo);

enum BindFileSource {
    Space {
        space_path: FsPath,
        space_backend: Arc<SpaceFsBackend>,
        resource: Option<Arc<SpaceResourceBackend>>,
    },
    NonSpace {
        backend: Arc<dyn FsBackend>,
        backend_path: FsPath,
    },
}

struct BindSingleFileParams<'a> {
    source: BindFileSource,
    display_path: String,
    file_name: &'a FsSegment,
    mime: String,
    action: OpenAction,
    writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: crate::runtime_services::manifest::LocalizedText,
    pub space_hex: String,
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
    pub personal_space_hex: String,
    pub name: crate::runtime_services::manifest::LocalizedText,
    pub icon_data_url: Option<String>,
    pub ui_kit: bool,
    pub launch_type: LaunchType,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFile>,
    pub mounts: Vec<MountInfo>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub http_hosts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CommittedOpenOutcome {
    ReusedExisting { pid: u64 },
    SpawnedNew(Box<LaunchedProcess>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommittedOpen {
    pub outcome: CommittedOpenOutcome,
    pub target: OpenTargetInfo,
    pub instance_id: String,
    pub surface_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageInstallOutcome {
    pub summary: PackageSummary,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUpdateOutcome {
    pub outcome: UpdateIfNotExpandedOutcome,
    pub killed_pids: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUninstallOutcome {
    pub removed: bool,
    pub killed_pids: Vec<u64>,
}

enum ResolvedCallerSource {
    Space {
        space_path: FsPath,
        space_backend: Arc<SpaceFsBackend>,
        source_resource: Option<Arc<SpaceResourceBackend>>,
        display_path: String,
        writable: bool,
    },
    NonSpace {
        backend: Arc<dyn FsBackend>,
        backend_path: FsPath,
        display_path: String,
        writable: bool,
    },
}

/// Unified FS path anchor shared by path-anchored `kernel.pubsub@1` and `kernel.stream@1`.
/// Bound to a concrete resolved Space object (plus any concurrent offline sibling objects sharing
/// the same FS path) and a single per-mount `(mount_point, mount_generation)` so unrelated mount
/// additions never cause false invalidation while unmount, downgrade, replacement, shadowing, or
/// session invalidation invalidates the anchor immediately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsPathAnchor {
    pub fs_path: FsPath,
    pub mount_point: FsPath,
    pub mount_generation: u64,
    pub require_writable: bool,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub siblings: Vec<ObjectId>,
    pub kind: crate::projectors::NodeKind,
}

impl FsPathAnchor {
    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn primary_object(&self) -> ObjectId {
        self.object
    }

    pub fn object_ids(&self) -> &[ObjectId] {
        self.siblings.as_slice()
    }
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

#[derive(Clone, Debug)]
pub struct ResolvedUserlandProvider {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref: PackageRef,
    pub unit: UnitSpec,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferredHandleMount {
    pub handle_id: String,
    pub path: String,
    pub display_name: String,
    pub kind: HandleResourceKind,
    pub writable: bool,
    pub receiver_mounts: Vec<FsMountInfo>,
}

enum ResolvedTransferTarget {
    Space {
        resource: ResourceRef,
        display_name: String,
        writable: bool,
    },
    NonSpaceFile {
        backend: Arc<dyn FsBackend>,
        backend_path: FsPath,
        display_name: String,
    },
}

struct NamespaceReadBridge(Arc<Namespace>);

impl FsBackend for NamespaceReadBridge {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<space_fs::FsStat, FsError>> {
        Box::pin(async move { self.0.stat(path).await })
    }
    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<space_fs::FsDirEntry>, FsError>> {
        Box::pin(async move { self.0.readdir(path).await })
    }
    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move { self.0.read(path).await })
    }
    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<space_fs::FsReadChunk, FsError>> {
        Box::pin(async move { self.0.read_range(path, offset, len).await })
    }
    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<space_fs::FsReadChunk, FsError>> {
        Box::pin(async move {
            self.0
                .read_version_range(path, version_hex, offset, len)
                .await
        })
    }
    fn write<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _policy: space_fs::FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn write_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
        _policy: space_fs::FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
}

pub struct ProcessManager {
    fabric: Arc<dyn FabricDataPlane>,
    sys: Arc<SysTree>,
    local_fs: Arc<LocalFsBackend>,
    grants: Arc<GrantStore>,
    packages: Arc<PackageRegistryStore>,
    bindings: Arc<BindingsStore>,
    sys_runtime: Option<Arc<SysRuntimeContext>>,
    sys_watch_hub: Arc<SysWatchHub>,
    space_watch_hub: Arc<SpaceWatchHub>,
    processes: RwLock<BTreeMap<u64, Arc<AppProcess>>>,
    next_pid: AtomicU64,
    service_spawn_lock: Mutex<()>,
    instances: RwLock<InstanceRegistry>,
}

impl ProcessManager {
    pub fn with_sys_tree(fabric: Arc<dyn FabricDataPlane>, sys: Arc<SysTree>) -> Self {
        let local_fs = Arc::new(LocalFsBackend::for_user_local(Arc::clone(&fabric)));
        let grants = Arc::new(GrantStore::new(Arc::clone(&local_fs)));
        let packages = Arc::new(PackageRegistryStore::new(
            Arc::clone(&fabric),
            Arc::clone(&sys),
            Arc::clone(&local_fs),
            Arc::clone(&grants),
        ));
        let bindings = Arc::new(BindingsStore::new(Arc::clone(&local_fs)));
        Self {
            fabric,
            sys,
            local_fs,
            grants,
            packages,
            bindings,
            sys_runtime: None,
            sys_watch_hub: Arc::new(SysWatchHub::new()),
            space_watch_hub: Arc::new(SpaceWatchHub::new()),
            processes: RwLock::new(BTreeMap::new()),
            next_pid: AtomicU64::new(1),
            service_spawn_lock: Mutex::new(()),
            instances: RwLock::new(InstanceRegistry::new()),
        }
    }

    pub(crate) fn with_runtime(
        fabric: Arc<dyn FabricFacade>,
        sys: Arc<SysTree>,
        staged_spaces: Arc<StagedSpaceRegistry>,
        account_binding: Option<crate::runtime_services::accounts::AccountBinding>,
        data_dir: String,
    ) -> Self {
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let local_fs = Arc::new(LocalFsBackend::for_user_local(Arc::clone(&data_plane)));
        let grants = Arc::new(GrantStore::new(Arc::clone(&local_fs)));
        let packages = Arc::new(PackageRegistryStore::new(
            Arc::clone(&data_plane),
            Arc::clone(&sys),
            Arc::clone(&local_fs),
            Arc::clone(&grants),
        ));
        let bindings = Arc::new(BindingsStore::new(Arc::clone(&local_fs)));
        Self {
            fabric: data_plane,
            sys,
            local_fs,
            grants,
            packages,
            bindings,
            sys_runtime: Some(Arc::new(SysRuntimeContext {
                fabric,
                staged_spaces,
                account_binding,
                data_dir,
            })),
            sys_watch_hub: Arc::new(SysWatchHub::new()),
            space_watch_hub: Arc::new(SpaceWatchHub::new()),
            processes: RwLock::new(BTreeMap::new()),
            next_pid: AtomicU64::new(1),
            service_spawn_lock: Mutex::new(()),
            instances: RwLock::new(InstanceRegistry::new()),
        }
    }

    /// Explicitly seeds distribution-bundled packages once at node boot/unlock so ordinary
    /// package registry reads remain strictly read-only.
    pub async fn ensure_boot_seeded(&self) -> Result<(), FsError> {
        self.packages.seed_boot_packages().await
    }

    pub(crate) fn notify_sys_topic(&self, topic: SysWatchTopic) {
        self.sys_watch_hub.notify(topic);
    }

    pub(crate) async fn dispatch_fabric_event(&self, event: &peer_fabric::FabricEvent) {
        self.space_watch_hub
            .dispatch_fabric_event(&self.fabric, event)
            .await;
        self.sys_watch_hub.notify_fabric_event(event);
    }

    pub(crate) fn notify_space_watches_lagged(&self) {
        self.space_watch_hub.clear_parent_index();
    }

    pub(super) fn build_space_control_watch_policy(
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
    ) -> SpaceControlWatchPolicy {
        use crate::runtime_services::manifest::KernelContract;
        SpaceControlWatchPolicy::RootOr(Arc::new(move || {
            let Ok(held) = caps.read() else {
                return false;
            };
            let has = |contract: KernelContract| {
                let need = GrantedCapability::kernel_srv(contract);
                held.iter().any(|cap| need.is_runtime_granted_by(cap))
            };
            has(KernelContract::DomainsRead)
                || has(KernelContract::DomainsAllRead)
                || has(KernelContract::DomainsGovernance)
                || has(KernelContract::SpacesRead)
        }))
    }

    pub(super) fn build_sys_backend(
        &self,
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
    ) -> Arc<dyn FsBackend> {
        Arc::new(SysNamespaceBackend::new(
            Arc::clone(&self.fabric),
            Arc::clone(&self.sys),
            Arc::clone(&self.packages),
            self.sys_runtime.as_ref().map(Arc::clone),
            Arc::clone(&self.sys_watch_hub),
            caps,
        ))
    }

    pub fn grant_store(&self) -> &Arc<GrantStore> {
        &self.grants
    }

    pub fn new(fabric: Arc<dyn FabricDataPlane>, sys: Arc<StaticTreeBackend>) -> Self {
        Self::with_sys_tree(fabric, Arc::new(SysTree::from_static(sys)))
    }

    pub fn sys_tree(&self) -> &Arc<SysTree> {
        &self.sys
    }

    pub fn sys_backend(&self) -> &Arc<dyn FsBackend> {
        self.sys.backend()
    }

    async fn list_ready_root_spaces_with_access(&self) -> Result<Vec<(SpaceId, bool)>, FsError> {
        let domains = self.fabric.list_domains().await.map_err(map_fabric_err)?;
        let mut ready = Vec::new();
        for domain in domains {
            if let Ok(Some(info)) = self.fabric.domain_info(domain).await
                && info.parent_domain.is_none()
                && info.crypto_ready
                && !info.domain_roots.is_empty()
                && info.local_role.is_some()
                && !info.parent_access_blocked
            {
                let can_edit = matches!(info.local_role, Some(role) if role.can_edit());
                ready.push((SpaceId::from_domain(domain), can_edit));
            }
        }
        ready.sort_by_key(|(sp, _)| *sp);
        Ok(ready)
    }

    pub fn invalidate_all(&self) {
        if let Ok(mut map) = self.processes.write() {
            for proc_ref in map.values() {
                proc_ref.revoke_all_host_handles();
                proc_ref.namespace.invalidate();
            }
            map.clear();
        }
        self.grants.clear_all_sessions();
    }

    pub fn process(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
        let proc_ref = map.get(&pid).ok_or(FsError::SessionInvalidated)?;
        if proc_ref.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        Ok(Arc::clone(proc_ref))
    }

    pub fn kill_process(&self, pid: u64) -> Result<Vec<u64>, FsError> {
        let mut map = self
            .processes
            .write()
            .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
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
                proc_ref.revoke_all_host_handles();
                proc_ref.namespace.invalidate();
            }
        }
        drop(map);
        for target_pid in &to_kill {
            self.grants.clear_pid(*target_pid);
        }
        if let Ok(mut instances) = self.instances.write() {
            for target_pid in &to_kill {
                let _ = instances.close_by_pid(*target_pid, InstanceCloseReason::UserClosed);
            }
        }
        Ok(to_kill)
    }

    /// Tears down all existing `ProcessKind::Gui` processes (and their descendants) and resets
    /// the GUI instance registry so a newly attached/reloaded frontend workbench starts cleanly.
    /// Background `ProcessKind::Service` units remain running untouched.
    pub fn reset_gui_session(&self) -> Result<Vec<u64>, FsError> {
        let gui_pids: Vec<u64> = {
            let map = self
                .processes
                .read()
                .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| p.kind == ProcessKind::Gui)
                .map(|p| p.pid)
                .collect()
        };
        let mut killed = Vec::new();
        for pid in gui_pids {
            killed.extend(self.kill_process(pid)?);
        }
        if let Ok(mut instances) = self.instances.write() {
            instances.reset_session_instances();
        }
        Ok(killed)
    }

    pub fn list_processes(&self) -> Result<Vec<ProcessSummary>, FsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
        let mut out = Vec::new();
        for p in map.values() {
            if !p.namespace.is_invalidated() {
                let active_target = p
                    .mount_state
                    .read()
                    .ok()
                    .and_then(|st| st.open_handles.last().map(|h| h.target_info.clone()));
                out.push(ProcessSummary {
                    pid: p.pid,
                    ppid: p.ppid,
                    kind: p.kind,
                    app_id: p.app_id.clone(),
                    source_space_hex: p.source_space.map(|s| hex::encode(s.as_bytes())),
                    name: p.name.clone(),
                    space_hex: hex::encode(p.personal_space.as_bytes()),
                    active_target,
                });
            }
        }
        Ok(out)
    }

    async fn space_is_writable(&self, space: SpaceId) -> Result<bool, FsError> {
        let info = self
            .fabric
            .domain_info(space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        Ok(!info.parent_access_blocked && matches!(info.local_role, Some(role) if role.can_edit()))
    }
}

async fn bind_source_to_process(
    target: &AppProcess,
    source: ResolvedCallerSource,
    file_name: &FsSegment,
    mime: String,
    action: OpenAction,
    writable: bool,
) -> Result<OpenTargetInfo, FsError> {
    match source {
        ResolvedCallerSource::Space {
            space_path,
            space_backend,
            source_resource,
            display_path,
            ..
        } => {
            let mut res_backend = match source_resource {
                Some(existing) => {
                    existing.ensure_not_kernel_reserved().await?;
                    SpaceResourceBackend::new(
                        Arc::clone(space_backend.fabric()),
                        existing.domain(),
                        existing.object(),
                        file_name.clone(),
                        writable,
                    )
                }
                None => {
                    let resolved = space_backend.resolve_object_ref(&space_path).await?;
                    SpaceResourceBackend::new(
                        Arc::clone(space_backend.fabric()),
                        resolved.domain,
                        resolved.object,
                        file_name.clone(),
                        writable,
                    )
                }
            };
            if let Some(hub) = space_backend.watch_hub() {
                res_backend = res_backend.with_watch_hub(Arc::clone(hub));
            }
            let res_backend = Arc::new(res_backend);
            target.bind_single_file_handle(BindSingleFileParams {
                source: BindFileSource::Space {
                    space_path,
                    space_backend,
                    resource: Some(res_backend),
                },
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
            source: BindFileSource::NonSpace {
                backend,
                backend_path,
            },
            display_path,
            file_name,
            mime,
            action,
            writable: false,
        }),
    }
}

fn fs_mount_info_from(m: MountInfo) -> FsMountInfo {
    FsMountInfo {
        mount_point: m.mount_point.as_str().to_owned(),
        readonly: !m.writable,
        source: m.label,
    }
}

fn handle_resource_kind_info_from(kind: HandleResourceKind) -> HandleResourceKindInfo {
    match kind {
        HandleResourceKind::File => HandleResourceKindInfo::File,
        HandleResourceKind::Directory => HandleResourceKindInfo::Directory,
    }
}

fn http_scheme_kind_from(scheme: HttpEndpointScheme) -> HttpSchemeKind {
    match scheme {
        HttpEndpointScheme::Http => HttpSchemeKind::Http,
        HttpEndpointScheme::Https => HttpSchemeKind::Https,
    }
}

fn http_endpoint_scheme_from(scheme: HttpSchemeKind) -> HttpEndpointScheme {
    match scheme {
        HttpSchemeKind::Http => HttpEndpointScheme::Http,
        HttpSchemeKind::Https => HttpEndpointScheme::Https,
    }
}

fn picked_handle_info_from(
    grant: &HandleGrant,
    persistent: bool,
    size: Option<u64>,
) -> PickedHandleInfo {
    PickedHandleInfo {
        handle_id: grant.handle_id.clone(),
        kind: handle_resource_kind_info_from(grant.resource.kind),
        path: grant.accessible_path(),
        display_name: grant.display_name.clone(),
        writable: grant.mode.is_writable(),
        persistent,
        space_hex: Some(hex::encode(grant.resource.space.as_bytes())),
        size,
    }
}

fn grant_state_kind(state: GrantState) -> PermissionStateKind {
    match state {
        GrantState::Granted { .. } => PermissionStateKind::Granted,
        GrantState::Prompt => PermissionStateKind::Prompt,
        GrantState::Denied => PermissionStateKind::Denied,
    }
}

fn grant_persistence_kind(state: GrantState) -> Option<PermissionPersistenceKind> {
    match state {
        GrantState::Granted {
            persistence: GrantPersistence::Session { .. },
        } => Some(PermissionPersistenceKind::Session),
        GrantState::Granted {
            persistence: GrantPersistence::Persistent,
        } => Some(PermissionPersistenceKind::Persistent),
        GrantState::Prompt | GrantState::Denied => None,
    }
}

fn permission_query_info_from(
    state: GrantState,
    handle: Option<PickedHandleInfo>,
) -> PermissionQueryInfo {
    PermissionQueryInfo {
        state: grant_state_kind(state),
        persistence: grant_persistence_kind(state),
        handle,
    }
}

fn host_grant_decision_from(decision: PermissionDecisionKind) -> HostGrantDecision {
    match decision {
        PermissionDecisionKind::GrantSession => HostGrantDecision::GrantSession,
        PermissionDecisionKind::GrantPersistent => HostGrantDecision::GrantPersistent,
        PermissionDecisionKind::Prompt => HostGrantDecision::Prompt,
        PermissionDecisionKind::Deny => HostGrantDecision::Deny,
    }
}

fn permission_commit_info_from(
    state: GrantState,
    handle: Option<PickedHandleInfo>,
    updates: Vec<PermissionProcessUpdateInfo>,
) -> PermissionCommitInfo {
    PermissionCommitInfo {
        state: grant_state_kind(state),
        persistence: grant_persistence_kind(state),
        handle,
        updates,
    }
}

fn space_binding_info_from(binding: &SpaceBinding) -> SpaceBindingInfo {
    match binding {
        SpaceBinding::All => SpaceBindingInfo::All,
        SpaceBinding::Selected(_) => SpaceBindingInfo::Selected {
            space_hexes: binding.selected_space_hexes(),
        },
    }
}

fn space_binding_from_info(info: &SpaceBindingInfo) -> Result<SpaceBinding, FsError> {
    match info {
        SpaceBindingInfo::All => Ok(SpaceBinding::All),
        SpaceBindingInfo::Selected { space_hexes } => SpaceBinding::from_parts(false, space_hexes),
    }
}

fn subject_grant_item_cap(
    cap: GrantedCapability,
    state: GrantState,
    space_binding: Option<&SpaceBinding>,
) -> SubjectGrantItemInfo {
    let sb = match &cap {
        GrantedCapability::Fs(crate::runtime_services::manifest::FsGrant::Space(_)) => Some(
            space_binding
                .map(space_binding_info_from)
                .unwrap_or(SpaceBindingInfo::All),
        ),
        _ => None,
    };
    SubjectGrantItemInfo {
        target: PermissionTargetInput::Capability { key: cap.to_key() },
        state: grant_state_kind(state),
        persistence: grant_persistence_kind(state),
        handle: None,
        space_binding: sb,
    }
}

fn parse_package_ref_key_display(raw: &str) -> (String, Option<String>) {
    if let Some(id) = raw.strip_prefix("bundled:") {
        return (id.to_owned(), None);
    }
    if let Some(rest) = raw.strip_prefix("origin:")
        && let Some((hex_part, id)) = rest.split_once(':')
    {
        return (id.to_owned(), Some(hex_part.to_owned()));
    }
    (raw.to_owned(), None)
}
