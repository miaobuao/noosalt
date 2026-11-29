use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{
    AccessDomainId, BlobCompressionPolicy, BlobWriteSessionId, FabricFacade, ObjectId, Role,
    SpaceId,
};
use serde::{Deserialize, Serialize};
use space_vfs::{
    DevBackend, HandleId, MemoryBackend, MountInfo, Namespace, ReadOnlyBackend, ScopedFuture,
    SingleFileBackend, StaticTreeBackend, SubtreeBackend, VfsBackend, VfsError, VfsFileTip,
    VfsFileVersion, VfsLogEvent, VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection,
    VfsLogReadPage, VfsNodeKind, VfsPath, VfsReadChunk, VfsSegment,
};
use tokio::sync::Mutex;

use super::bindings::{
    BindingEntry, BindingMatchKind, BindingScope, clear_binding, is_local_only_binding,
    list_bindings, normalize_binding_key, purge_all_space_bindings_for_package,
    purge_global_bindings_for_package, resolve_contract_binding, set_binding,
};
use super::content_type::sniff_content_type;
use super::grants::{
    GrantPersistence, GrantState, GrantStore, GrantTarget, HandleGrant, HandleResourceKind,
    HostGrantDecision, HttpEndpointGrant, HttpEndpointScheme, PendingApprovalKind, ResourceRef,
    SubjectKey, derive_space_handle_id, normalize_endpoint_host, sanitize_handle_display_name,
    validate_handle_id,
};
use super::instances::{
    CompleteResumeOutcome, HideDuringResumeOutcome, InstanceCloseReason, InstanceRegistry,
    LaunchOrigin, MatchExistingOutcome, SessionSnapshot, SpecifiedTargetMeta,
    VisibleResumeOutcome, WmEvent,
};
use super::manifest::{
    Actor, ApprovedMount, CONTRACT_SURFACE_WM, ContextDomain, DomainKind, GrantedCapability,
    IoGrant, KernelContract, LaunchType, PackageRef, RequestedMount, SpaceMountGrant, SpaceScope,
    SpaceTreeNode, SpaceTreeNodeKind, UnitActivation, UnitKind, UnitSpec, UnitSubject, UnitTrigger,
    VfsGrant, VfsMountMode, collect_tree_entries, guess_bundle_mime, http_host_matches_pattern,
    load_safe_icon_data_url, parse_capability_set, topic_pattern_matches, validate_app_mount_point,
    validate_capability_invariants, validate_event_topic, validate_package_id,
};
use super::model::{
    DomainKindInfo, HttpHostPolicyDecision, PermissionCommitInfo, PermissionDecisionKind,
    PermissionPersistenceKind, PermissionProcessUpdateInfo, PermissionQueryInfo,
    PermissionRequestOutcomeInfo, PermissionStateKind, PermissionTargetInput, PickedHandleInfo,
    PickedHandleOutcomeInfo, ServiceProviderCandidateInfo, SpacePickerEntryInfo,
    SubjectGrantItemInfo, SubjectPermissionsInfo, UnitKindInfo, VfsMountInfo,
};
use super::open::{
    OpenDecision, OpenHandlerCandidate, OpenResolution, OpenResolveRequest, resolve_open_candidates,
};
use super::package::{
    PackageAvailabilityScope, PackageSourceLocator, PackageSummary, ResolvedRunnablePackage,
    UpdateIfNotExpandedOutcome, inspect_source_package, install_from_source,
    is_package_installed_in_any_space, list_installed_packages, list_installed_unit_sources,
    parse_source_package_path, parse_space_id_hex, ready_personal_space,
    resolve_bundled_contract_provider, resolve_cold_boot_global_package,
    resolve_installed_contract_provider, resolve_runnable_package, resolve_uninstall_source,
    uninstall_package, update_if_not_expanded,
};
use super::sys_tree::SysTree;
use crate::projectors::NodeKind;
use crate::vfs::{
    LocalFsBackend, SpaceResourceBackend, SpaceStreamingWriteTarget, SpaceVfsBackend,
    anchor_files_subpath, ensure_app_data_dir, ensure_etc_members_layout, map_fabric_err,
    resolve_app_data_dir,
};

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
    pub action: String,
    pub writable: bool,
}

type ResolvedSpaceMountWithEpoch = (Arc<SpaceVfsBackend>, VfsPath, u64);

enum BoundOpenSource {
    Space {
        space_path: VfsPath,
        space_backend: Arc<SpaceVfsBackend>,
        resource: Arc<SpaceResourceBackend>,
    },
    NonSpace,
}

struct BoundOpenFile {
    file_vfs_path: VfsPath,
    source: BoundOpenSource,
    target_info: OpenTargetInfo,
}

#[derive(Clone)]
struct BoundSpaceMount {
    backend: Arc<SpaceVfsBackend>,
    mount_point: String,
    space_subpath: String,
    writable: bool,
}

type ExistingOpenHandle = (Arc<AppProcess>, OpenTargetInfo);

pub const SAVE_AS_HEADER_SNIFF_BYTES: usize = 4096;

pub enum ProcessStreamingWriteTarget {
    Space {
        space_backend: Arc<SpaceVfsBackend>,
        stream: Box<SpaceStreamingWriteTarget>,
        mount_revocation_epoch: u64,
    },
    NonSpaceBuffered {
        vfs_path: VfsPath,
        mount_revocation_epoch: u64,
        buffer: Vec<u8>,
    },
}

impl ProcessStreamingWriteTarget {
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

    pub fn session_id(&self) -> Option<BlobWriteSessionId> {
        match self {
            Self::Space { stream, .. } => Some(stream.session_id()),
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
                    .feed_streaming_write_chunk(stream, chunk)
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

    /// Consumes this streaming target by value to commit it, preventing double-commit or post-commit reuse.
    pub async fn commit(self, proc_ref: &AppProcess) -> Result<Option<String>, VfsError> {
        if let Err(err) = proc_ref.verify_streaming_epoch(self.mount_revocation_epoch()) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort abort of invalidated streaming write after mount epoch change"
            )]
            let _ = self.abort().await;
            return Err(err);
        }
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend
                .commit_streaming_write(*stream)
                .await
                .map(Some),
            Self::NonSpaceBuffered {
                vfs_path, buffer, ..
            } => {
                proc_ref.namespace.write(&vfs_path, &buffer).await?;
                Ok(None)
            }
        }
    }

    /// Consumes this streaming target by value to abort it, preventing post-abort reuse.
    pub async fn abort(self) -> Result<(), VfsError> {
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend.abort_streaming_write(*stream).await,
            Self::NonSpaceBuffered { .. } => Ok(()),
        }
    }
}

pub struct SaveAsStreamTarget {
    pub target_space: SpaceId,
    pub space_backend: Arc<SpaceVfsBackend>,
    pub target_space_path: VfsPath,
    pub file_name: VfsSegment,
    pub stream: SpaceStreamingWriteTarget,
    pub header_preview: Vec<u8>,
}

impl SaveAsStreamTarget {
    pub fn capture_header_bytes(&mut self, chunk: &[u8]) {
        if self.header_preview.len() >= SAVE_AS_HEADER_SNIFF_BYTES {
            return;
        }
        let remaining = SAVE_AS_HEADER_SNIFF_BYTES - self.header_preview.len();
        let take = remaining.min(chunk.len());
        self.header_preview.extend_from_slice(&chunk[..take]);
    }

    pub async fn abort(self) -> Result<(), VfsError> {
        self.space_backend.abort_streaming_write(self.stream).await
    }
}

enum BindFileSource {
    Space {
        space_path: VfsPath,
        space_backend: Arc<SpaceVfsBackend>,
        resource: Arc<SpaceResourceBackend>,
    },
    NonSpace {
        backend: Arc<dyn VfsBackend>,
        backend_path: VfsPath,
    },
}

struct BindSingleFileParams<'a> {
    source: BindFileSource,
    display_path: String,
    file_name: &'a VfsSegment,
    mime: String,
    action: &'a str,
    writable: bool,
}

fn narrow_unit_mounts(
    approved_mounts: &[ApprovedMount],
    requested_mounts: &[RequestedMount],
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

/// Narrow a package strictly to the specified `UnitSpec` so each unit runs with only its own
/// declared capabilities, mounts, and entrypoint.
fn narrow_package_to_unit(
    pkg: &mut ResolvedRunnablePackage,
    unit: UnitSpec,
) -> Result<UnitSpec, VfsError> {
    let unit_caps = unit.capability_keys();
    let allowed_unit_caps: BTreeSet<&str> = unit_caps.iter().map(String::as_str).collect();
    pkg.approved_capabilities
        .retain(|cap| allowed_unit_caps.contains(cap.as_str()));
    pkg.approved_mounts = narrow_unit_mounts(&pkg.approved_mounts, &unit.requested_mounts())?;
    pkg.manifest.entry = unit.entry.clone();
    pkg.manifest.ui_kit = unit.ui_kit;
    pkg.manifest.launch_type = unit.launch_type;
    Ok(unit)
}

/// Narrow a GUI Surface process strictly to its target `Surface` Unit's declared
/// capabilities and requested mounts so a Surface never inherits Service/Oneshot unit privileges.
fn narrow_package_to_surface_unit(
    pkg: &mut ResolvedRunnablePackage,
    target_unit_id: Option<&str>,
) -> Result<UnitSpec, VfsError> {
    let unit = match target_unit_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(uid) => pkg
            .manifest
            .unit(uid)
            .filter(|u| u.kind == UnitKind::Surface)
            .cloned()
            .ok_or(VfsError::PermissionDenied)?,
        None => pkg
            .manifest
            .units
            .iter()
            .find(|u| u.kind == UnitKind::Surface)
            .cloned()
            .ok_or(VfsError::PermissionDenied)?,
    };
    narrow_package_to_unit(pkg, unit)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: super::manifest::LocalizedText,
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
    pub name: super::manifest::LocalizedText,
    pub icon_data_url: Option<String>,
    #[serde(default)]
    pub scope: DomainKind,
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
        space_path: VfsPath,
        space_backend: Arc<SpaceVfsBackend>,
        source_resource: Option<Arc<SpaceResourceBackend>>,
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

enum ResolvedOpenHandle {
    Space {
        res: Arc<SpaceResourceBackend>,
        space_backend: Arc<SpaceVfsBackend>,
    },
    NonSpace,
    NotOpenHandle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralObjectBinding {
    pub domain: AccessDomainId,
    pub object: ObjectId,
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

#[derive(Clone, Debug)]
pub struct ResolvedUserlandProvider {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref: PackageRef,
    pub manifest_scope: DomainKind,
    pub unit: UnitSpec,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferredHandleMount {
    pub handle_id: String,
    pub path: String,
    pub display_name: String,
    pub kind: HandleResourceKind,
    pub writable: bool,
    pub receiver_mounts: Vec<VfsMountInfo>,
}

enum ResolvedTransferTarget {
    Space {
        resource: ResourceRef,
        display_name: String,
        writable: bool,
    },
    SnapshotFile {
        display_name: String,
        bytes: Vec<u8>,
    },
}

pub struct AppProcess {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub actor: Actor,
    pub context_domain: ContextDomain,
    pub domain_kind: DomainKind,
    pub manifest_scope: DomainKind,
    pub package_ref: PackageRef,
    pub package_revision_hex: String,
    pub unit_id: String,
    pub unit_kind: UnitKind,
    pub unit_exported: bool,
    pub unit_provides: Vec<String>,
    pub space: Option<SpaceId>,
    pub source_space: Option<SpaceId>,
    pub app_id: String,
    pub name: super::manifest::LocalizedText,
    pub safe_mode: bool,
    pub namespace: Arc<Namespace>,
    space_mounts: RwLock<Vec<BoundSpaceMount>>,
    open_handles: RwLock<Vec<BoundOpenFile>>,
    durable_handles: RwLock<BTreeMap<String, HandleGrant>>,
    declared_capabilities: BTreeSet<GrantedCapability>,
    capabilities: RwLock<BTreeSet<GrantedCapability>>,
    next_handle_seq: AtomicU64,
}

fn http_hosts_in(caps: &BTreeSet<GrantedCapability>) -> Vec<String> {
    caps.iter()
        .filter_map(|c| match c {
            GrantedCapability::Io(IoGrant::Http(pat)) => Some(pat.as_pattern_string()),
            _ => None,
        })
        .collect()
}

impl AppProcess {
    pub fn unit_subject(&self) -> UnitSubject {
        UnitSubject {
            actor: self.actor,
            context_domain: self.context_domain,
            package_ref: self.package_ref.clone(),
            unit_id: self.unit_id.clone(),
        }
    }

    pub fn subject_key(&self) -> SubjectKey {
        SubjectKey::from_unit_subject(&self.unit_subject())
    }

    pub fn http_hosts(&self) -> Vec<String> {
        let Ok(caps) = self.capabilities.read() else {
            return Vec::new();
        };
        http_hosts_in(&caps)
    }

    pub fn declared_capabilities(&self) -> &BTreeSet<GrantedCapability> {
        &self.declared_capabilities
    }

    pub fn capability_set_snapshot(&self) -> BTreeSet<GrantedCapability> {
        self.capabilities
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn has_capability(&self, capability: &GrantedCapability) -> bool {
        let Ok(caps) = self.capabilities.read() else {
            return false;
        };
        caps.iter()
            .any(|held| capability.is_runtime_granted_by(held))
    }

    pub fn has_kernel_contract(&self, contract: KernelContract) -> bool {
        self.has_capability(&GrantedCapability::kernel_srv(contract))
    }

    pub fn has_http_egress(&self) -> bool {
        let Ok(caps) = self.capabilities.read() else {
            return false;
        };
        caps.iter()
            .any(|c| matches!(c, GrantedCapability::Io(IoGrant::Http(_))))
    }

    pub fn vfs_mount_mode(
        &self,
        scope: SpaceScope,
        node: SpaceTreeNodeKind,
    ) -> Option<VfsMountMode> {
        let Ok(caps) = self.capabilities.read() else {
            return None;
        };
        vfs_mount_mode_in(&caps, scope, node)
    }

    pub fn has_vfs_mount(
        &self,
        scope: SpaceScope,
        node: SpaceTreeNode,
        require_writable: bool,
    ) -> bool {
        let mode = if require_writable {
            VfsMountMode::Rw
        } else {
            VfsMountMode::Ro
        };
        self.has_capability(&GrantedCapability::vfs_space(scope, node, mode))
    }

    pub fn all_spaces_mount_grants(&self) -> Vec<(SpaceTreeNodeKind, VfsMountMode)> {
        let Ok(caps) = self.capabilities.read() else {
            return Vec::new();
        };
        all_spaces_mount_grants_in(&caps)
    }

    pub fn has_any_domain_read(&self) -> bool {
        self.has_kernel_contract(KernelContract::DomainsChildrenRead)
    }

    pub fn has_pkg_read(&self) -> bool {
        self.has_kernel_contract(KernelContract::PkgRead)
    }

    pub fn has_pkg_manage(&self) -> bool {
        self.has_kernel_contract(KernelContract::PkgManage)
    }

    pub fn has_security_action(&self, contract: KernelContract) -> bool {
        matches!(
            contract,
            KernelContract::PortalSecuritySpace | KernelContract::PortalSecurityAccount
        ) && self.has_kernel_contract(contract)
    }

    pub fn capabilities(&self) -> Vec<String> {
        let Ok(caps) = self.capabilities.read() else {
            return Vec::new();
        };
        caps.iter().map(GrantedCapability::to_key).collect()
    }

    pub fn require_space(&self) -> Result<SpaceId, VfsError> {
        self.space.ok_or(VfsError::PermissionDenied)
    }

    pub fn has_domain_mount(&self, domain: AccessDomainId, require_writable: bool) -> bool {
        if self.namespace.is_invalidated() {
            return false;
        }
        let Ok(mounts) = self.space_mounts.read() else {
            return false;
        };
        mounts
            .iter()
            .any(|m| m.backend.domain() == domain && (!require_writable || m.writable))
    }

    fn resolve_open_handle(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<ResolvedOpenHandle, VfsError> {
        let handles = self
            .open_handles
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        for h in handles.iter() {
            if &h.file_vfs_path == vfs_path {
                if require_writable && !h.target_info.writable {
                    return Err(VfsError::ReadOnly);
                }
                return Ok(match &h.source {
                    BoundOpenSource::Space {
                        space_backend,
                        resource,
                        ..
                    } => ResolvedOpenHandle::Space {
                        res: Arc::clone(resource),
                        space_backend: Arc::clone(space_backend),
                    },
                    BoundOpenSource::NonSpace => ResolvedOpenHandle::NonSpace,
                });
            }
        }
        Ok(ResolvedOpenHandle::NotOpenHandle)
    }

    fn resolve_space_mount_with_epoch(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<ResolvedSpaceMountWithEpoch, VfsError> {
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
                    return match &h.source {
                        BoundOpenSource::Space {
                            space_path,
                            space_backend,
                            ..
                        } => Ok((Arc::clone(space_backend), space_path.clone(), epoch)),
                        BoundOpenSource::NonSpace => Err(VfsError::NotFound),
                    };
                }
            }
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        let epoch = self.namespace.mount_revocation_epoch();
        let mut best: Option<(usize, &BoundSpaceMount, VfsPath)> = None;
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

    pub fn resolve_space_mount(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<(Arc<SpaceVfsBackend>, VfsPath), VfsError> {
        self.resolve_space_mount_with_epoch(vfs_path, require_writable)
            .map(|(backend, path, _)| (backend, path))
    }

    pub async fn resolve_ephemeral_binding(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<EphemeralObjectBinding, VfsError> {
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
                    return match &h.source {
                        BoundOpenSource::Space { resource, .. } => Ok(EphemeralObjectBinding {
                            domain: resource.domain(),
                            object: resource.object(),
                            expected_space_path: None,
                            mount_revocation_epoch: epoch,
                        }),
                        BoundOpenSource::NonSpace => Err(VfsError::PermissionDenied),
                    };
                }
            }
        }
        let (space_backend, space_path, mount_revocation_epoch) =
            self.resolve_space_mount_with_epoch(vfs_path, require_writable)?;
        let resolved = space_backend.resolve_object_ref(&space_path).await?;
        if resolved.kind == NodeKind::Dir {
            return Err(VfsError::IsADirectory);
        }
        Ok(EphemeralObjectBinding {
            domain: resolved.domain,
            object: resolved.object,
            expected_space_path: Some(space_path),
            mount_revocation_epoch,
        })
    }

    pub fn verify_ephemeral_binding_with_epoch(
        &self,
        vfs_path: &VfsPath,
        expected_space_path: Option<&VfsPath>,
        expected_domain: AccessDomainId,
        expected_object: ObjectId,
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
                            && matches!(
                                &h.source,
                                BoundOpenSource::Space { resource, .. }
                                if resource.domain() == expected_domain && resource.object() == expected_object
                            )
                    })
                    .then_some(epoch)
            }
            Some(exp_space_path) => self
                .resolve_space_mount_with_epoch(vfs_path, false)
                .ok()
                .and_then(|(sb, cur, epoch)| {
                    (sb.domain() == expected_domain && &cur == exp_space_path).then_some(epoch)
                }),
        }
    }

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
                    && let BoundOpenSource::Space {
                        space_path,
                        space_backend,
                        resource,
                    } = &h.source
                {
                    return Ok(ResolvedCallerSource::Space {
                        space_path: space_path.clone(),
                        space_backend: Arc::clone(space_backend),
                        source_resource: Some(Arc::clone(resource)),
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
        let mut best: Option<(usize, &BoundSpaceMount, VfsPath)> = None;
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
            let display_path = if rel.is_root() {
                matched.mount_point.clone()
            } else {
                format!("{}{}", matched.mount_point, rel.as_str())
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
        self.namespace.open(path, writable).await.map(HandleId::get)
    }

    pub async fn vfs_read_handle_range(
        &self,
        handle_id: u64,
        offset: u64,
        len: u64,
    ) -> Result<VfsReadChunk, VfsError> {
        let handle = HandleId::new(handle_id)
            .ok_or_else(|| VfsError::InvalidInput("handle_id must be non-zero".into()))?;
        self.namespace.read_handle_range(handle, offset, len).await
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
        let handle = HandleId::new(handle_id)
            .ok_or_else(|| VfsError::InvalidInput("handle_id must be non-zero".into()))?;
        self.namespace.close_handle(handle)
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
    ) -> Result<ProcessStreamingWriteTarget, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let epoch = self.namespace.mount_revocation_epoch();
        match self.resolve_open_handle(vfs_path, true)? {
            ResolvedOpenHandle::Space { res, space_backend } => {
                let stream = res
                    .begin_streaming_write(expected_version_hex, BlobCompressionPolicy::default())
                    .await?;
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
                    .begin_streaming_write(
                        &space_path,
                        expected_version_hex,
                        BlobCompressionPolicy::default(),
                    )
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

    pub async fn vfs_create_log(&self, path: &VfsPath, flags: VfsLogFlags) -> Result<(), VfsError> {
        self.namespace.create_log(path, flags).await
    }

    pub async fn vfs_append_log(
        &self,
        path: &VfsPath,
        body: &[u8],
    ) -> Result<VfsLogEvent, VfsError> {
        self.namespace.append_log(path, body).await
    }

    pub async fn vfs_mutate_log(
        &self,
        path: &VfsPath,
        owner_hex: &str,
        nonce_hex: &str,
        parent_record_hexes: &[String],
        op: VfsLogMutationOp,
    ) -> Result<String, VfsError> {
        self.namespace
            .mutate_log(path, owner_hex, nonce_hex, parent_record_hexes, op)
            .await
    }

    pub async fn vfs_read_log(
        &self,
        path: &VfsPath,
        cursor: Option<&str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> Result<VfsLogReadPage, VfsError> {
        self.namespace
            .read_log(path, cursor, limit, direction)
            .await
    }

    fn bind_single_file_handle(
        &self,
        params: BindSingleFileParams<'_>,
    ) -> Result<OpenTargetInfo, VfsError> {
        let seq = self.next_handle_seq.fetch_add(1, Ordering::Relaxed);
        let handle_id = format!("h{seq}");
        let mount_point = VfsPath::parse(&format!("/open/{handle_id}"))?;
        let file_vfs_path = mount_point.join_validated_segment(params.file_name);
        // `SpaceResourceBackend` already presents a root directory containing `file_name`!
        let (mount_backend, bound_source): (Arc<dyn VfsBackend>, BoundOpenSource) =
            match params.source {
                BindFileSource::Space {
                    space_path,
                    space_backend,
                    resource,
                } => (
                    Arc::clone(&resource) as Arc<dyn VfsBackend>,
                    BoundOpenSource::Space {
                        space_path,
                        space_backend,
                        resource,
                    },
                ),
                BindFileSource::NonSpace {
                    backend,
                    backend_path,
                } => (
                    Arc::new(SingleFileBackend::new(
                        backend,
                        backend_path,
                        params.file_name.as_str(),
                        params.writable,
                    )?),
                    BoundOpenSource::NonSpace,
                ),
            };
        self.namespace.bind(
            mount_point,
            mount_backend,
            params.writable,
            format!("open:{}", params.file_name),
        )?;
        let target_info = OpenTargetInfo {
            handle_id,
            path: file_vfs_path.as_str().to_owned(),
            display_path: params.display_path,
            name: params.file_name.as_str().to_owned(),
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
            source: bound_source,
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

fn vfs_mount_mode_in(
    caps: &BTreeSet<GrantedCapability>,
    scope: SpaceScope,
    node_kind: SpaceTreeNodeKind,
) -> Option<VfsMountMode> {
    let mut best: Option<VfsMountMode> = None;
    for cap in caps {
        if let GrantedCapability::Vfs(VfsGrant::Space(g)) = cap
            && g.scope == scope
            && g.node.kind() == node_kind
        {
            best = Some(match best {
                Some(prev) => prev.max(g.mode),
                None => g.mode,
            });
        }
    }
    best
}

fn all_spaces_mount_grants_in(
    caps: &BTreeSet<GrantedCapability>,
) -> Vec<(SpaceTreeNodeKind, VfsMountMode)> {
    let mut by_part: BTreeMap<SpaceTreeNodeKind, VfsMountMode> = BTreeMap::new();
    for cap in caps {
        if let GrantedCapability::Vfs(VfsGrant::Space(SpaceMountGrant {
            scope: SpaceScope::All,
            node,
            mode,
        })) = cap
        {
            by_part
                .entry(node.kind())
                .and_modify(|prev| *prev = (*prev).max(*mode))
                .or_insert(*mode);
        }
    }
    if let Some(&root_mode) = by_part.get(&SpaceTreeNodeKind::Root) {
        return vec![(SpaceTreeNodeKind::Root, root_mode)];
    }
    by_part.into_iter().collect()
}

fn all_spaces_mount_point(space: SpaceId, node: SpaceTreeNodeKind) -> String {
    let sp_hex = hex::encode(space.as_bytes());
    match node {
        SpaceTreeNodeKind::Root => format!("/spaces/{sp_hex}"),
        SpaceTreeNodeKind::Files => format!("/spaces/{sp_hex}/files"),
        SpaceTreeNodeKind::OwnData => format!("/spaces/{sp_hex}/data"),
        SpaceTreeNodeKind::Apps => format!("/spaces/{sp_hex}/apps"),
        SpaceTreeNodeKind::Members => format!("/spaces/{sp_hex}/etc/members"),
    }
}

fn all_spaces_label_prefix(node: SpaceTreeNodeKind) -> &'static str {
    match node {
        SpaceTreeNodeKind::Root => "spaces-root",
        SpaceTreeNodeKind::Files => "spaces-files",
        SpaceTreeNodeKind::OwnData => "spaces-data",
        SpaceTreeNodeKind::Apps => "spaces-apps",
        SpaceTreeNodeKind::Members => "spaces-etc-members",
    }
}

/// Unified root-slicing helper: all Space partition mounts derive from the same
/// domain-root backend (`SpaceVfsBackend::for_space`) by slicing an optional
/// partition subtree and optionally sealing it read-only.
fn slice_backend_subtree(
    root_backend: Arc<dyn VfsBackend>,
    subpath: Option<VfsPath>,
    writable: bool,
) -> Arc<dyn VfsBackend> {
    let sliced: Arc<dyn VfsBackend> = match subpath {
        Some(sub) if !sub.is_root() => Arc::new(SubtreeBackend::new(root_backend, sub)),
        _ => root_backend,
    };
    if writable {
        sliced
    } else {
        Arc::new(ReadOnlyBackend::new(sliced))
    }
}

fn parse_whatwg_ipv4_number(raw: &str) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if let Some(hex_part) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return if hex_part.is_empty() {
            Some(0)
        } else {
            u32::from_str_radix(hex_part, 16).ok()
        };
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return u32::from_str_radix(&raw[1..], 8).ok();
    }
    raw.parse::<u32>().ok()
}

pub(crate) fn assemble_whatwg_ipv4_parts(parts: &[u32]) -> Option<std::net::Ipv4Addr> {
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let last_idx = parts.len() - 1;
    for &n in &parts[..last_idx] {
        if n > 255 {
            return None;
        }
    }
    let last_limit: u64 = 1u64 << (8 * (5 - parts.len()));
    let last_val = u64::from(parts[last_idx]);
    if last_val >= last_limit {
        return None;
    }
    let mut ipv4: u32 = parts[last_idx];
    for (idx, &n) in parts[..last_idx].iter().enumerate() {
        ipv4 |= n << (8 * (3 - idx));
    }
    Some(std::net::Ipv4Addr::from(ipv4))
}

pub(crate) fn parse_whatwg_ipv4_literal(host: &str) -> Option<std::net::Ipv4Addr> {
    let mut nums = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= nums.len() {
            return None;
        }
        nums[count] = parse_whatwg_ipv4_number(part)?;
        count += 1;
    }
    assemble_whatwg_ipv4_parts(&nums[..count])
}

pub(crate) fn is_non_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // "this network" 0.0.0.0/8 (includes 0.0.0.0)
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmark 198.18.0.0/15
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // reserved 240.0.0.0/4
}

pub(crate) fn is_non_public_ipv6(v6: std::net::Ipv6Addr) -> bool {
    let s = v6.segments();
    // 6to4 (2002::/16): inspect the embedded IPv4 address in segments 1..=2.
    if s[0] == 0x2002 {
        let embedded = std::net::Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        return is_non_public_ipv4(embedded);
    }
    // Strict public global-unicast allowlist (2000::/3 excluding 2001:db8::/32 documentation
    // and 2001:0000::/32 Teredo), rejecting IPv4-compatible, IPv4-mapped, IPv4-translated,
    // NAT64, discard, site-local, ULA, link-local, loopback, and multicast.
    let is_public_global =
        (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000));
    !is_public_global
}

pub fn is_loopback_or_private_literal(host: &str) -> bool {
    let mut norm = host.trim().to_ascii_lowercase();
    if norm.starts_with('[') && norm.ends_with(']') {
        norm = norm[1..norm.len() - 1].to_owned();
    }
    if let Some((before_zone, _)) = norm.split_once('%') {
        norm = before_zone.to_owned();
    }
    while norm.ends_with('.') {
        norm.pop();
    }
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = norm.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_non_public_ipv4(v4),
            std::net::IpAddr::V6(v6) => is_non_public_ipv6(v6),
        };
    }
    if let Some(v4) = parse_whatwg_ipv4_literal(&norm) {
        return is_non_public_ipv4(v4);
    }
    false
}

pub struct ProcessManager {
    fabric: Arc<dyn FabricFacade>,
    sys: Arc<SysTree>,
    local_fs: Arc<LocalFsBackend>,
    grants: Arc<GrantStore>,
    processes: RwLock<BTreeMap<u64, Arc<AppProcess>>>,
    next_pid: AtomicU64,
    registry_lock: Mutex<()>,
    instances: RwLock<InstanceRegistry>,
}

impl ProcessManager {
    pub fn with_sys_tree(fabric: Arc<dyn FabricFacade>, sys: Arc<SysTree>) -> Self {
        let local_fs = Arc::new(LocalFsBackend::for_user_local(Arc::clone(&fabric)));
        let grants = Arc::new(GrantStore::new(Arc::clone(&local_fs)));
        Self {
            fabric,
            sys,
            local_fs,
            grants,
            processes: RwLock::new(BTreeMap::new()),
            next_pid: AtomicU64::new(1),
            registry_lock: Mutex::new(()),
            instances: RwLock::new(InstanceRegistry::new()),
        }
    }

    pub fn grant_store(&self) -> &Arc<GrantStore> {
        &self.grants
    }

    pub fn new(fabric: Arc<dyn FabricFacade>, sys: Arc<StaticTreeBackend>) -> Self {
        Self::with_sys_tree(fabric, Arc::new(SysTree::from_static(sys)))
    }

    pub fn sys_tree(&self) -> &Arc<SysTree> {
        &self.sys
    }

    pub fn sys_backend(&self) -> &Arc<dyn VfsBackend> {
        self.sys.backend()
    }

    async fn space_is_ready(&self, space: SpaceId) -> bool {
        self.fabric
            .domain_info(space.default_domain())
            .await
            .ok()
            .flatten()
            .is_some_and(|info| info.crypto_ready && !info.domain_roots.is_empty())
    }

    async fn list_ready_root_spaces_with_access(
        &self,
    ) -> Result<Vec<(SpaceId, bool, bool)>, VfsError> {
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
                let files_writable = matches!(info.local_role, Some(role) if role.can_edit());
                let apps_writable = matches!(info.local_role, Some(Role::Owner | Role::Manager));
                ready.push((SpaceId::from_domain(domain), files_writable, apps_writable));
            }
        }
        ready.sort_by_key(|(sp, _, _)| *sp);
        Ok(ready)
    }

    async fn prepare_all_spaces_partition_mount(
        &self,
        sp: SpaceId,
        node: SpaceTreeNodeKind,
        writable: bool,
        data_key: &str,
    ) -> Result<Option<(VfsPath, Arc<dyn VfsBackend>, bool, String, BoundSpaceMount)>, VfsError>
    {
        let mp_str = all_spaces_mount_point(sp, node);
        let mp = VfsPath::parse(&mp_str)?;
        let sp_hex = hex::encode(sp.as_bytes());
        let label = format!("{}:{sp_hex}", all_spaces_label_prefix(node));

        match node {
            SpaceTreeNodeKind::OwnData => {
                let resolved_data =
                    match resolve_app_data_dir(&self.fabric, sp.default_domain(), data_key).await {
                        Ok(Some(res)) => Some(res),
                        Ok(None) if writable => {
                            match ensure_app_data_dir(&self.fabric, sp.default_domain(), data_key)
                                .await
                            {
                                Ok(res) => Some(res),
                                Err(VfsError::ReadOnly | VfsError::PermissionDenied) => None,
                                Err(e) => return Err(e),
                            }
                        }
                        Ok(None) | Err(_) => None,
                    };
                if let Some(res) = resolved_data {
                    let data_backend = Arc::new(SpaceVfsBackend::new(
                        Arc::clone(&self.fabric),
                        sp.default_domain(),
                        res.primary_object_id,
                    ));
                    let mount_backend: Arc<dyn VfsBackend> = if writable {
                        Arc::clone(&data_backend) as Arc<dyn VfsBackend>
                    } else {
                        Arc::new(ReadOnlyBackend::new(
                            Arc::clone(&data_backend) as Arc<dyn VfsBackend>
                        ))
                    };
                    Ok(Some((
                        mp,
                        mount_backend,
                        writable,
                        label,
                        BoundSpaceMount {
                            backend: data_backend,
                            mount_point: mp_str,
                            space_subpath: "/".to_owned(),
                            writable,
                        },
                    )))
                } else {
                    let space_backend =
                        Arc::new(SpaceVfsBackend::for_space(Arc::clone(&self.fabric), sp));
                    let sub_str = format!("/data/{data_key}");
                    let sub_path = VfsPath::parse(&sub_str)?;
                    let mount_backend: Arc<dyn VfsBackend> =
                        Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
                            Arc::clone(&space_backend) as Arc<dyn VfsBackend>,
                            sub_path,
                        ))));
                    Ok(Some((
                        mp,
                        mount_backend,
                        false,
                        label,
                        BoundSpaceMount {
                            backend: space_backend,
                            mount_point: mp_str,
                            space_subpath: sub_str,
                            writable: false,
                        },
                    )))
                }
            }
            SpaceTreeNodeKind::Root
            | SpaceTreeNodeKind::Files
            | SpaceTreeNodeKind::Apps
            | SpaceTreeNodeKind::Members => {
                if node == SpaceTreeNodeKind::Members && writable {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort layout initialization before mounting writable etc/members"
                    )]
                    let _ = ensure_etc_members_layout(&self.fabric, sp.default_domain()).await;
                }
                let sub_str = match node {
                    SpaceTreeNodeKind::Root => "/",
                    SpaceTreeNodeKind::Files => "/files",
                    SpaceTreeNodeKind::Apps => "/apps",
                    SpaceTreeNodeKind::Members => "/etc/members",
                    SpaceTreeNodeKind::OwnData => return Ok(None),
                };
                let sub_path = VfsPath::parse(sub_str)?;
                let space_backend =
                    Arc::new(SpaceVfsBackend::for_space(Arc::clone(&self.fabric), sp));
                let mount_backend = slice_backend_subtree(
                    Arc::clone(&space_backend) as Arc<dyn VfsBackend>,
                    (!sub_path.is_root()).then_some(sub_path),
                    writable,
                );
                Ok(Some((
                    mp,
                    mount_backend,
                    writable,
                    label,
                    BoundSpaceMount {
                        backend: space_backend,
                        mount_point: mp_str,
                        space_subpath: sub_str.to_owned(),
                        writable,
                    },
                )))
            }
        }
    }

    async fn bind_all_spaces_partition_mount(
        &self,
        ns: &Namespace,
        sm: &mut Vec<BoundSpaceMount>,
        sp: SpaceId,
        node: SpaceTreeNodeKind,
        writable: bool,
        data_key: &str,
    ) -> Result<(), VfsError> {
        if let Some((mp, mount_backend, eff_writable, label, bound)) = self
            .prepare_all_spaces_partition_mount(sp, node, writable, data_key)
            .await?
        {
            ns.bind(mp, mount_backend, eff_writable, label)?;
            sm.push(bound);
        }
        Ok(())
    }

    /// Synchronizes `/spaces/<spaceHex>/{files,data,apps,etc/members}` mounts on all active
    /// processes holding `vfs:mount(all_spaces, *, *)` grants.
    /// Returns the PIDs whose mount table changed so callers can prune ephemeral/streaming state.
    pub async fn refresh_cross_space_mounts(&self) -> Result<Vec<u64>, VfsError> {
        let targets: Vec<_> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter_map(|p| {
                    if p.namespace.is_invalidated() {
                        return None;
                    }
                    let grants = p.all_spaces_mount_grants();
                    (!grants.is_empty()).then(|| (Arc::clone(p), grants))
                })
                .collect()
        };
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let ready_spaces = self.list_ready_root_spaces_with_access().await?;
        let mut updated_pids = Vec::new();
        for (proc_ref, grants) in targets {
            let data_key = proc_ref.package_ref.domain_local_key();
            let mut desired: BTreeMap<String, (SpaceId, SpaceTreeNodeKind, bool)> = BTreeMap::new();
            for &(node, grant_mode) in &grants {
                for &(sp, files_w, apps_w) in &ready_spaces {
                    let mp_str = all_spaces_mount_point(sp, node);
                    let space_writable = match node {
                        SpaceTreeNodeKind::Root
                        | SpaceTreeNodeKind::Files
                        | SpaceTreeNodeKind::OwnData
                        | SpaceTreeNodeKind::Members => files_w,
                        SpaceTreeNodeKind::Apps => apps_w,
                    };
                    let writable = grant_mode.is_writable() && space_writable;
                    desired.insert(mp_str, (sp, node, writable));
                }
            }

            let mut unchanged: BTreeSet<String> = BTreeSet::new();
            let mut changed = false;
            let mut process_dead = false;
            {
                let mut sm = proc_ref
                    .space_mounts
                    .write()
                    .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;

                let existing_spaces: Vec<(String, bool)> = sm
                    .iter()
                    .filter(|m| m.mount_point.starts_with("/spaces/"))
                    .map(|m| (m.mount_point.clone(), m.writable))
                    .collect();

                for (mp_str, cur_writable) in existing_spaces {
                    match desired.get(&mp_str) {
                        Some(&(_, _, want_writable)) if want_writable == cur_writable => {
                            unchanged.insert(mp_str);
                        }
                        _ => {
                            let mp = VfsPath::parse(&mp_str)?;
                            match proc_ref.namespace.unbind(&mp) {
                                Ok(_) => {
                                    sm.retain(|m| m.mount_point != mp_str);
                                    changed = true;
                                }
                                Err(VfsError::SessionInvalidated) => {
                                    process_dead = true;
                                    break;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
            }
            if process_dead {
                continue;
            }

            let mut to_bind = Vec::new();
            for (mp_str, (sp, partition, writable)) in desired {
                if unchanged.contains(&mp_str) {
                    continue;
                }
                if let Some(prepared) = self
                    .prepare_all_spaces_partition_mount(sp, partition, writable, &data_key)
                    .await?
                {
                    to_bind.push(prepared);
                }
            }

            if !to_bind.is_empty() {
                let mut sm = proc_ref
                    .space_mounts
                    .write()
                    .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
                for (mp, mount_backend, eff_writable, label, bound) in to_bind {
                    match proc_ref
                        .namespace
                        .bind(mp, mount_backend, eff_writable, label)
                    {
                        Ok(()) => {
                            sm.push(bound);
                            changed = true;
                        }
                        Err(VfsError::SessionInvalidated) => {
                            process_dead = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            if changed && !process_dead {
                updated_pids.push(proc_ref.pid);
            }
        }
        Ok(updated_pids)
    }

    pub fn invalidate_all(&self) {
        if let Ok(mut map) = self.processes.write() {
            for proc_ref in map.values() {
                proc_ref.namespace.invalidate();
            }
            map.clear();
        }
        self.grants.clear_all_sessions();
    }

    pub fn process(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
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

    pub fn kill_processes_for_space(&self, space: SpaceId) -> Result<Vec<u64>, VfsError> {
        let domain = space.default_domain();
        let pids: Vec<u64> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| {
                    !p.has_kernel_contract(KernelContract::Wm)
                        && (p.space == Some(space) || p.context_domain == domain)
                })
                .map(|p| p.pid)
                .collect()
        };
        let mut killed = Vec::new();
        for pid in pids {
            killed.extend(self.kill_process(pid)?);
        }
        Ok(killed)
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
                    active_target,
                });
            }
        }
        Ok(out)
    }

    async fn space_is_writable(&self, space: SpaceId) -> Result<bool, VfsError> {
        let info = self
            .fabric
            .domain_info(space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(VfsError::NotFound)?;
        Ok(!info.parent_access_blocked && matches!(info.local_role, Some(role) if role.can_edit()))
    }
}

struct SpawnProcessOptions {
    ppid: Option<u64>,
    kind: ProcessKind,
    unit: UnitSpec,
    can_write_space: bool,
    safe_mode: bool,
}

impl ProcessManager {
    async fn build_and_register_process(
        &self,
        space: Option<SpaceId>,
        pkg: ResolvedRunnablePackage,
        opts: SpawnProcessOptions,
    ) -> Result<(Arc<AppProcess>, LaunchedProcess), VfsError> {
        let SpawnProcessOptions {
            ppid,
            kind,
            unit,
            can_write_space,
            safe_mode,
        } = opts;
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let home_space = SpaceId::personal(actor);
        // Defense-in-depth (uniform across all package origins): `DomainKind::Home` packages
        // may ONLY execute when sourced from Personal Space or explicitly installed with
        // `Global` availability.
        if pkg.manifest.scope == DomainKind::Home
            && pkg.source_space != Some(home_space)
            && pkg.availability != PackageAvailabilityScope::Global
        {
            return Err(VfsError::PermissionDenied);
        }
        let (context_space, context_domain, domain_kind, can_write_context) =
            if pkg.manifest.scope == DomainKind::Home || space.is_none() {
                let home_ready = ready_personal_space(&self.fabric).await?.is_some();
                (
                    home_space,
                    home_space.default_domain(),
                    DomainKind::Home,
                    home_ready,
                )
            } else {
                let s = space.ok_or(VfsError::PermissionDenied)?;
                (s, s.default_domain(), DomainKind::Space, can_write_space)
            };

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let package_ref = pkg.package_ref();
        let unit_id = unit.id.clone();
        let declared_caps = unit.granted_capabilities()?;
        let space_hex = hex::encode(context_space.as_bytes());
        let subject_key = SubjectKey::from_unit_subject(&UnitSubject {
            actor,
            context_domain,
            package_ref: package_ref.clone(),
            unit_id: unit_id.clone(),
        });

        let var_backend = Arc::new(LocalFsBackend::for_unit_var(
            Arc::clone(&self.fabric),
            actor,
            context_domain,
            package_ref.source_domain(),
            &pkg.app_id,
            &unit_id,
        ));
        let dev_backend = Arc::new(DevBackend::new(pid, &space_hex, &pkg.app_id));

        let mut granted_caps =
            parse_capability_set(pkg.approved_capabilities.iter().map(String::as_str))
                .map_err(|_| VfsError::PermissionDenied)?;
        let grant_snap = self.grants.snapshot_for_subject(&subject_key, None).await?;
        for (cap, state) in &grant_snap.capabilities {
            if !declared_caps.iter().any(|decl| cap.is_covered_by(decl)) {
                continue;
            }
            match state {
                GrantState::Granted { .. } => {
                    granted_caps.insert(cap.clone());
                }
                GrantState::Denied | GrantState::Prompt => {
                    granted_caps.remove(cap);
                }
            }
        }
        validate_capability_invariants(&granted_caps, pkg.manifest.scope)
            .map_err(|_| VfsError::PermissionDenied)?;
        let http_hosts = http_hosts_in(&granted_caps);
        let ns = Arc::new(Namespace::new());

        if granted_caps.iter().any(|g| {
            GrantedCapability::kernel_srv(KernelContract::PkgRead).is_runtime_granted_by(g)
        }) {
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
            format!("var:{}:{unit_id}", pkg.app_id),
        )?;
        ns.bind(VfsPath::parse("/dev")?, dev_backend, true, "dev")?;

        let mut effective_mounts: Vec<BoundSpaceMount> =
            Vec::with_capacity(pkg.approved_mounts.len() + 2);

        // Isolated per-package `/data` backed by `data/<domainLocalKey>` via `explicit_root`:
        if let Some(own_data_mode) =
            vfs_mount_mode_in(&granted_caps, SpaceScope::Current, SpaceTreeNodeKind::OwnData)
        {
            let data_key = package_ref.domain_local_key();
            let resolved_data =
                match resolve_app_data_dir(&self.fabric, context_domain, &data_key).await {
                    Ok(Some(res)) => Some(res),
                    Ok(None) if can_write_context => {
                        ensure_app_data_dir(&self.fabric, context_domain, &data_key)
                            .await
                            .ok()
                    }
                    Ok(None) | Err(_) => None,
                };
            if let Some(res) = resolved_data {
                let eff_writable = own_data_mode.is_writable() && can_write_context;
                let data_backend = Arc::new(SpaceVfsBackend::new(
                    Arc::clone(&self.fabric),
                    context_domain,
                    res.primary_object_id,
                ));
                let mount_backend: Arc<dyn VfsBackend> = if eff_writable {
                    Arc::clone(&data_backend) as Arc<dyn VfsBackend>
                } else {
                    Arc::new(ReadOnlyBackend::new(
                        Arc::clone(&data_backend) as Arc<dyn VfsBackend>
                    ))
                };
                ns.bind(
                    VfsPath::parse("/data")?,
                    mount_backend,
                    eff_writable,
                    format!("data:{data_key}"),
                )?;
                effective_mounts.push(BoundSpaceMount {
                    backend: data_backend,
                    mount_point: "/data".to_owned(),
                    space_subpath: "/".to_owned(),
                    writable: eff_writable,
                });
            } else {
                let empty_ro: Arc<dyn VfsBackend> =
                    Arc::new(ReadOnlyBackend::new(Arc::new(MemoryBackend::new())));
                ns.bind(
                    VfsPath::parse("/data")?,
                    empty_ro,
                    false,
                    format!("data-uninitialized:{data_key}"),
                )?;
            }
        }

        let app_backend = pkg.app_backend;
        let mut raw_files = Vec::new();
        collect_tree_entries(&*app_backend, &VfsPath::root(), &mut raw_files).await?;
        let icon_data_url =
            load_safe_icon_data_url(&*app_backend, &VfsPath::root(), &pkg.manifest.icon).await;
        // Materialize an immutable in-memory `/app` snapshot tied to this exact PackageRevision
        // so concurrent upgrades or superseded-dir pruning never mutate or break running processes.
        let app_snapshot = Arc::new(MemoryBackend::new());
        for (rel_path, bytes) in &raw_files {
            let full = VfsPath::parse(&format!("/{rel_path}"))?;
            if let Some(parent) = full.parent() {
                let mut cur = VfsPath::root();
                for seg in parent.segments() {
                    cur = cur.join_segment(seg)?;
                    match app_snapshot.mkdir(&cur).await {
                        Ok(()) | Err(VfsError::AlreadyExists) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            app_snapshot.write(&full, bytes).await?;
        }
        let app_files: Vec<AppBundleFile> = raw_files
            .into_iter()
            .map(|(path, bytes)| {
                let mime = guess_bundle_mime(&path, &bytes);
                AppBundleFile { path, mime, bytes }
            })
            .collect();

        ns.bind(
            VfsPath::parse("/app")?,
            Arc::new(ReadOnlyBackend::new(app_snapshot as Arc<dyn VfsBackend>)),
            false,
            format!("app:{}", pkg.app_id),
        )?;

        if vfs_mount_mode_in(&granted_caps, SpaceScope::Current, SpaceTreeNodeKind::Files).is_some()
            && !pkg.approved_mounts.is_empty()
            && self.space_is_ready(context_space).await
        {
            let space_backend = Arc::new(SpaceVfsBackend::for_space(
                Arc::clone(&self.fabric),
                context_space,
            ));
            for mut m in pkg.approved_mounts {
                let mp = validate_app_mount_point(&m.mount_point)?;
                let requested_sub = VfsPath::parse(&m.space_subpath)?;
                let req_sub = (!requested_sub.is_root()).then_some(requested_sub.clone());
                let covered_rw = granted_caps.iter().any(|g| {
                    GrantedCapability::vfs_space(
                        SpaceScope::Current,
                        SpaceTreeNode::Files {
                            subpath: req_sub.clone(),
                        },
                        VfsMountMode::Rw,
                    )
                    .is_runtime_granted_by(g)
                });
                let covered_ro = covered_rw
                    || granted_caps.iter().any(|g| {
                        GrantedCapability::vfs_space(
                            SpaceScope::Current,
                            SpaceTreeNode::Files {
                                subpath: req_sub.clone(),
                            },
                            VfsMountMode::Ro,
                        )
                        .is_runtime_granted_by(g)
                    });
                if !covered_ro {
                    continue;
                }
                m.writable = m.writable && covered_rw && can_write_context;
                let anchored_sub = anchor_files_subpath(&requested_sub)?;
                let sub = slice_backend_subtree(
                    space_backend.clone() as Arc<dyn VfsBackend>,
                    Some(anchored_sub.clone()),
                    m.writable,
                );
                ns.bind(mp, sub, m.writable, format!("grant:{}", m.space_subpath))?;
                effective_mounts.push(BoundSpaceMount {
                    backend: Arc::clone(&space_backend),
                    mount_point: m.mount_point,
                    space_subpath: anchored_sub.as_str().to_owned(),
                    writable: m.writable,
                });
            }
        }

        // Current-space full 5-partition domain root (`/space-root`):
        if let Some(root_mode) =
            vfs_mount_mode_in(&granted_caps, SpaceScope::Current, SpaceTreeNodeKind::Root)
            && self.space_is_ready(context_space).await
        {
            let eff_w = root_mode.is_writable() && can_write_context;
            let space_backend = Arc::new(SpaceVfsBackend::for_space(
                Arc::clone(&self.fabric),
                context_space,
            ));
            let sliced = slice_backend_subtree(
                Arc::clone(&space_backend) as Arc<dyn VfsBackend>,
                None,
                eff_w,
            );
            ns.bind(VfsPath::parse("/space-root")?, sliced, eff_w, "space-root")?;
            effective_mounts.push(BoundSpaceMount {
                backend: space_backend,
                mount_point: "/space-root".to_owned(),
                space_subpath: "/".to_owned(),
                writable: eff_w,
            });
        }

        // Current-space `/etc/members` mount:
        if let Some(cur_members_mode) =
            vfs_mount_mode_in(&granted_caps, SpaceScope::Current, SpaceTreeNodeKind::Members)
            && self.space_is_ready(context_space).await
        {
            let eff_w = cur_members_mode.is_writable() && can_write_context;
            if eff_w {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort layout initialization before mounting writable etc/members"
                )]
                let _ = ensure_etc_members_layout(&self.fabric, context_space.default_domain()).await;
            }
            let space_backend = Arc::new(SpaceVfsBackend::for_space(
                Arc::clone(&self.fabric),
                context_space,
            ));
            let sub = slice_backend_subtree(
                Arc::clone(&space_backend) as Arc<dyn VfsBackend>,
                Some(VfsPath::parse("/etc/members")?),
                eff_w,
            );
            ns.bind(VfsPath::parse("/etc/members")?, sub, eff_w, "etc-members")?;
            effective_mounts.push(BoundSpaceMount {
                backend: space_backend,
                mount_point: "/etc/members".to_owned(),
                space_subpath: "/etc/members".to_owned(),
                writable: eff_w,
            });
        }

        // Home-space `/home/etc/members` (for `scope: "home"` packages, `Current` IS Home Space,
        // and `All` covers `Current`). Transitional `/home/etc/member_aliases.json` stays available
        // to Home packages with `all_spaces/members` until member aliases move to userland `/srv`.
        let home_etc_members_mode = if domain_kind == DomainKind::Home {
            match (
                vfs_mount_mode_in(&granted_caps, SpaceScope::Current, SpaceTreeNodeKind::Members),
                vfs_mount_mode_in(&granted_caps, SpaceScope::All, SpaceTreeNodeKind::Members),
            ) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        } else {
            None
        };
        let home_aliases_mode = if domain_kind == DomainKind::Home {
            vfs_mount_mode_in(&granted_caps, SpaceScope::All, SpaceTreeNodeKind::Members)
        } else {
            None
        };
        if (home_etc_members_mode.is_some() || home_aliases_mode.is_some())
            && self.space_is_ready(home_space).await
        {
            let home_writable = self.space_is_writable(home_space).await.unwrap_or(false);
            let home_backend = Arc::new(SpaceVfsBackend::for_space(
                Arc::clone(&self.fabric),
                home_space,
            ));
            if let Some(aliases_mode) = home_aliases_mode {
                let eff_w = aliases_mode.is_writable() && home_writable;
                let single_file = Arc::new(SingleFileBackend::new(
                    Arc::clone(&home_backend) as Arc<dyn VfsBackend>,
                    VfsPath::parse("/etc/member_aliases.json")?,
                    "member_aliases.json",
                    eff_w,
                )?);
                ns.bind(
                    VfsPath::parse("/home/etc")?,
                    single_file,
                    eff_w,
                    "home-etc-member-aliases",
                )?;
            }
            if let Some(members_mode) = home_etc_members_mode {
                let eff_w = members_mode.is_writable() && home_writable;
                if eff_w {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort layout initialization before mounting writable home etc/members"
                    )]
                    let _ =
                        ensure_etc_members_layout(&self.fabric, home_space.default_domain()).await;
                }
                let sub = slice_backend_subtree(
                    Arc::clone(&home_backend) as Arc<dyn VfsBackend>,
                    Some(VfsPath::parse("/etc/members")?),
                    eff_w,
                );
                ns.bind(
                    VfsPath::parse("/home/etc/members")?,
                    sub,
                    eff_w,
                    "home-etc-members",
                )?;
                effective_mounts.push(BoundSpaceMount {
                    backend: home_backend,
                    mount_point: "/home/etc/members".to_owned(),
                    space_subpath: "/etc/members".to_owned(),
                    writable: eff_w,
                });
            }
        }

        // Device-local read-only `/local` mount (`VfsGrant::LocalRead`):
        if domain_kind == DomainKind::Home
            && granted_caps.contains(&GrantedCapability::Vfs(VfsGrant::LocalRead))
        {
            let local_ro = slice_backend_subtree(
                Arc::clone(&self.local_fs) as Arc<dyn VfsBackend>,
                None,
                false,
            );
            ns.bind(VfsPath::parse("/local")?, local_ro, false, "local-root")?;
        }

        // All-spaces parameterized partition mounts (`/spaces/<hex>[/{files,data,apps,etc/members}]`):
        let all_space_grants = all_spaces_mount_grants_in(&granted_caps);
        if !all_space_grants.is_empty() {
            let data_key = package_ref.domain_local_key();
            let ready_spaces = self.list_ready_root_spaces_with_access().await?;
            for (node, grant_mode) in all_space_grants {
                for &(sp, files_w, apps_w) in &ready_spaces {
                    let space_writable = match node {
                        SpaceTreeNodeKind::Root
                        | SpaceTreeNodeKind::Files
                        | SpaceTreeNodeKind::OwnData
                        | SpaceTreeNodeKind::Members => files_w,
                        SpaceTreeNodeKind::Apps => apps_w,
                    };
                    let writable = grant_mode.is_writable() && space_writable;
                    self.bind_all_spaces_partition_mount(
                        &ns,
                        &mut effective_mounts,
                        sp,
                        node,
                        writable,
                        &data_key,
                    )
                    .await?;
                }
            }
        }

        let mut initial_open_handles: Vec<BoundOpenFile> = Vec::new();
        let mut initial_durable_handles: BTreeMap<String, HandleGrant> = BTreeMap::new();
        for (hid, (handle_grant, state)) in &grant_snap.handles {
            if !state.is_granted() {
                continue;
            }
            if let Ok(Some((mounted, sm_entry, oh_entry))) =
                self.mount_handle_grant_on_ns(&ns, handle_grant).await
            {
                if let Some(sm) = sm_entry {
                    effective_mounts.retain(|m| m.mount_point != sm.mount_point);
                    effective_mounts.push(sm);
                }
                if let Some(oh) = oh_entry {
                    initial_open_handles.retain(|h| h.target_info.handle_id != oh.target_info.handle_id);
                    initial_open_handles.push(oh);
                }
                initial_durable_handles.insert(hid.clone(), mounted);
            }
        }

        let entry_path = VfsPath::parse("/app")?.join(&pkg.manifest.entry)?;
        let entry_bytes = ns.read(&entry_path).await?;
        let entry_html = String::from_utf8(entry_bytes)
            .map_err(|_| VfsError::InvalidInput("app entry HTML must be UTF-8".into()))?;
        let mounts = ns.mounts()?;
        let caps_vec: Vec<String> = granted_caps.iter().map(GrantedCapability::to_key).collect();

        let proc_arc = Arc::new(AppProcess {
            pid,
            ppid,
            kind,
            actor,
            context_domain,
            domain_kind,
            manifest_scope: pkg.manifest.scope,
            package_ref,
            package_revision_hex: pkg.tree_hash_hex.clone(),
            unit_id,
            unit_kind: unit.kind,
            unit_exported: unit.exported,
            unit_provides: unit.provides.clone(),
            space: Some(context_space),
            source_space: pkg.source_space,
            app_id: pkg.app_id.clone(),
            name: pkg.manifest.name.clone(),
            safe_mode,
            namespace: ns,
            space_mounts: RwLock::new(effective_mounts),
            open_handles: RwLock::new(initial_open_handles),
            durable_handles: RwLock::new(initial_durable_handles),
            declared_capabilities: declared_caps,
            capabilities: RwLock::new(granted_caps),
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
            scope: domain_kind,
            ui_kit: pkg.manifest.ui_kit,
            launch_type: pkg.manifest.launch_type,
            tree_hash_hex: pkg.tree_hash_hex,
            entry_path: entry_path.as_str().to_owned(),
            entry_html,
            app_files,
            mounts,
            capabilities: caps_vec,
            http_hosts,
        };
        Ok((proc_arc, launched))
    }

    pub fn ensure_workbench(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        self.ensure_wm(pid)
    }

    pub fn ensure_spaces_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if proc_ref.has_kernel_contract(KernelContract::SpacesRead) {
            Ok(proc_ref)
        } else {
            Err(VfsError::PermissionDenied)
        }
    }

    /// Spawns the global Session Workbench (`sys.surface.wm@1`) bound to the
    /// account's default personal volume (or local-only `/var` cold-start if not yet synced,
    /// NEVER creating a duplicate personal root domain).
    ///
    /// Device-local contract bindings are honored in `SessionGraphical`; `SessionRescue`
    /// bypasses custom bindings and runs the read-only distribution fallback provider for
    /// `CONTRACT_SURFACE_WM` with `safe_mode = true`.
    pub async fn spawn_workbench(&self, target: TargetKind) -> Result<LaunchedProcess, VfsError> {
        let rescue_mode = target == TargetKind::SessionRescue;
        let ready_home = ready_personal_space(&self.fabric).await?;
        let can_write_home = match ready_home {
            Some(home) => self.space_is_writable(home).await.unwrap_or(false),
            None => false,
        };

        let _guard = self.registry_lock.lock().await;
        let (mut resolved, target_unit_id) = if rescue_mode {
            (
                resolve_bundled_contract_provider(&self.sys, CONTRACT_SURFACE_WM).await?,
                None,
            )
        } else {
            let bound = if let Some(home) = ready_home {
                let bindings = list_bindings(&self.local_fs, home).await?;
                if let Some(binding) = resolve_contract_binding(&bindings, CONTRACT_SURFACE_WM) {
                    match resolve_runnable_package(
                        &self.sys,
                        &self.local_fs,
                        home,
                        home,
                        binding.target_source_space_hex.as_deref(),
                        &binding.target_package_id,
                        false,
                    )
                    .await
                    {
                        Ok(pkg)
                            if {
                                let surface_unit = match binding
                                    .target_unit_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Some(uid) => pkg
                                        .manifest
                                        .unit(uid)
                                        .filter(|u| u.kind == UnitKind::Surface),
                                    None => pkg
                                        .manifest
                                        .units
                                        .iter()
                                        .find(|u| u.kind == UnitKind::Surface),
                                };
                                surface_unit.is_some_and(|u| {
                                    u.provides.iter().any(|p| p == CONTRACT_SURFACE_WM)
                                })
                            } =>
                        {
                            Some((pkg, binding.target_unit_id.clone()))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(found) = bound {
                found
            } else if let Some(installed_wm) = resolve_installed_contract_provider(
                &self.sys,
                &self.local_fs,
                ready_home,
                CONTRACT_SURFACE_WM,
            )
            .await?
            {
                (installed_wm, None)
            } else {
                (
                    resolve_bundled_contract_provider(&self.sys, CONTRACT_SURFACE_WM).await?,
                    None,
                )
            }
        };
        drop(_guard);

        let unit = narrow_package_to_surface_unit(&mut resolved, target_unit_id.as_deref())?;
        let (_, launched) = self
            .build_and_register_process(
                ready_home,
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Gui,
                    unit,
                    can_write_space: can_write_home,
                    safe_mode: rescue_mode,
                },
            )
            .await?;
        Ok(launched)
    }

    pub fn session_snapshot_for_pid(
        &self,
        workbench_pid: u64,
    ) -> Result<SessionSnapshot, VfsError> {
        let _ = self.ensure_wm(workbench_pid)?;
        let guard = self
            .instances
            .read()
            .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
        Ok(guard.snapshot())
    }

    /// Multi-domain privileged launch for the global Session Workbench (`CAP_WM`):
    /// resolves `target_domain` (Space or Home), enforces `singleton`/`specified`/`multiton`
    /// deduplication on stable `InstanceId`, and returns `(Option<LaunchedProcess>, WmEvent)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "multi-domain instance spawn carries domain, package provenance, and focus metadata"
    )]
    pub async fn spawn_instance_in_domain(
        &self,
        workbench_pid: u64,
        target_space: Option<SpaceId>,
        source_space_hex: Option<&str>,
        app_id: &str,
        launch_origin: LaunchOrigin,
        source_surface: Option<String>,
        focus_grant: Option<String>,
        seat_epoch: Option<u64>,
    ) -> Result<(Option<LaunchedProcess>, WmEvent), VfsError> {
        validate_package_id(app_id)?;
        let wb = self.ensure_wm(workbench_pid)?;
        let resolved_space = match target_space {
            Some(sp) => Some(sp),
            None => ready_personal_space(&self.fabric).await?,
        };
        let can_write = match resolved_space {
            Some(sp) => self.space_is_writable(sp).await.unwrap_or(false),
            None => false,
        };

        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        let _guard = self.registry_lock.lock().await;
        let mut resolved = match resolved_space {
            Some(sp) => {
                resolve_runnable_package(
                    &self.sys,
                    &self.local_fs,
                    sp,
                    personal_space,
                    source_space_hex,
                    app_id,
                    wb.safe_mode,
                )
                .await?
            }
            None => {
                resolve_cold_boot_global_package(
                    &self.sys,
                    &self.local_fs,
                    source_space_hex,
                    app_id,
                    wb.safe_mode,
                )
                .await?
            }
        };
        drop(_guard);

        if resolved.manifest.provides_contract(CONTRACT_SURFACE_WM) {
            return Err(VfsError::PermissionDenied);
        }

        let unit = narrow_package_to_surface_unit(&mut resolved, None)?;
        let domain_kind = resolved.manifest.scope;
        let effective_space = match domain_kind {
            DomainKind::Home => ready_personal_space(&self.fabric).await?,
            DomainKind::Space => resolved_space,
        };
        let context_domain_hex = match effective_space {
            Some(sp) => hex::encode(sp.default_domain().as_bytes()),
            None => "home:cold".to_owned(),
        };
        let pkg_ref = match resolved.source_space {
            Some(src) => PackageRef::domain(src.default_domain(), &resolved.app_id),
            None => PackageRef::bundled(&resolved.app_id),
        };

        // Check `singleton` deduplication before spawning a new process.
        let existing_id = {
            let guard = self
                .instances
                .read()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard.find_dedup_instance(
                &context_domain_hex,
                &pkg_ref,
                &unit.id,
                unit.launch_type,
                None,
            )
        };

        if let Some(inst_id) = existing_id {
            let match_outcome = {
                let mut guard = self
                    .instances
                    .write()
                    .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
                guard.activate_existing_on_open_or_launch(
                    &inst_id,
                    source_surface.clone(),
                    launch_origin,
                    focus_grant.clone(),
                    seat_epoch,
                )
            };
            if let Some(outcome) = match_outcome {
                match outcome {
                    MatchExistingOutcome::ReusedRunning { event, .. } => {
                        return Ok((None, event));
                    }
                    MatchExistingOutcome::StartedPromotedResume { op_id, .. } => {
                        let (_, launched) = self
                            .build_and_register_process(
                                effective_space,
                                resolved,
                                SpawnProcessOptions {
                                    ppid: Some(workbench_pid),
                                    kind: ProcessKind::Gui,
                                    unit,
                                    can_write_space: can_write,
                                    safe_mode: wb.safe_mode,
                                },
                            )
                            .await?;
                        let complete = {
                            let mut guard = self.instances.write().map_err(|_| {
                                VfsError::Backend("instance registry lock poisoned".into())
                            })?;
                            guard.complete_resume(op_id, launched.pid, focus_grant)
                        };
                        return match complete {
                            CompleteResumeOutcome::Running { event, .. } => {
                                Ok((Some(launched), event))
                            }
                            CompleteResumeOutcome::KillAbortedPid { new_pid, .. } => {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "best-effort cleanup of tombstoned resume pid"
                                )]
                                let _ = self.kill_process(new_pid);
                                Err(VfsError::NotFound)
                            }
                        };
                    }
                    MatchExistingOutcome::CoalescedIntoResume { .. } => {
                        let snap_seq = {
                            let guard = self.instances.read().map_err(|_| {
                                VfsError::Backend("instance registry lock poisoned".into())
                            })?;
                            guard.wm_seq()
                        };
                        let inst = self
                            .instances
                            .read()
                            .map_err(|_| {
                                VfsError::Backend("instance registry lock poisoned".into())
                            })?
                            .get_by_instance(&inst_id)
                            .cloned()
                            .ok_or(VfsError::NotFound)?;
                        return Ok((
                            None,
                            WmEvent::InstanceStateChanged {
                                seq: snap_seq,
                                instance_id: inst.instance_id,
                                surface_id: inst.surface_id,
                                state: inst.state,
                                focus_grant: None,
                            },
                        ));
                    }
                }
            }
        }

        let unit_id = unit.id.clone();
        let launch_type = unit.launch_type;
        let title =
            super::manifest::resolve_localized_text(&resolved.manifest.name, "en").to_owned();
        let app_id_owned = resolved.app_id.clone();
        let (_, launched) = self
            .build_and_register_process(
                effective_space,
                resolved,
                SpawnProcessOptions {
                    ppid: Some(workbench_pid),
                    kind: ProcessKind::Gui,
                    unit,
                    can_write_space: can_write,
                    safe_mode: wb.safe_mode,
                },
            )
            .await?;

        let event = {
            let mut guard = self
                .instances
                .write()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard.register_new_running(
                launched.pid,
                context_domain_hex,
                domain_kind,
                &pkg_ref,
                app_id_owned,
                unit_id,
                title,
                launched.icon_data_url.clone(),
                launch_type,
                None,
                source_surface,
                launch_origin,
                focus_grant,
            )
        };
        Ok((Some(launched), event))
    }

    pub fn close_instance_for_pid(
        &self,
        workbench_pid: u64,
        instance_id: &str,
        reason: InstanceCloseReason,
    ) -> Result<Option<(Option<u64>, WmEvent)>, VfsError> {
        let _ = self.ensure_wm(workbench_pid)?;
        let closed = {
            let mut guard = self
                .instances
                .write()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard.close_instance(instance_id, reason)
        };
        if let Some((Some(pid), _)) = &closed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort process teardown after instance close"
            )]
            let _ = self.kill_process(*pid);
        }
        Ok(closed)
    }

    pub fn suspend_instance(&self, instance_id: &str) -> Result<Option<WmEvent>, VfsError> {
        let outcome = {
            let mut guard = self
                .instances
                .write()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard.suspend_instance(instance_id)
        };
        if let Some((retired_pid, ev)) = outcome {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort retirement of suspended pid"
            )]
            let _ = self.kill_process(retired_pid);
            return Ok(Some(ev));
        }
        Ok(None)
    }

    pub fn request_visible_resume(
        &self,
        surface_id: &str,
        focus_eligible: bool,
        seat_epoch: Option<u64>,
    ) -> Result<VisibleResumeOutcome, VfsError> {
        let mut guard = self
            .instances
            .write()
            .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
        Ok(guard.request_visible_resume(surface_id, focus_eligible, seat_epoch))
    }

    pub fn notify_surface_hidden(
        &self,
        surface_id: &str,
    ) -> Result<HideDuringResumeOutcome, VfsError> {
        let mut guard = self
            .instances
            .write()
            .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
        Ok(guard.on_surface_hidden(surface_id))
    }

    pub fn report_surface_crashed(&self, pid: u64) -> Result<Option<WmEvent>, VfsError> {
        let is_compositor = self
            .processes
            .read()
            .ok()
            .and_then(|map| {
                map.get(&pid)
                    .map(|p| p.has_kernel_contract(KernelContract::Wm))
            })
            .unwrap_or(false);
        if is_compositor {
            // Workbench crash MUST preserve all surviving session apps for DE recovery handoff.
            let mut map = self
                .processes
                .write()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            if let Some(proc_ref) = map.remove(&pid) {
                proc_ref.namespace.invalidate();
            }
            return Ok(None);
        }
        // Mark Crashed in InstanceRegistry BEFORE kill_process so InstanceCloseReason::Crashed is preserved.
        let crashed_event = {
            let mut guard = self
                .instances
                .write()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard
                .close_by_pid(pid, InstanceCloseReason::Crashed)
                .map(|(_, _, ev)| ev)
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort process teardown after recording Crashed instance state"
        )]
        let _ = self.kill_process(pid);
        Ok(crashed_event)
    }

    pub async fn list_installed_packages_in_domain_for_pid(
        &self,
        pid: u64,
        target_space: Option<SpaceId>,
    ) -> Result<Vec<PackageSummary>, VfsError> {
        let proc_ref = self.process(pid)?;
        let is_wm = proc_ref.has_kernel_contract(KernelContract::Wm);
        if !is_wm && !proc_ref.has_pkg_read() {
            return Err(VfsError::PermissionDenied);
        }
        let space = match target_space {
            Some(sp) if is_wm => sp,
            Some(_) => return Err(VfsError::PermissionDenied),
            None => proc_ref.require_space()?,
        };
        self.list_installed_packages(space).await
    }

    async fn list_installed_unlocked(
        &self,
        space: SpaceId,
    ) -> Result<Vec<PackageSummary>, VfsError> {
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

    pub async fn inspect_source_package(
        &self,
        space: SpaceId,
        source_space_hex: Option<&str>,
        source_path: &str,
    ) -> Result<PackageSummary, VfsError> {
        let _guard = self.registry_lock.lock().await;
        inspect_source_package(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            space,
            source_space_hex,
            source_path,
        )
        .await
    }

    pub async fn inspect_source_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
    ) -> Result<PackageSummary, VfsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        let own_space = proc_ref.require_space()?;
        if let Some(raw_src) = source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            let src_space = parse_space_id_hex(raw_src)?;
            if src_space != own_space
                && !(proc_ref.has_vfs_mount(SpaceScope::All, SpaceTreeNode::Apps, false)
                    || proc_ref.has_pkg_manage())
            {
                return Err(VfsError::PermissionDenied);
            }
        }
        self.inspect_source_package(own_space, source_space_hex, source_path)
            .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_from_source(
        &self,
        target_space: SpaceId,
        source_space: Option<SpaceId>,
        source_path: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        availability: PackageAvailabilityScope,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, VfsError> {
        Box::pin(self.install_from_source_checked(
            target_space,
            source_space,
            source_path,
            approved_mounts,
            approved_capabilities,
            availability,
            installed_at_ms,
            None,
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_from_source_checked(
        &self,
        target_space: SpaceId,
        source_space: Option<SpaceId>,
        source_path: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        availability: PackageAvailabilityScope,
        installed_at_ms: u64,
        expected_source_hash_hex: Option<&str>,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let locator = parse_source_package_path(source_path)?;
        let app_id = locator.app_id().to_owned();
        let resolved_src_space = match locator {
            PackageSourceLocator::Bundled { .. } => {
                if source_space.is_some() {
                    return Err(VfsError::InvalidInput(
                        "bundled package path '/sys/apps/...' must not specify source_space".into(),
                    ));
                }
                None
            }
            PackageSourceLocator::Space { .. } => Some(source_space.unwrap_or(target_space)),
        };
        let _guard = self.registry_lock.lock().await;
        let summary = Box::pin(install_from_source(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            target_space,
            resolved_src_space,
            source_path,
            approved_mounts,
            approved_capabilities,
            availability,
            installed_at_ms,
            expected_source_hash_hex,
        ))
        .await?;
        let killed_pids = self.kill_processes_for_package(resolved_src_space, &app_id)?;
        Ok(PackageInstallOutcome {
            summary,
            killed_pids,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_from_source_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
        approved_mounts: Vec<ApprovedMount>,
        approved_capabilities: Vec<String>,
        availability: PackageAvailabilityScope,
        installed_at_ms: u64,
        expected_source_hash_hex: Option<&str>,
    ) -> Result<PackageInstallOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        let target_space = proc_ref.require_space()?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_space_id_hex(raw)?),
            None => None,
        };
        Box::pin(self.install_from_source_checked(
            target_space,
            source_space,
            source_path,
            approved_mounts,
            approved_capabilities,
            availability,
            installed_at_ms,
            expected_source_hash_hex,
        ))
        .await
    }

    pub async fn update_if_not_expanded(
        &self,
        target_space: SpaceId,
        source_space: Option<SpaceId>,
        source_path: &str,
        installed_at_ms: u64,
    ) -> Result<PackageUpdateOutcome, VfsError> {
        let locator = parse_source_package_path(source_path)?;
        let app_id = locator.app_id().to_owned();
        let resolved_src_space = match locator {
            PackageSourceLocator::Bundled { .. } => {
                if source_space.is_some() {
                    return Err(VfsError::InvalidInput(
                        "bundled package path '/sys/apps/...' must not specify source_space".into(),
                    ));
                }
                None
            }
            PackageSourceLocator::Space { .. } => Some(source_space.unwrap_or(target_space)),
        };
        let _guard = self.registry_lock.lock().await;
        let outcome = Box::pin(update_if_not_expanded(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            target_space,
            resolved_src_space,
            source_path,
            installed_at_ms,
        ))
        .await?;
        let killed_pids = match &outcome {
            UpdateIfNotExpandedOutcome::Updated(_) => {
                self.kill_processes_for_package(resolved_src_space, &app_id)?
            }
            UpdateIfNotExpandedOutcome::Unchanged(_)
            | UpdateIfNotExpandedOutcome::ReapprovalRequired(_) => Vec::new(),
        };
        Ok(PackageUpdateOutcome {
            outcome,
            killed_pids,
        })
    }

    pub async fn update_if_not_expanded_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
        installed_at_ms: u64,
    ) -> Result<PackageUpdateOutcome, VfsError> {
        let proc_ref = self.ensure_pkg_manage(pid)?;
        let target_space = proc_ref.require_space()?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_space_id_hex(raw)?),
            None => None,
        };
        Box::pin(self.update_if_not_expanded(
            target_space,
            source_space,
            source_path,
            installed_at_ms,
        ))
        .await
    }

    pub async fn uninstall_package(
        &self,
        source_space: Option<SpaceId>,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, VfsError> {
        let _guard = self.registry_lock.lock().await;
        let removed = uninstall_package(&self.sys, &self.local_fs, source_space, app_id).await?;
        let mut killed_pids = Vec::new();
        if removed {
            let source_hex = source_space.map(|s| hex::encode(s.as_bytes()));
            purge_all_space_bindings_for_package(&self.local_fs, app_id, source_hex.as_deref())
                .await?;
            if !is_package_installed_in_any_space(
                &self.sys,
                &self.local_fs,
                source_hex.as_deref(),
                app_id,
            )
            .await?
            {
                purge_global_bindings_for_package(&self.local_fs, app_id, source_hex.as_deref())
                    .await?;
                if let Ok(actor) = self.fabric.local_user().await {
                    let pkg_ref = match source_space {
                        Some(sp) => PackageRef::domain(sp.default_domain(), app_id),
                        None => PackageRef::bundled(app_id),
                    };
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort grant cleanup after package uninstall"
                    )]
                    let _ = self.grants.purge_for_package(actor, &pkg_ref).await;
                }
            }
            killed_pids = self.kill_processes_for_package(source_space, app_id)?;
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
        let own_space = proc_ref.require_space()?;
        let source_space = {
            let _guard = self.registry_lock.lock().await;
            resolve_uninstall_source(
                &self.sys,
                &self.local_fs,
                own_space,
                source_space_hex,
                app_id,
            )
            .await?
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
                .filter(|p| p.app_id == app_id && p.source_space == source_space)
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
        list_bindings(&self.local_fs, space).await
    }

    pub async fn list_bindings_for_pid(&self, pid: u64) -> Result<Vec<BindingEntry>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_pkg_read() || proc_ref.has_kernel_contract(KernelContract::Wm)) {
            return Err(VfsError::PermissionDenied);
        }
        self.list_bindings(proc_ref.require_space()?).await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    async fn validate_and_set_binding(
        &self,
        proc_space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), VfsError> {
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
                .find(|p| p.source_space_hex.as_deref() == Some(cur_hex.as_str()))
            {
                *pref
            } else {
                return Err(VfsError::InvalidInput(format!(
                    "ambiguous package id '{target_package_id}' across multiple source spaces; specify target_source_space_hex"
                )));
            }
        };
        if match_kind == BindingMatchKind::Contract {
            let norm_contract = normalize_binding_key(BindingMatchKind::Contract, key)?;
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
        if is_local_only_binding(match_kind, key) {
            return Err(VfsError::PermissionDenied);
        }
        self.validate_and_set_binding(
            proc_ref.require_space()?,
            scope,
            match_kind,
            key,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    /// Trusted host-only operation for committing a user-selected contract provider binding
    /// (e.g. from the Unified Capability Grant Sheet multi-provider dropdown).
    #[allow(
        clippy::too_many_arguments,
        reason = "host contract binding commit specifies space, scope, contract, and provider unit provenance"
    )]
    pub async fn set_contract_binding_by_host(
        &self,
        space: SpaceId,
        scope: BindingScope,
        contract: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), VfsError> {
        self.validate_and_set_binding(
            space,
            scope,
            BindingMatchKind::Contract,
            contract,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    /// Trusted host-only operation for modifying device-local privileged surface contracts
    /// (`sys.surface.wm@1`, `sys.surface.files@1`) after explicit native
    /// user confirmation. Ordinary user-space `set_binding_for_pid` always denies these keys.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn set_privileged_contract_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        contract: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), VfsError> {
        if !is_local_only_binding(BindingMatchKind::Contract, contract) {
            return Err(VfsError::InvalidInput(format!(
                "contract '{contract}' is not a privileged local-only surface contract"
            )));
        }
        self.validate_and_set_binding(
            space,
            scope,
            BindingMatchKind::Contract,
            contract,
            target_package_id,
            target_source_space_hex,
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
        if is_local_only_binding(match_kind, key) {
            return Err(VfsError::PermissionDenied);
        }
        self.clear_binding(proc_ref.require_space()?, scope, match_kind, key)
            .await
    }

    async fn mount_handle_grant_on_ns(
        &self,
        ns: &Arc<Namespace>,
        grant: &HandleGrant,
    ) -> Result<Option<(HandleGrant, Option<BoundSpaceMount>, Option<BoundOpenFile>)>, VfsError>
    {
        self.mount_handle_grant_on_ns_inner(ns, grant, false).await
    }

    async fn mount_handle_grant_on_ns_inner(
        &self,
        ns: &Arc<Namespace>,
        grant: &HandleGrant,
        allow_child_domain: bool,
    ) -> Result<Option<(HandleGrant, Option<BoundSpaceMount>, Option<BoundOpenFile>)>, VfsError>
    {
        let info = self
            .fabric
            .domain_info(grant.resource.domain)
            .await
            .map_err(map_fabric_err)?;
        let Some(info) = info else {
            return Ok(None);
        };
        if (!allow_child_domain && info.parent_domain.is_some())
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Ok(None);
        }
        let can_write = matches!(info.local_role, Some(role) if role.can_edit());
        let effective_writable = grant.mode.is_writable() && can_write;
        let effective_mode = if effective_writable {
            VfsMountMode::Rw
        } else {
            VfsMountMode::Ro
        };
        let mount_root = VfsPath::parse(&grant.mount_root())?;
        let mount_root_str = mount_root.as_str().to_owned();
        let mut sm_entry = None;
        let mut oh_entry = None;

        match grant.resource.kind {
            HandleResourceKind::Directory => {
                let dir_backend = Arc::new(SpaceVfsBackend::new(
                    Arc::clone(&self.fabric),
                    grant.resource.domain,
                    grant.resource.object,
                ));
                let Ok(st) = dir_backend.stat(&VfsPath::root()).await else {
                    return Ok(None);
                };
                if st.kind != VfsNodeKind::Directory {
                    return Ok(None);
                }
                let backend: Arc<dyn VfsBackend> = if effective_writable {
                    Arc::clone(&dir_backend) as Arc<dyn VfsBackend>
                } else {
                    Arc::new(ReadOnlyBackend::new(
                        Arc::clone(&dir_backend) as Arc<dyn VfsBackend>
                    ))
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "unbind prior mount at same handle root if upgrading mode"
                )]
                let _ = ns.unbind(&mount_root);
                ns.bind(
                    mount_root,
                    backend,
                    effective_writable,
                    format!("handle:{}", grant.handle_id),
                )?;
                sm_entry = Some(BoundSpaceMount {
                    backend: dir_backend,
                    mount_point: mount_root_str,
                    space_subpath: "/".to_owned(),
                    writable: effective_writable,
                });
            }
            HandleResourceKind::File => {
                let seg = VfsSegment::parse(&grant.display_name)?;
                let res_backend = Arc::new(SpaceResourceBackend::new(
                    Arc::clone(&self.fabric),
                    grant.resource.domain,
                    grant.resource.object,
                    seg,
                    effective_writable,
                ));
                let rel_file = VfsPath::parse(&format!("/{}", grant.display_name))?;
                if res_backend.stat(&rel_file).await.is_err() {
                    return Ok(None);
                }
                let full_vfs_path = VfsPath::parse(&grant.accessible_path())?;
                let space_backend = Arc::new(SpaceVfsBackend::for_space(
                    Arc::clone(&self.fabric),
                    grant.resource.space,
                ));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "unbind prior mount at same handle root if upgrading mode"
                )]
                let _ = ns.unbind(&mount_root);
                ns.bind(
                    mount_root,
                    Arc::clone(&res_backend) as Arc<dyn VfsBackend>,
                    effective_writable,
                    format!("handle:{}", grant.handle_id),
                )?;
                oh_entry = Some(BoundOpenFile {
                    file_vfs_path: full_vfs_path.clone(),
                    source: BoundOpenSource::Space {
                        space_path: VfsPath::parse(&format!("/files/{}", grant.display_name))?,
                        space_backend,
                        resource: res_backend,
                    },
                    target_info: OpenTargetInfo {
                        handle_id: grant.handle_id.clone(),
                        path: full_vfs_path.as_str().to_owned(),
                        display_path: grant.display_name.clone(),
                        name: grant.display_name.clone(),
                        mime: "application/octet-stream".to_owned(),
                        action: if effective_writable {
                            "edit".to_owned()
                        } else {
                            "view".to_owned()
                        },
                        writable: effective_writable,
                    },
                });
            }
        }
        Ok(Some((
            HandleGrant {
                handle_id: grant.handle_id.clone(),
                resource: grant.resource.clone(),
                mode: effective_mode,
                display_name: grant.display_name.clone(),
            },
            sm_entry,
            oh_entry,
        )))
    }

    fn record_mounted_handle_on_process(
        proc_ref: &AppProcess,
        mounted: &HandleGrant,
        sm_entry: Option<BoundSpaceMount>,
        oh_entry: Option<BoundOpenFile>,
    ) -> Result<(), VfsError> {
        if let Some(entry) = sm_entry {
            let mut sm = proc_ref
                .space_mounts
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            sm.retain(|m| m.mount_point != entry.mount_point);
            sm.push(entry);
        }
        if let Some(entry) = oh_entry {
            let mut oh = proc_ref
                .open_handles
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            oh.retain(|h| h.target_info.handle_id != entry.target_info.handle_id);
            oh.push(entry);
        }
        if let Ok(mut dh) = proc_ref.durable_handles.write() {
            dh.insert(mounted.handle_id.clone(), mounted.clone());
        }
        Ok(())
    }

    fn unmount_handle_on_process(proc_ref: &AppProcess, handle_id: &str) -> Result<bool, VfsError> {
        let valid_id = validate_handle_id(handle_id)?;
        let mount_root = VfsPath::parse(&format!("/open/{valid_id}"))?;
        let mount_root_str = mount_root.as_str().to_owned();
        let removed = proc_ref.namespace.unbind(&mount_root)?;
        if let Ok(mut sm) = proc_ref.space_mounts.write() {
            sm.retain(|m| m.mount_point != mount_root_str);
        }
        if let Ok(mut oh) = proc_ref.open_handles.write() {
            oh.retain(|h| h.target_info.handle_id != valid_id);
        }
        if let Ok(mut dh) = proc_ref.durable_handles.write() {
            dh.remove(&valid_id);
        }
        Ok(removed)
    }

    pub fn instance_id_for_pid(&self, pid: u64) -> Option<String> {
        self.instances
            .read()
            .ok()
            .and_then(|g| g.instance_id_for_pid(pid).map(str::to_owned))
    }

    pub fn find_running_process_by_instance(&self, instance_id: &str) -> Option<Arc<AppProcess>> {
        let trimmed = instance_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(pid) = self.instances.read().ok().and_then(|g| {
            g.get_by_instance(trimmed)
                .and_then(|m| g.active_pid_for_surface(&m.surface_id))
        }) && let Ok(p) = self.process(pid)
        {
            return Some(p);
        }
        // Also support addressing a running headless service process by synthetic `svc:<pid>` ID.
        if let Some(raw_pid) = trimmed.strip_prefix("svc:")
            && let Ok(pid) = raw_pid.parse::<u64>()
            && let Ok(p) = self.process(pid)
            && p.kind == ProcessKind::Service
        {
            return Some(p);
        }
        None
    }

    pub fn running_processes(&self) -> Vec<Arc<AppProcess>> {
        let Ok(map) = self.processes.read() else {
            return Vec::new();
        };
        map.values().cloned().collect()
    }

    /// Spawns a headless `Service` or `Oneshot` unit process narrowed strictly to its declared
    /// unit capabilities and mounts (refusing `Surface` units).
    pub async fn spawn_service_unit(
        &self,
        target_space: Option<SpaceId>,
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id: &str,
    ) -> Result<(Arc<AppProcess>, LaunchedProcess), VfsError> {
        validate_package_id(app_id)?;
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        let resolved_space = match target_space {
            Some(sp) => Some(sp),
            None => ready_personal_space(&self.fabric).await?,
        };
        let can_write = match resolved_space {
            Some(sp) => self.space_is_writable(sp).await.unwrap_or(false),
            None => false,
        };
        let _guard = self.registry_lock.lock().await;
        let mut resolved = match resolved_space {
            Some(sp) => {
                resolve_runnable_package(
                    &self.sys,
                    &self.local_fs,
                    sp,
                    personal_space,
                    source_space_hex,
                    app_id,
                    false,
                )
                .await?
            }
            None => {
                resolve_cold_boot_global_package(
                    &self.sys,
                    &self.local_fs,
                    source_space_hex,
                    app_id,
                    false,
                )
                .await?
            }
        };
        drop(_guard);

        let unit = resolved
            .manifest
            .unit(unit_id.trim())
            .cloned()
            .ok_or(VfsError::NotFound)?;
        if unit.kind == UnitKind::Surface {
            return Err(VfsError::PermissionDenied);
        }
        let narrowed_unit = narrow_package_to_unit(&mut resolved, unit)?;
        let effective_space = match resolved.manifest.scope {
            DomainKind::Home => ready_personal_space(&self.fabric).await?,
            DomainKind::Space => resolved_space,
        };
        self.build_and_register_process(
            effective_space,
            resolved,
            SpawnProcessOptions {
                ppid: None,
                kind: ProcessKind::Service,
                unit: narrowed_unit,
                can_write_space: can_write,
                safe_mode: false,
            },
        )
        .await
    }

    /// Lists all installed exported provider units visible in `space` for `contract`, annotated
    /// with whether a local `Space > Global` contract binding currently selects them.
    pub async fn list_contract_provider_candidates(
        &self,
        space: SpaceId,
        contract: &str,
    ) -> Result<Vec<ServiceProviderCandidateInfo>, VfsError> {
        let trimmed = contract.trim();
        let bindings = list_bindings(&self.local_fs, space).await?;
        let bound = resolve_contract_binding(&bindings, trimmed);
        let installed = list_installed_packages(&self.sys, &self.local_fs, space).await?;
        let mut out = Vec::new();
        for pkg in installed {
            let pkg_ref = match pkg.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let src_sp = parse_space_id_hex(hex_str)?;
                    PackageRef::domain(src_sp.default_domain(), &pkg.app_id)
                }
                None => PackageRef::bundled(&pkg.app_id),
            };
            let is_bound = bound.is_some_and(|b| {
                b.target_package_id == pkg.app_id
                    && b.target_source_space_hex == pkg.source_space_hex
            });
            for unit in pkg.units {
                if !unit.exported || !unit.provides.iter().any(|c| c == trimmed) {
                    continue;
                }
                out.push(ServiceProviderCandidateInfo {
                    app_id: pkg.app_id.clone(),
                    source_space_hex: pkg.source_space_hex.clone(),
                    package_ref_key: pkg_ref.domain_local_key(),
                    unit_id: unit.id,
                    unit_kind: match unit.kind {
                        UnitKind::Surface => UnitKindInfo::Surface,
                        UnitKind::Service => UnitKindInfo::Service,
                        UnitKind::Oneshot => UnitKindInfo::Oneshot,
                    },
                    name: pkg.name.clone(),
                    icon_data_url: pkg.icon_data_url.clone(),
                    is_bound,
                });
            }
        }
        out.sort_by(|a, b| {
            b.is_bound
                .cmp(&a.is_bound)
                .then_with(|| a.app_id.cmp(&b.app_id))
                .then_with(|| a.source_space_hex.cmp(&b.source_space_hex))
                .then_with(|| a.unit_id.cmp(&b.unit_id))
        });
        Ok(out)
    }

    /// Resolves the authoritative provider unit for a userland `contract` in `space`:
    /// 1. Honors local `Space > Global` `bindings` (never allowing an unbound new package to hijack
    ///    an existing binding).
    /// 2. Falls back ONLY when exactly 1 installed exported provider exists; refuses silently
    ///    picking when multiple unbound providers compete (`VfsError::Conflict`).
    pub async fn resolve_userland_contract_provider(
        &self,
        space: SpaceId,
        contract: &str,
    ) -> Result<ResolvedUserlandProvider, VfsError> {
        let trimmed = contract.trim();
        let bindings = list_bindings(&self.local_fs, space).await?;
        let bound = resolve_contract_binding(&bindings, trimmed).cloned();
        let units = list_installed_unit_sources(&self.sys, &self.local_fs, space).await?;
        let mut matches: Vec<ResolvedUserlandProvider> = Vec::new();
        for src in units {
            let source_space = match src.source_space_hex.as_deref() {
                Some(hex_str) => Some(parse_space_id_hex(hex_str)?),
                None => None,
            };
            let pkg_ref = match source_space {
                Some(sp) => PackageRef::domain(sp.default_domain(), &src.app_id),
                None => PackageRef::bundled(&src.app_id),
            };
            for unit in src.manifest.units {
                if !unit.exported || !unit.provides.iter().any(|c| c == trimmed) {
                    continue;
                }
                matches.push(ResolvedUserlandProvider {
                    app_id: src.app_id.clone(),
                    source_space_hex: src.source_space_hex.clone(),
                    package_ref: pkg_ref.clone(),
                    manifest_scope: src.manifest.scope,
                    unit,
                });
            }
        }
        if let Some(b) = bound {
            return matches
                .into_iter()
                .find(|m| {
                    m.app_id == b.target_package_id
                        && m.source_space_hex == b.target_source_space_hex
                        && b.target_unit_id
                            .as_deref()
                            .is_none_or(|uid| uid == m.unit.id)
                })
                .ok_or(VfsError::NotFound);
        }
        match matches.len() {
            0 => Err(VfsError::NotFound),
            1 => matches.into_iter().next().ok_or(VfsError::NotFound),
            _ => Err(VfsError::Conflict),
        }
    }

    async fn resolve_transfer_source(
        &self,
        sender_proc: &AppProcess,
        source_vfs_path: &str,
        requested_writable: bool,
    ) -> Result<ResolvedTransferTarget, VfsError> {
        let vfs_path = VfsPath::parse(source_vfs_path)?;
        let st = sender_proc.namespace.stat(&vfs_path).await?;
        let handle_kind = match st.kind {
            VfsNodeKind::File => HandleResourceKind::File,
            VfsNodeKind::Directory => HandleResourceKind::Directory,
            VfsNodeKind::AppendLog => {
                return Err(VfsError::InvalidInput(
                    "append-log objects cannot be passed as file/directory handles".into(),
                ));
            }
        };
        let raw_name = vfs_path.segments().last().unwrap_or(match handle_kind {
            HandleResourceKind::File => "file",
            HandleResourceKind::Directory => "folder",
        });
        let display_name = sanitize_handle_display_name(raw_name, handle_kind);
        let source = sender_proc.resolve_caller_source(&vfs_path)?;
        match source {
            ResolvedCallerSource::Space {
                space_path,
                space_backend,
                source_resource,
                writable: sender_writable,
                ..
            } => {
                let effective_writable = requested_writable && sender_writable;
                let (domain, object) = if let Some(res) = source_resource {
                    (res.domain(), res.object())
                } else {
                    let obj_ref = space_backend.resolve_object_ref(&space_path).await?;
                    (obj_ref.domain, obj_ref.object)
                };
                let info = self
                    .fabric
                    .domain_info(domain)
                    .await
                    .map_err(map_fabric_err)?
                    .ok_or(VfsError::NotFound)?;
                if !info.crypto_ready
                    || info.domain_roots.is_empty()
                    || info.local_role.is_none()
                    || info.parent_access_blocked
                {
                    return Err(VfsError::PermissionDenied);
                }
                let domain_writable = matches!(info.local_role, Some(role) if role.can_edit());
                let attenuated_writable = effective_writable && domain_writable;
                let root_domain = info.parent_domain.unwrap_or(domain);
                let space = SpaceId::from_bytes(*root_domain.as_bytes());
                Ok(ResolvedTransferTarget::Space {
                    resource: ResourceRef {
                        space,
                        domain,
                        object,
                        kind: handle_kind,
                    },
                    display_name,
                    writable: attenuated_writable,
                })
            }
            ResolvedCallerSource::NonSpace { .. } => {
                if handle_kind != HandleResourceKind::File {
                    return Err(VfsError::InvalidInput(
                        "non-space directory handles cannot be transferred across services".into(),
                    ));
                }
                let bytes = sender_proc.namespace.read(&vfs_path).await?;
                Ok(ResolvedTransferTarget::SnapshotFile {
                    display_name,
                    bytes,
                })
            }
        }
    }

    async fn mount_transfer_target(
        &self,
        receiver_proc: &AppProcess,
        target: ResolvedTransferTarget,
        register_receiver_owned: bool,
    ) -> Result<TransferredHandleMount, VfsError> {
        match target {
            ResolvedTransferTarget::Space {
                resource,
                display_name,
                writable,
            } => {
                let handle_id = if register_receiver_owned {
                    derive_space_handle_id(&receiver_proc.subject_key(), &resource)
                } else {
                    let seq = receiver_proc.next_handle_seq.fetch_add(1, Ordering::Relaxed);
                    let mut raw = [0u8; 6];
                    self.fabric.fill_random(&mut raw);
                    format!("sh_{seq}_{}", hex::encode(raw))
                };
                let grant = HandleGrant {
                    handle_id: handle_id.clone(),
                    resource: resource.clone(),
                    mode: if writable {
                        VfsMountMode::Rw
                    } else {
                        VfsMountMode::Ro
                    },
                    display_name: display_name.clone(),
                };
                if register_receiver_owned {
                    self.grants
                        .upsert_handle_grant(
                            &receiver_proc.subject_key(),
                            grant.clone(),
                            HostGrantDecision::GrantSession,
                            Some(receiver_proc.pid),
                        )
                        .await?;
                }
                let (mounted, sm_entry, oh_entry) = self
                    .mount_handle_grant_on_ns_inner(&receiver_proc.namespace, &grant, true)
                    .await?
                    .ok_or(VfsError::PermissionDenied)?;
                Self::record_mounted_handle_on_process(receiver_proc, &mounted, sm_entry, oh_entry)?;
                let mounts = receiver_proc
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(vfs_mount_info_from)
                    .collect();
                Ok(TransferredHandleMount {
                    handle_id: mounted.handle_id.clone(),
                    path: mounted.accessible_path(),
                    display_name: mounted.display_name.clone(),
                    kind: mounted.resource.kind,
                    writable: mounted.mode.is_writable(),
                    receiver_mounts: mounts,
                })
            }
            ResolvedTransferTarget::SnapshotFile {
                display_name,
                bytes,
            } => {
                let seq = receiver_proc.next_handle_seq.fetch_add(1, Ordering::Relaxed);
                let mut raw = [0u8; 6];
                self.fabric.fill_random(&mut raw);
                let handle_id = format!("sh_{seq}_{}", hex::encode(raw));
                let mem = Arc::new(MemoryBackend::new());
                let rel_file = VfsPath::parse(&format!("/{display_name}"))?;
                mem.write(&rel_file, &bytes).await?;
                let mount_root = VfsPath::parse(&format!("/open/{handle_id}"))?;
                receiver_proc.namespace.bind(
                    mount_root,
                    Arc::new(ReadOnlyBackend::new(mem as Arc<dyn VfsBackend>)),
                    false,
                    format!("srv-handle:{handle_id}"),
                )?;
                let full_path = VfsPath::parse(&format!("/open/{handle_id}/{display_name}"))?;
                let oh_entry = BoundOpenFile {
                    file_vfs_path: full_path.clone(),
                    source: BoundOpenSource::NonSpace,
                    target_info: OpenTargetInfo {
                        handle_id: handle_id.clone(),
                        path: full_path.as_str().to_owned(),
                        display_path: display_name.clone(),
                        name: display_name.clone(),
                        mime: "application/octet-stream".to_owned(),
                        action: "view".to_owned(),
                        writable: false,
                    },
                };
                if let Ok(mut oh) = receiver_proc.open_handles.write() {
                    oh.retain(|h| h.target_info.handle_id != handle_id);
                    oh.push(oh_entry);
                }
                let mounts = receiver_proc
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(vfs_mount_info_from)
                    .collect();
                Ok(TransferredHandleMount {
                    handle_id,
                    path: full_path.as_str().to_owned(),
                    display_name,
                    kind: HandleResourceKind::File,
                    writable: false,
                    receiver_mounts: mounts,
                })
            }
        }
    }

    /// Mounts an attenuated inbound `/open/<handle>` from `caller_pid` onto `provider_pid`.
    /// Lifetime is governed strictly by the `/srv` call or connection and auto-unmounted on end.
    pub async fn mount_transient_transferred_handle(
        &self,
        caller_pid: u64,
        provider_pid: u64,
        source_vfs_path: &str,
        requested_writable: bool,
    ) -> Result<TransferredHandleMount, VfsError> {
        let caller_proc = self.process(caller_pid)?;
        let provider_proc = self.process(provider_pid)?;
        let target = self
            .resolve_transfer_source(&caller_proc, source_vfs_path, requested_writable)
            .await?;
        self.mount_transfer_target(&provider_proc, target, false)
            .await
    }

    /// Grants an attenuated outbound reply `/open/<handle>` from `provider_pid` onto `caller_pid`
    /// as a standard receiver-owned session `/open/<handle>` in `GrantStore`.
    pub async fn grant_receiver_owned_handle(
        &self,
        provider_pid: u64,
        caller_pid: u64,
        source_vfs_path: &str,
        requested_writable: bool,
    ) -> Result<TransferredHandleMount, VfsError> {
        let provider_proc = self.process(provider_pid)?;
        let caller_proc = self.process(caller_pid)?;
        let target = self
            .resolve_transfer_source(&provider_proc, source_vfs_path, requested_writable)
            .await?;
        self.mount_transfer_target(&caller_proc, target, true).await
    }

    /// Immediately unmounts transferred `/open/<handle>` entries on `pid`, bumping
    /// `mount_revocation_epoch` so any stale open file handles or in-flight writes fail closed.
    pub fn unmount_transferred_handles(&self, pid: u64, handle_ids: &[String]) -> Vec<VfsMountInfo> {
        if handle_ids.is_empty() {
            return Vec::new();
        }
        let Ok(proc_ref) = self.process(pid) else {
            return Vec::new();
        };
        for hid in handle_ids {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort unmount of transferred service handle during teardown"
            )]
            let _ = Self::unmount_handle_on_process(&proc_ref, hid);
        }
        proc_ref
            .namespace
            .mounts()
            .unwrap_or_default()
            .into_iter()
            .map(vfs_mount_info_from)
            .collect()
    }

    /// Trusted L5 directory listing for the Space File/Folder Picker (`kernel.portal.pick@1`),
    /// strictly anchored inside the target Space's `/files` partition.
    pub async fn list_space_picker_entries(
        &self,
        target_space: SpaceId,
        subpath: &str,
    ) -> Result<Vec<SpacePickerEntryInfo>, VfsError> {
        let info = self
            .fabric
            .domain_info(target_space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(VfsError::NotFound)?;
        if info.parent_domain.is_some()
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Err(VfsError::PermissionDenied);
        }
        let clean_sub = if subpath.trim().is_empty() {
            VfsPath::root()
        } else {
            VfsPath::parse(subpath)?
        };
        let anchored = anchor_files_subpath(&clean_sub)?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&self.fabric), target_space);
        let mut entries = backend.readdir(&anchored).await?;
        entries.sort_by(|a, b| {
            (b.kind == VfsNodeKind::Directory)
                .cmp(&(a.kind == VfsNodeKind::Directory))
                .then_with(|| a.name.as_str().cmp(b.name.as_str()))
        });
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child_rel = clean_sub.join_validated_segment(&entry.name);
            out.push(SpacePickerEntryInfo {
                name: entry.name.as_str().to_owned(),
                path: child_rel.as_str().to_owned(),
                is_dir: entry.kind == VfsNodeKind::Directory,
                size: entry.size,
            });
        }
        Ok(out)
    }

    /// Binds a user-picked Space file or directory from `/files` as a zero-copy `/open/<handle>`
    /// backed by an immutable `ResourceRef(SpaceId, AccessDomainId, ObjectId)` in `GrantStore`.
    #[allow(
        clippy::too_many_arguments,
        reason = "portal picker grant carries target space, subpath, resource kind, mode, persistence, and optional label"
    )]
    pub async fn grant_picked_space_handle(
        &self,
        pid: u64,
        target_space: SpaceId,
        space_files_subpath: &str,
        kind: HandleResourceKind,
        writable: bool,
        persistent: bool,
        display_name_override: Option<&str>,
    ) -> Result<PickedHandleOutcomeInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(VfsError::PermissionDenied);
        }
        let info = self
            .fabric
            .domain_info(target_space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(VfsError::NotFound)?;
        if info.parent_domain.is_some()
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Err(VfsError::PermissionDenied);
        }
        let can_write = matches!(info.local_role, Some(role) if role.can_edit());
        let effective_writable = writable && can_write;
        let clean_sub = if space_files_subpath.trim().is_empty() {
            VfsPath::root()
        } else {
            VfsPath::parse(space_files_subpath)?
        };
        let anchored = anchor_files_subpath(&clean_sub)?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&self.fabric), target_space);
        let st = backend.stat(&anchored).await?;
        let expected_kind = match kind {
            HandleResourceKind::Directory => VfsNodeKind::Directory,
            HandleResourceKind::File => VfsNodeKind::File,
        };
        if st.kind != expected_kind {
            return Err(VfsError::InvalidInput(format!(
                "picked target '{}' is not a {}",
                clean_sub.as_str(),
                kind.as_str()
            )));
        }
        let obj_ref = backend.resolve_object_ref(&anchored).await?;
        let resource = ResourceRef {
            space: target_space,
            domain: obj_ref.domain,
            object: obj_ref.object,
            kind,
        };
        let subject = proc_ref.subject_key();
        let handle_id = derive_space_handle_id(&subject, &resource);
        let raw_name = display_name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| clean_sub.segments().last())
            .unwrap_or(match kind {
                HandleResourceKind::Directory => "files",
                HandleResourceKind::File => "file",
            });
        let display_name = sanitize_handle_display_name(raw_name, kind);
        let grant = HandleGrant {
            handle_id: handle_id.clone(),
            resource,
            mode: if effective_writable {
                VfsMountMode::Rw
            } else {
                VfsMountMode::Ro
            },
            display_name,
        };
        let decision = if persistent {
            HostGrantDecision::GrantPersistent
        } else {
            HostGrantDecision::GrantSession
        };
        self.grants
            .upsert_handle_grant(&subject, grant.clone(), decision, Some(pid))
            .await?;

        let (mounted, sm_entry, oh_entry) = self
            .mount_handle_grant_on_ns(&proc_ref.namespace, &grant)
            .await?
            .ok_or(VfsError::NotFound)?;
        Self::record_mounted_handle_on_process(&proc_ref, &mounted, sm_entry, oh_entry)?;
        let mounts = proc_ref.namespace.mounts()?.into_iter().map(vfs_mount_info_from).collect();
        Ok(PickedHandleOutcomeInfo {
            handle: picked_handle_info_from(&mounted, persistent, Some(st.size)),
            mounts,
        })
    }

    /// Mounts a host-OS imported file read-only at `/open/<handle>/<name>` for `pid` (zero
    /// base64/Uint8List RPC payload copying; caller reads via standard `api.vfs.*` / `api.media.*`).
    pub async fn grant_picked_host_file(
        &self,
        pid: u64,
        file_name: &str,
        bytes: Vec<u8>,
    ) -> Result<PickedHandleOutcomeInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(VfsError::PermissionDenied);
        }
        let handle_id = self.grants.allocate_ephemeral_handle_id();
        let display_name = sanitize_handle_display_name(file_name, HandleResourceKind::File);
        let size = bytes.len() as u64;
        let mem = Arc::new(MemoryBackend::new());
        let file_rel = VfsPath::parse(&format!("/{display_name}"))?;
        mem.write(&file_rel, &bytes).await?;
        let mount_root = VfsPath::parse(&format!("/open/{handle_id}"))?;
        let full_path = format!("/open/{handle_id}/{display_name}");
        let full_vfs_path = VfsPath::parse(&full_path)?;
        proc_ref.namespace.bind(
            mount_root,
            Arc::new(ReadOnlyBackend::new(mem as Arc<dyn VfsBackend>)),
            false,
            format!("handle-import:{handle_id}"),
        )?;
        if let Ok(mut oh) = proc_ref.open_handles.write() {
            oh.push(BoundOpenFile {
                file_vfs_path: full_vfs_path,
                source: BoundOpenSource::NonSpace,
                target_info: OpenTargetInfo {
                    handle_id: handle_id.clone(),
                    path: full_path.clone(),
                    display_path: display_name.clone(),
                    name: display_name.clone(),
                    mime: "application/octet-stream".to_owned(),
                    action: "view".to_owned(),
                    writable: false,
                },
            });
        }
        let mounts = proc_ref.namespace.mounts()?.into_iter().map(vfs_mount_info_from).collect();
        Ok(PickedHandleOutcomeInfo {
            handle: PickedHandleInfo {
                handle_id,
                kind: HandleResourceKind::File.as_str().to_owned(),
                path: full_path,
                display_name,
                writable: false,
                persistent: false,
                space_hex: None,
                size: Some(size),
            },
            mounts,
        })
    }

    /// Mount an authorized managed child `AccessDomain` under `/domains/<name>` inside `pid`'s namespace
    /// (invoked exclusively by `sys.domains@1::mountChild` / `createChild`).
    pub async fn mount_child_domain(
        &self,
        pid: u64,
        child_domain: AccessDomainId,
        mount_point: Option<&str>,
        writable: bool,
    ) -> Result<(String, bool), VfsError> {
        let proc_ref = self.ensure_domains_read(pid)?;
        let own_space = proc_ref.require_space()?;
        let info = self
            .fabric
            .domain_info(child_domain)
            .await
            .map_err(map_fabric_err)?
            .ok_or(VfsError::NotFound)?;
        let allowed_parent = info.parent_domain == Some(own_space.default_domain())
            || (proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                && info
                    .parent_domain
                    .is_some_and(|parent| proc_ref.has_domain_mount(parent, false)));
        if !allowed_parent {
            return Err(VfsError::PermissionDenied);
        }
        let expected_tag = proc_ref.package_ref.domain_local_key();
        if info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(VfsError::PermissionDenied);
        }
        let child_hex = hex::encode(child_domain.as_bytes());
        let raw_mp = match mount_point.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s.to_owned(),
            None => format!("/domains/{child_hex}"),
        };
        let mp = VfsPath::parse(&raw_mp)?;
        let domains_root = VfsPath::parse("/domains")?;
        let Some(rel) = mp.strip_prefix(&domains_root) else {
            return Err(VfsError::PermissionDenied);
        };
        if rel.is_root() {
            return Err(VfsError::PermissionDenied);
        }
        let can_write =
            !info.parent_access_blocked && matches!(info.local_role, Some(role) if role.can_edit());
        // Mounting a child domain writable requires explicit `kernel.domains.children.manage@1`.
        let pid_can_write_domains =
            proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage);
        let effective_writable = writable && can_write && pid_can_write_domains;
        let norm_mp = mp.as_str().to_owned();
        {
            let sm = proc_ref
                .space_mounts
                .read()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            if sm.iter().any(|m| {
                m.mount_point == norm_mp
                    && m.backend.domain() == child_domain
                    && m.writable == effective_writable
            }) {
                return Ok((norm_mp, effective_writable));
            }
        }
        let child_backend = Arc::new(SpaceVfsBackend::for_domain(
            Arc::clone(&self.fabric),
            child_domain,
        ));
        let backend: Arc<dyn VfsBackend> = if effective_writable {
            Arc::clone(&child_backend) as Arc<dyn VfsBackend>
        } else {
            Arc::new(ReadOnlyBackend::new(
                Arc::clone(&child_backend) as Arc<dyn VfsBackend>
            ))
        };
        proc_ref.namespace.bind(
            mp,
            backend,
            effective_writable,
            format!("domain:{child_hex}"),
        )?;
        {
            let mut sm = proc_ref
                .space_mounts
                .write()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            sm.retain(|m| m.mount_point != norm_mp);
            sm.push(BoundSpaceMount {
                backend: child_backend,
                mount_point: norm_mp.clone(),
                space_subpath: "/".to_owned(),
                writable: effective_writable,
            });
        }
        Ok((norm_mp, effective_writable))
    }

    pub fn unmount_child_domain(
        &self,
        pid: u64,
        mount_point: &str,
    ) -> Result<Option<AccessDomainId>, VfsError> {
        let proc_ref = self.ensure_domains_read(pid)?;
        let mp = VfsPath::parse(mount_point)?;
        let domains_root = VfsPath::parse("/domains")?;
        let Some(rel) = mp.strip_prefix(&domains_root) else {
            return Err(VfsError::PermissionDenied);
        };
        if rel.is_root() {
            return Err(VfsError::PermissionDenied);
        }
        let norm_mp = mp.as_str().to_owned();
        let mut sm = proc_ref
            .space_mounts
            .write()
            .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
        let removed_domain = sm
            .iter()
            .find(|m| m.mount_point == norm_mp)
            .map(|m| m.backend.domain());
        let removed = proc_ref.namespace.unbind(&mp)?;
        if removed {
            sm.retain(|m| m.mount_point != norm_mp);
            return Ok(removed_domain);
        }
        Ok(None)
    }

    async fn resolve_open_inner(
        &self,
        caller: &AppProcess,
        raw_path: &str,
        raw_action: &str,
        force_chooser: bool,
    ) -> Result<(OpenResolution, VfsPath, ResolvedCallerSource, SpaceId, bool), VfsError> {
        if !caller.has_kernel_contract(KernelContract::PortalOpen) {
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
        let files_partition = VfsPath::parse("/files")?;
        let local_root = VfsPath::parse("/local")?;
        let target_space = match &source {
            ResolvedCallerSource::Space {
                space_path,
                space_backend,
                source_resource,
                display_path,
                ..
            } => {
                let dom = space_backend.domain();
                let parent_dom = self
                    .fabric
                    .domain_info(dom)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|info| info.parent_domain);
                // Partition boundary guard: on root Spaces, delegated `intent:open` handles may
                // only be issued for user files inside `files/` (or already-bound child domains /
                // the app's own `/data` folder). Never hand out raw internal `data/`, `apps/`,
                // `etc/`, or `share/` partitions from a Space root mount via `intent:open`.
                if source_resource.is_none() && parent_dom.is_none() {
                    let in_spaces_tree = display_path.starts_with("/spaces/");
                    let is_own_data_mount =
                        display_path == "/data" || display_path.starts_with("/data/");
                    if (in_spaces_tree || !is_own_data_mount)
                        && space_path.strip_prefix(&files_partition).is_none()
                    {
                        return Err(VfsError::PermissionDenied);
                    }
                }
                match parent_dom {
                    Some(parent) => SpaceId::from_domain(parent),
                    None => SpaceId::from_domain(dom),
                }
            }
            ResolvedCallerSource::NonSpace { backend_path, .. } => {
                if backend_path == &local_root || backend_path.strip_prefix(&local_root).is_some() {
                    return Err(VfsError::PermissionDenied);
                }
                caller.require_space()?
            }
        };
        let space_writable = self.space_is_writable(target_space).await?;
        let source_writable = match &source {
            ResolvedCallerSource::Space { writable, .. } => *writable && space_writable,
            ResolvedCallerSource::NonSpace { writable, .. } => *writable,
        };
        let effective_writable = source_writable && action == "edit";

        let content = if super::content_type::has_known_extension(file_name) {
            sniff_content_type(file_name, &[])
        } else {
            let prefix_bytes = match caller.namespace.read_range(&vfs_path, 0, 4096).await {
                Ok(chunk) => chunk.into_data(),
                Err(VfsError::MissingObject) => Vec::new(),
                Err(e) => return Err(e),
            };
            sniff_content_type(file_name, &prefix_bytes)
        };
        let installed = self.list_installed_unlocked(target_space).await?;
        let bindings = list_bindings(&self.local_fs, target_space).await?;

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
        Ok((resolution, vfs_path, source, target_space, space_writable))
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
        let (resolution, _, _, _, _) = self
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
        if !caller.has_kernel_contract(KernelContract::PortalOpen)
            || !desktop.has_kernel_contract(KernelContract::Wm)
        {
            return Err(VfsError::PermissionDenied);
        }
        let caller_space = caller.require_space()?;
        let is_session_workbench = desktop.has_kernel_contract(KernelContract::Wm);
        if save_binding.is_some() && !(desktop.has_pkg_manage() || caller.has_pkg_manage()) {
            return Err(VfsError::PermissionDenied);
        }

        let _guard = self.registry_lock.lock().await;
        let (resolution, vfs_path, source, target_space, can_write) =
            Box::pin(self.resolve_open_inner(&caller, raw_path, raw_action, true)).await?;
        if !is_session_workbench {
            let desktop_space = desktop.require_space()?;
            if caller_space != desktop_space && target_space != desktop_space {
                return Err(VfsError::PermissionDenied);
            }
        }
        if matches!(resolution.decision, OpenDecision::NoHandler) {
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
            let cur_hex = hex::encode(target_space.as_bytes());
            if let Some(pref) = matching_cands
                .iter()
                .find(|c| c.source_space_hex.as_deref() == Some(cur_hex.as_str()))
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
                &self.local_fs,
                target_space,
                scope,
                actual_kind,
                &key,
                target_app_id,
                chosen_cand.source_space_hex.clone(),
                None,
            ))
            .await?;
        }

        let file_name = vfs_path.file_segment().ok_or(VfsError::InvalidPath)?;

        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        let mut resolved_pkg = Box::pin(resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            target_space,
            personal_space,
            chosen_cand.source_space_hex.as_deref(),
            target_app_id,
            desktop.safe_mode,
        ))
        .await?;
        drop(_guard);
        if resolved_pkg.manifest.provides_contract(CONTRACT_SURFACE_WM) {
            return Err(VfsError::PermissionDenied);
        }
        let matched_unit_id = resolved_pkg
            .manifest
            .units
            .iter()
            .find(|u| {
                u.kind == UnitKind::Surface
                    && u.triggers.iter().any(|t| {
                        matches!(t, UnitTrigger::Intent { id, .. } if id == &chosen_cand.handler_id)
                    })
            })
            .map(|u| u.id.clone());
        let unit = narrow_package_to_surface_unit(&mut resolved_pkg, matched_unit_id.as_deref())?;
        let launch_type = resolved_pkg.manifest.launch_type;
        let resolved_source_space = resolved_pkg.source_space;

        if matches!(launch_type, LaunchType::Specified | LaunchType::Singleton)
            && let ResolvedCallerSource::Space {
                ref space_path,
                ref space_backend,
                ref source_resource,
                ..
            } = source
        {
            let target_ref = match source_resource {
                Some(res) => Some((res.domain(), res.object())),
                None => space_backend
                    .resolve_object_ref(space_path)
                    .await
                    .ok()
                    .map(|r| (r.domain, r.object)),
            };
            if let Some((existing_proc, existing_target)) = self.find_existing_open_file(
                desktop_pid,
                target_space,
                target_app_id,
                &unit.id,
                resolved_source_space,
                target_ref,
                space_path,
                resolution.writable,
            )? {
                return Ok(CommittedOpen {
                    outcome: CommittedOpenOutcome::ReusedExisting {
                        pid: existing_proc.pid,
                    },
                    target: existing_target,
                });
            }
        }

        if launch_type == LaunchType::Singleton
            && let Some(existing_proc) = self.find_running_child(
                desktop_pid,
                target_space,
                target_app_id,
                &unit.id,
                resolved_source_space,
            )?
        {
            let target = bind_source_to_process(
                &existing_proc,
                source,
                &file_name,
                resolution.mime,
                &resolution.action,
                resolution.writable,
            )
            .await?;
            return Ok(CommittedOpen {
                outcome: CommittedOpenOutcome::ReusedExisting {
                    pid: existing_proc.pid,
                },
                target,
            });
        }

        let resolved_target_ref = if let ResolvedCallerSource::Space {
            ref space_path,
            ref space_backend,
            ref source_resource,
            ..
        } = source
        {
            match source_resource {
                Some(res) => Some((res.domain(), res.object())),
                None => space_backend
                    .resolve_object_ref(space_path)
                    .await
                    .ok()
                    .map(|r| (r.domain, r.object)),
            }
        } else {
            None
        };
        let pkg_ref = resolved_pkg.package_ref();
        let unit_id = unit.id.clone();
        let launch_type = unit.launch_type;
        let title =
            super::manifest::resolve_localized_text(&resolved_pkg.manifest.name, "en").to_owned();
        let app_id_owned = resolved_pkg.app_id.clone();
        let (target_proc, mut launched) = Box::pin(self.build_and_register_process(
            Some(target_space),
            resolved_pkg,
            SpawnProcessOptions {
                ppid: Some(desktop_pid),
                kind: ProcessKind::Gui,
                unit,
                can_write_space: can_write,
                safe_mode: desktop.safe_mode,
            },
        ))
        .await?;
        let target = bind_source_to_process(
            &target_proc,
            source,
            &file_name,
            resolution.mime,
            &resolution.action,
            resolution.writable,
        )
        .await?;
        launched.mounts = target_proc.namespace.mounts()?;

        let specified_meta = if launch_type == LaunchType::Specified {
            resolved_target_ref.map(|(res_domain, res_obj)| SpecifiedTargetMeta {
                target_key: SpecifiedTargetMeta::target_key_for(res_domain, res_obj),
                resource_domain_hex: hex::encode(res_domain.as_bytes()),
                resource_object_hex: hex::encode(res_obj.as_bytes()),
                handle_id: target.handle_id.clone(),
                requested_action: target.action.clone(),
                writable: target.writable,
            })
        } else {
            None
        };
        if let Ok(mut guard) = self.instances.write() {
            let reg_space_hex = hex::encode(target_proc.space.unwrap_or(target_space).as_bytes());
            let _ = guard.register_new_running(
                launched.pid,
                reg_space_hex,
                target_proc.domain_kind,
                &pkg_ref,
                app_id_owned,
                unit_id,
                title,
                launched.icon_data_url.clone(),
                launch_type,
                specified_meta,
                None,
                LaunchOrigin::DerivedIntent,
                None,
            );
        }

        Ok(CommittedOpen {
            outcome: CommittedOpenOutcome::SpawnedNew(Box::new(launched)),
            target,
        })
    }

    fn resolve_target_space_opt(
        caller: &AppProcess,
        target_space_hex: Option<&str>,
    ) -> Result<SpaceId, VfsError> {
        if let Some(raw) = target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            let bytes = hex::decode(raw)
                .map_err(|_| VfsError::InvalidInput("invalid target_space_hex".into()))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| VfsError::InvalidInput("target_space_hex must be 32 bytes".into()))?;
            return Ok(SpaceId::from_bytes(arr));
        }
        caller.require_space()
    }

    pub async fn commit_save_as(
        &self,
        caller_pid: u64,
        dir_subpath: &str,
        file_name: &str,
        data: &[u8],
        target_space_hex: Option<&str>,
    ) -> Result<OpenTargetInfo, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_kernel_contract(KernelContract::PortalSaveAs) {
            return Err(VfsError::PermissionDenied);
        }
        let target_space = Self::resolve_target_space_opt(&caller, target_space_hex)?;
        if !self.space_is_writable(target_space).await? {
            return Err(VfsError::ReadOnly);
        }
        let space_backend = Arc::new(SpaceVfsBackend::for_space(
            Arc::clone(&self.fabric),
            target_space,
        ));
        let requested_dir = VfsPath::parse(dir_subpath)?;
        let dir_path = anchor_files_subpath(&requested_dir)?;
        let dir_stat = space_backend.stat(&dir_path).await?;
        if dir_stat.kind != VfsNodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        let file_seg = VfsSegment::parse(file_name)?;
        let target_space_path = dir_path.join_validated_segment(&file_seg);
        space_backend.write(&target_space_path, data).await?;
        let resolved = space_backend.resolve_object_ref(&target_space_path).await?;
        let res_backend = Arc::new(SpaceResourceBackend::new(
            Arc::clone(&self.fabric),
            resolved.domain,
            resolved.object,
            file_seg.clone(),
            true,
        ));

        let content = sniff_content_type(file_seg.as_str(), data);
        let display_rel = requested_dir.join_validated_segment(&file_seg);
        let display_path = if caller.space == Some(target_space) && target_space_hex.is_none() {
            format!("/space{}", display_rel.as_str())
        } else {
            format!(
                "/spaces/{}/files{}",
                hex::encode(target_space.as_bytes()),
                display_rel.as_str()
            )
        };
        caller.bind_single_file_handle(BindSingleFileParams {
            source: BindFileSource::Space {
                space_path: target_space_path,
                space_backend,
                resource: res_backend,
            },
            display_path,
            file_name: &file_seg,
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
        target_space_hex: Option<&str>,
    ) -> Result<SaveAsStreamTarget, VfsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_kernel_contract(KernelContract::PortalSaveAs) {
            return Err(VfsError::PermissionDenied);
        }
        let target_space = Self::resolve_target_space_opt(&caller, target_space_hex)?;
        if !self.space_is_writable(target_space).await? {
            return Err(VfsError::ReadOnly);
        }
        let space_backend = Arc::new(SpaceVfsBackend::for_space(
            Arc::clone(&self.fabric),
            target_space,
        ));
        let requested_dir = VfsPath::parse(dir_subpath)?;
        let dir_path = anchor_files_subpath(&requested_dir)?;
        let dir_stat = space_backend.stat(&dir_path).await?;
        if dir_stat.kind != VfsNodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        let file_seg = VfsSegment::parse(file_name)?;
        let target_space_path = dir_path.join_validated_segment(&file_seg);
        let stream = space_backend
            .begin_streaming_write(&target_space_path, None, BlobCompressionPolicy::default())
            .await?;
        Ok(SaveAsStreamTarget {
            target_space,
            space_backend,
            target_space_path,
            file_name: file_seg,
            stream,
            header_preview: Vec::new(),
        })
    }

    /// Consumes `target` by value to commit the save-as stream, aborting the underlying blob
    /// session if pre-commit authorization checks fail.
    pub async fn commit_save_as_stream(
        &self,
        caller_pid: u64,
        target: SaveAsStreamTarget,
    ) -> Result<OpenTargetInfo, VfsError> {
        let target_space = target.target_space;
        let preflight = async {
            let caller = self.process(caller_pid)?;
            if !caller.has_kernel_contract(KernelContract::PortalSaveAs) {
                return Err(VfsError::PermissionDenied);
            }
            if !self.space_is_writable(target_space).await? {
                return Err(VfsError::ReadOnly);
            }
            Ok(caller)
        }
        .await;
        let caller = match preflight {
            Ok(c) => c,
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort abort of save_as stream when pre-commit check fails"
                )]
                let _ = target.abort().await;
                return Err(err);
            }
        };
        let SaveAsStreamTarget {
            target_space,
            space_backend,
            target_space_path,
            file_name,
            stream,
            header_preview,
        } = target;
        let _ver = space_backend.commit_streaming_write(stream).await?;
        let resolved = space_backend.resolve_object_ref(&target_space_path).await?;
        let res_backend = Arc::new(SpaceResourceBackend::new(
            Arc::clone(space_backend.fabric()),
            resolved.domain,
            resolved.object,
            file_name.clone(),
            true,
        ));
        let content = sniff_content_type(file_name.as_str(), &header_preview);
        let display_rel = target_space_path
            .strip_prefix(&VfsPath::parse("/files")?)
            .unwrap_or_else(|| target_space_path.clone());
        let display_path = if caller.space == Some(target_space) {
            format!("/space{}", display_rel.as_str())
        } else {
            format!(
                "/spaces/{}/files{}",
                hex::encode(target_space.as_bytes()),
                display_rel.as_str()
            )
        };
        caller.bind_single_file_handle(BindSingleFileParams {
            source: BindFileSource::Space {
                space_path: target_space_path,
                space_backend,
                resource: res_backend,
            },
            display_path,
            file_name: &file_name,
            mime: content.mime,
            action: "edit",
            writable: true,
        })
    }

    pub fn ensure_wm(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::Wm) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_bindings_manage(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        self.ensure_pkg_manage(pid)
    }

    pub fn ensure_pkg_manage(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_manage() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_pkg_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_read() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_security_action(
        &self,
        pid: u64,
        contract: KernelContract,
    ) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_security_action(contract) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Resolves a target Space for `members.list`, enforcing graded domain read contracts
    /// (`kernel.domains.read@1` for own Space, `kernel.domains.all.read@1` for any joined Space;
    /// `kernel.domains.children.read@1` is denied).
    /// Returns `(process, space, include_private_aliases, allow_default_backfill)`.
    pub fn ensure_members_read(
        &self,
        pid: u64,
        target_space_hex: Option<&str>,
    ) -> Result<(Arc<AppProcess>, SpaceId, bool, bool), VfsError> {
        let proc_ref = self.process(pid)?;
        let space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let target = parse_space_id_hex(raw)?;
                if proc_ref.space == Some(target) {
                    if !proc_ref.has_kernel_contract(KernelContract::DomainsRead) {
                        return Err(VfsError::PermissionDenied);
                    }
                } else if !proc_ref.has_kernel_contract(KernelContract::DomainsAllRead) {
                    return Err(VfsError::PermissionDenied);
                }
                target
            }
            None => {
                if !proc_ref.has_kernel_contract(KernelContract::DomainsRead) {
                    return Err(VfsError::PermissionDenied);
                }
                proc_ref.require_space()?
            }
        };
        let include_private_aliases = proc_ref.domain_kind == DomainKind::Home
            && proc_ref.has_vfs_mount(SpaceScope::All, SpaceTreeNode::Members, false);
        let allow_default_backfill = proc_ref.domain_kind == DomainKind::Home
            && proc_ref.has_vfs_mount(SpaceScope::All, SpaceTreeNode::Members, true);
        Ok((
            proc_ref,
            space,
            include_private_aliases,
            allow_default_backfill,
        ))
    }

    /// Resolves read scope for `members.getSelfProfile`: requires either `members` mount or
    /// `kernel.domains.read@1` / `kernel.domains.all.read@1`.
    pub fn ensure_etc_members_profile_read(
        &self,
        pid: u64,
        target_space_hex: Option<&str>,
    ) -> Result<(Option<SpaceId>, bool), VfsError> {
        let proc_ref = self.process(pid)?;
        let personal_space = SpaceId::personal(proc_ref.actor);
        let can_read_default = proc_ref.domain_kind == DomainKind::Home
            && proc_ref.has_vfs_mount(SpaceScope::Current, SpaceTreeNode::Members, false);
        let can_read_all_spaces = proc_ref.has_vfs_mount(
            SpaceScope::All,
            SpaceTreeNode::Members,
            false,
        ) || proc_ref.has_kernel_contract(KernelContract::DomainsAllRead);
        let can_read_current = can_read_all_spaces
            || proc_ref.has_vfs_mount(SpaceScope::Current, SpaceTreeNode::Members, false)
            || proc_ref.has_kernel_contract(KernelContract::DomainsRead);

        if !can_read_default && !can_read_current {
            return Err(VfsError::PermissionDenied);
        }

        let resolved_space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let sp = parse_space_id_hex(raw)?;
                if (sp == personal_space && can_read_default)
                    || (proc_ref.space == Some(sp) && can_read_current)
                    || can_read_all_spaces
                {
                    Some(sp)
                } else {
                    return Err(VfsError::PermissionDenied);
                }
            }
            None => {
                if can_read_current {
                    proc_ref.space
                } else {
                    Some(personal_space)
                }
            }
        };
        Ok((resolved_space, can_read_default))
    }

    /// Guard for mutating Personal Space default profile & propagating to Spaces:
    /// requires `DomainKind::Home` + writable `members` mount on Home (`Current <= All`).
    pub fn ensure_personal_etc_members_write(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if proc_ref.domain_kind != DomainKind::Home
            || !proc_ref.has_vfs_mount(SpaceScope::Current, SpaceTreeNode::Members, true)
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Guard for mutating a non-Personal Space's own member profile entry (`/etc/members/profiles` + `avatars/`).
    pub fn ensure_space_etc_members_write(
        &self,
        pid: u64,
        target_space_hex: Option<&str>,
    ) -> Result<(Arc<AppProcess>, SpaceId, bool), VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_vfs_mount(SpaceScope::All, SpaceTreeNode::Members, true) {
            return Err(VfsError::PermissionDenied);
        }
        let space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_space_id_hex(raw)?,
            None => proc_ref.require_space()?,
        };
        if space == SpaceId::personal(proc_ref.actor) {
            return Err(VfsError::PermissionDenied);
        }
        let include_default = proc_ref.domain_kind == DomainKind::Home;
        Ok((proc_ref, space, include_default))
    }

    /// Guard for mutating private member aliases (`/home/etc/member_aliases.json`):
    /// requires `DomainKind::Home` + writable `all_spaces/members` mount.
    pub fn ensure_member_aliases_write(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if proc_ref.domain_kind != DomainKind::Home
            || !proc_ref.has_vfs_mount(SpaceScope::All, SpaceTreeNode::Members, true)
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Guard for root Space governance (`listGrants`, `createInvitation`, `revokeGrant`,
    /// `setMemberRole`, `removeMember`, `transferOwnership`): strictly requires
    /// `kernel.domains.governance@1` (NEVER `kernel.domains.children.manage@1`) and rejects Personal Space on writes.
    pub fn ensure_governable_space(
        &self,
        pid: u64,
        target_space_hex: Option<&str>,
        allow_personal: bool,
    ) -> Result<(Arc<AppProcess>, SpaceId), VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
            return Err(VfsError::PermissionDenied);
        }
        let space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let target = parse_space_id_hex(raw)?;
                if proc_ref.space != Some(target)
                    && !proc_ref.has_kernel_contract(KernelContract::SpacesRead)
                    && !proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                {
                    return Err(VfsError::PermissionDenied);
                }
                target
            }
            None => proc_ref.require_space()?,
        };
        if !allow_personal && space == SpaceId::personal(proc_ref.actor) {
            return Err(VfsError::PermissionDenied);
        }
        Ok((proc_ref, space))
    }

    /// `kernel.domains.children.manage@1` does NOT implicitly grant read; callers needing both must declare both.
    pub fn ensure_domains_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_any_domain_read() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Allows connecting to child-domain service operations only;
    /// `kernel.domains.governance@1` does NOT unlock child-domain operations.
    pub fn ensure_domains_any(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_any_domain_read()
            || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage))
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_domains_manage_app_children(
        &self,
        pid: u64,
    ) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Evaluates whether `pid` is authorized to send an outbound HTTP(S) request to `(scheme, host, port)`
    /// against its granted `io:http:<pattern>` allowlist and unified `GrantStore` scheme-bound
    /// endpoint grants `(Actor, ContextDomain, PackageRef, UnitId, scheme, host, port)`.
    pub async fn check_process_http_target(
        &self,
        pid: u64,
        scheme: &str,
        host: &str,
        port: u16,
    ) -> Result<HttpHostPolicyDecision, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_http_egress() {
            return Ok(HttpHostPolicyDecision::Denied {
                reason: "process lacks io:http capability".into(),
            });
        }
        let Ok(parsed_scheme) = HttpEndpointScheme::parse(scheme) else {
            return Ok(HttpHostPolicyDecision::Denied {
                reason: format!("unsupported scheme '{scheme}'"),
            });
        };
        let norm_host = normalize_endpoint_host(host)?;
        let ep = HttpEndpointGrant::new(parsed_scheme, &norm_host, port)?;
        let is_local_or_private = is_loopback_or_private_literal(&ep.host);
        let subject = proc_ref.subject_key();

        // 1. Check explicit per-(subject, scheme, host, port) GrantStore entry
        //    (session overlaid on persistent; HTTPS approval never downgrades to HTTP).
        let snap = self.grants.snapshot_for_subject(&subject, Some(pid)).await?;
        if let Some(state) = snap.http_endpoints.get(&ep) {
            return match state {
                GrantState::Granted { .. } => Ok(HttpHostPolicyDecision::Allowed {
                    is_explicit_loopback: is_local_or_private,
                }),
                GrantState::Denied => Ok(HttpHostPolicyDecision::Denied {
                    reason: format!("endpoint '{}' denied by grant store", ep.canonical_key()),
                }),
                GrantState::Prompt => Ok(HttpHostPolicyDecision::RequiresApproval {
                    host: ep.host,
                    port,
                    scheme: parsed_scheme.as_str().to_owned(),
                }),
            };
        }

        // 2. Loopback/private targets NEVER match static public allowlists (including "*")
        //    and always require explicit runtime scheme://host:port approval!
        if is_local_or_private {
            return Ok(HttpHostPolicyDecision::RequiresApproval {
                host: ep.host,
                port,
                scheme: parsed_scheme.as_str().to_owned(),
            });
        }

        // 3. Non-loopback static targets require HTTPS by default.
        if parsed_scheme != HttpEndpointScheme::Https {
            return Ok(HttpHostPolicyDecision::RequiresApproval {
                host: ep.host,
                port,
                scheme: parsed_scheme.as_str().to_owned(),
            });
        }

        if proc_ref
            .http_hosts()
            .iter()
            .any(|pat| http_host_matches_pattern(pat, &ep.host))
        {
            return Ok(HttpHostPolicyDecision::Allowed {
                is_explicit_loopback: false,
            });
        }

        Ok(HttpHostPolicyDecision::RequiresApproval {
            host: ep.host,
            port,
            scheme: parsed_scheme.as_str().to_owned(),
        })
    }

    fn parse_permission_target(input: &PermissionTargetInput) -> Result<GrantTarget, VfsError> {
        match input {
            PermissionTargetInput::Capability { key } => {
                let cap = GrantedCapability::parse_key(key).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid capability key '{key}'"))
                })?;
                Ok(GrantTarget::Capability(cap))
            }
            PermissionTargetInput::HttpEndpoint { scheme, host, port } => {
                let sch = HttpEndpointScheme::parse(scheme)?;
                let ep = HttpEndpointGrant::new(sch, host, *port)?;
                Ok(GrantTarget::HttpEndpoint(ep))
            }
            PermissionTargetInput::Handle { handle_id } => {
                let hid = validate_handle_id(handle_id)?;
                Ok(GrantTarget::Handle(hid))
            }
        }
    }

    fn package_effective_caps_for_subject(
        &self,
        subject: &SubjectKey,
        extra_base: Option<&BTreeSet<GrantedCapability>>,
    ) -> BTreeSet<GrantedCapability> {
        let mut combined = extra_base.cloned().unwrap_or_default();
        if let Ok(map) = self.processes.read() {
            for proc_ref in map.values() {
                let pk = proc_ref.subject_key();
                if pk.actor_hex == subject.actor_hex
                    && pk.context_domain_hex == subject.context_domain_hex
                    && pk.package_ref_key == subject.package_ref_key
                {
                    combined.extend(proc_ref.capability_set_snapshot());
                }
            }
        }
        combined
    }

    /// Queries the live permission state for `pid` against `target` without side effects.
    pub async fn permissions_query(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionQueryInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let target = Self::parse_permission_target(input)?;
        let subject = proc_ref.subject_key();
        let snap = self.grants.snapshot_for_subject(&subject, Some(pid)).await?;

        match target {
            GrantTarget::Capability(cap) => {
                // Undeclared capability is unconditionally Denied (never prompts!).
                let declared = proc_ref
                    .declared_capabilities()
                    .iter()
                    .any(|decl| cap.is_covered_by(decl));
                if !declared {
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                }
                if let Some(explicit) = snap.capabilities.get(&cap) {
                    return Ok(permission_query_info_from(*explicit, None));
                }
                if snap
                    .capabilities
                    .iter()
                    .any(|(held, st)| st.is_granted() && cap.is_runtime_granted_by(held))
                {
                    let pers = snap
                        .capabilities
                        .iter()
                        .find_map(|(held, st)| match st {
                            GrantState::Granted { persistence }
                                if cap.is_runtime_granted_by(held) =>
                            {
                                Some(*persistence)
                            }
                            _ => None,
                        })
                        .unwrap_or(GrantPersistence::Persistent);
                    return Ok(permission_query_info_from(
                        GrantState::Granted { persistence: pers },
                        None,
                    ));
                }
                if proc_ref.has_capability(&cap) {
                    return Ok(permission_query_info_from(
                        GrantState::Granted {
                            persistence: GrantPersistence::Persistent,
                        },
                        None,
                    ));
                }
                // Userland wildcard `srv:connect:*` approved at install enables per-contract Prompt.
                if matches!(
                    cap,
                    GrantedCapability::Srv(super::manifest::SrvGrant::Userland(
                        super::manifest::ContractPattern::Exact(_)
                    ))
                ) && proc_ref.has_capability(&GrantedCapability::Srv(
                    super::manifest::SrvGrant::Userland(super::manifest::ContractPattern::Any),
                )) {
                    return Ok(permission_query_info_from(GrantState::Prompt, None));
                }
                Ok(permission_query_info_from(GrantState::Denied, None))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let decision = self
                    .check_process_http_target(pid, ep.scheme.as_str(), &ep.host, ep.port)
                    .await?;
                match decision {
                    HttpHostPolicyDecision::Allowed { .. } => {
                        let pers = match snap.http_endpoints.get(&ep) {
                            Some(GrantState::Granted { persistence }) => *persistence,
                            _ => GrantPersistence::Persistent,
                        };
                        Ok(permission_query_info_from(
                            GrantState::Granted { persistence: pers },
                            None,
                        ))
                    }
                    HttpHostPolicyDecision::RequiresApproval { .. } => {
                        Ok(permission_query_info_from(GrantState::Prompt, None))
                    }
                    HttpHostPolicyDecision::Denied { .. } => {
                        Ok(permission_query_info_from(GrantState::Denied, None))
                    }
                }
            }
            GrantTarget::Handle(handle_id) => {
                let Some((grant, state)) = snap.handles.get(&handle_id) else {
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                };
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    } | GrantState::Prompt
                );
                if state.is_granted() {
                    let is_mounted = proc_ref
                        .durable_handles
                        .read()
                        .ok()
                        .and_then(|dh| dh.get(&handle_id).cloned());
                    if let Some(mounted) = is_mounted {
                        return Ok(permission_query_info_from(
                            *state,
                            Some(picked_handle_info_from(&mounted, persistent, None)),
                        ));
                    }
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                }
                Ok(permission_query_info_from(
                    *state,
                    Some(picked_handle_info_from(grant, persistent, None)),
                ))
            }
        }
    }

    /// Evaluates a `permissions.request` from `pid`:
    /// - Already granted -> returns `Granted` immediately without modal.
    /// - Undeclared / `Denied` / violates dual redlines -> silently returns `Denied` (never prompts!).
    /// - `Prompt` -> issues a single-use kernel `PendingHostApproval` ticket for the L5 Grant Sheet.
    pub async fn permissions_prepare_request(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionRequestOutcomeInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let query = self.permissions_query(pid, input).await?;
        match query.state {
            PermissionStateKind::Granted => {
                return Ok(PermissionRequestOutcomeInfo {
                    state: PermissionStateKind::Granted,
                    persistence: query.persistence,
                    approval_id: None,
                    reason: None,
                    handle: query.handle,
                });
            }
            PermissionStateKind::Denied => {
                return Ok(PermissionRequestOutcomeInfo {
                    state: PermissionStateKind::Denied,
                    persistence: None,
                    approval_id: None,
                    reason: Some("permission is denied or undeclared in manifest".into()),
                    handle: None,
                });
            }
            PermissionStateKind::Prompt => {}
        }

        let target = Self::parse_permission_target(input)?;
        let subject = proc_ref.subject_key();
        let kind = match target {
            GrantTarget::Capability(cap) => {
                // Pre-check dual redlines before ever presenting a prompt to the user.
                let mut candidate = self.package_effective_caps_for_subject(&subject, None);
                candidate.insert(cap.clone());
                if let Err(err) = validate_capability_invariants(&candidate, proc_ref.manifest_scope)
                {
                    return Ok(PermissionRequestOutcomeInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        approval_id: None,
                        reason: Some(err.to_string()),
                        handle: None,
                    });
                }
                PendingApprovalKind::Capability(cap)
            }
            GrantTarget::HttpEndpoint(ep) => PendingApprovalKind::HttpEndpoint(ep),
            GrantTarget::Handle(handle_id) => PendingApprovalKind::HandleRegrant { handle_id },
        };
        let ticket = self.grants.issue_pending_approval(pid, subject, kind)?;
        Ok(PermissionRequestOutcomeInfo {
            state: PermissionStateKind::Prompt,
            persistence: None,
            approval_id: Some(ticket.approval_id),
            reason: None,
            handle: query.handle,
        })
    }

    async fn apply_hot_grant_to_live_processes(
        &self,
        subject: &SubjectKey,
        target: &GrantTarget,
        state: GrantState,
        handle_opt: Option<&HandleGrant>,
    ) -> Result<Vec<PermissionProcessUpdateInfo>, VfsError> {
        let matching: Vec<Arc<AppProcess>> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| &p.subject_key() == subject && !p.namespace.is_invalidated())
                .cloned()
                .collect()
        };
        let mut updates = Vec::with_capacity(matching.len());
        for proc_ref in matching {
            if let GrantState::Granted {
                persistence: GrantPersistence::Session { pid: session_pid },
            } = state
                && proc_ref.pid != session_pid
            {
                continue;
            }
            match target {
                GrantTarget::Capability(cap) => {
                    if state.is_granted() {
                        if let Ok(mut caps) = proc_ref.capabilities.write() {
                            caps.insert(cap.clone());
                        }
                        if matches!(cap, GrantedCapability::Vfs(VfsGrant::LocalRead))
                            && proc_ref.domain_kind == DomainKind::Home
                        {
                            let local_ro = slice_backend_subtree(
                                Arc::clone(&self.local_fs) as Arc<dyn VfsBackend>,
                                None,
                                false,
                            );
                            let local_path = VfsPath::parse("/local")?;
                            let _ = proc_ref.namespace.unbind(&local_path)?;
                            proc_ref
                                .namespace
                                .bind(local_path, local_ro, false, "local-root")?;
                        }
                    } else {
                        if let Ok(mut caps) = proc_ref.capabilities.write() {
                            caps.remove(cap);
                        }
                        match cap {
                            GrantedCapability::Vfs(VfsGrant::LocalRead) => {
                                let _ = proc_ref.namespace.unbind(&VfsPath::parse("/local")?)?;
                            }
                            GrantedCapability::Vfs(VfsGrant::Space(m)) => {
                                Self::unbind_revoked_space_mount(&proc_ref, m)?;
                            }
                            _ => {}
                        }
                    }
                }
                GrantTarget::Handle(handle_id) => {
                    if state.is_granted() {
                        if let Some(h) = handle_opt
                            && let Some((mounted_grant, sm_entry, oh_entry)) = self
                                .mount_handle_grant_on_ns(&proc_ref.namespace, h)
                                .await?
                        {
                            Self::record_mounted_handle_on_process(
                                &proc_ref,
                                &mounted_grant,
                                sm_entry,
                                oh_entry,
                            )?;
                        }
                    } else {
                        let _ = Self::unmount_handle_on_process(&proc_ref, handle_id)?;
                    }
                }
                GrantTarget::HttpEndpoint(_) => {}
            }
            updates.push(PermissionProcessUpdateInfo {
                pid: proc_ref.pid,
                mounts: proc_ref
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(vfs_mount_info_from)
                    .collect(),
                capabilities: proc_ref.capabilities(),
            });
        }
        Ok(updates)
    }

    fn unbind_revoked_space_mount(
        proc_ref: &AppProcess,
        revoked: &SpaceMountGrant,
    ) -> Result<(), VfsError> {
        match revoked.scope {
            SpaceScope::All => {
                let mounts = proc_ref.namespace.mounts()?;
                let suffix = match revoked.node.kind() {
                    SpaceTreeNodeKind::Files => Some("/files"),
                    SpaceTreeNodeKind::OwnData => Some("/data"),
                    SpaceTreeNodeKind::Apps => Some("/apps"),
                    SpaceTreeNodeKind::Members => Some("/etc/members"),
                    SpaceTreeNodeKind::Root => None,
                };
                for m in mounts {
                    let is_spaces = m.mount_point.as_str().starts_with("/spaces/");
                    if !is_spaces {
                        continue;
                    }
                    let matches_node = match suffix {
                        Some(s) => m.mount_point.as_str().ends_with(s),
                        None => m.mount_point.segments().count() == 2,
                    };
                    if matches_node {
                        let _ = proc_ref.namespace.unbind(&m.mount_point)?;
                        if let Ok(mut sm) = proc_ref.space_mounts.write() {
                            sm.retain(|b| b.mount_point != m.mount_point.as_str());
                        }
                    }
                }
                if revoked.node.kind() == SpaceTreeNodeKind::Members
                    && proc_ref.domain_kind == DomainKind::Home
                {
                    let _ = proc_ref.namespace.unbind(&VfsPath::parse("/home/etc")?)?;
                    if proc_ref
                        .vfs_mount_mode(SpaceScope::Current, SpaceTreeNodeKind::Members)
                        .is_none()
                    {
                        let _ = proc_ref
                            .namespace
                            .unbind(&VfsPath::parse("/home/etc/members")?)?;
                    }
                }
            }
            SpaceScope::Current => {
                let mp = match &revoked.node {
                    SpaceTreeNode::OwnData => Some("/data"),
                    SpaceTreeNode::Root => Some("/space-root"),
                    SpaceTreeNode::Members => Some("/etc/members"),
                    SpaceTreeNode::Files { .. } | SpaceTreeNode::Apps => None,
                };
                if let Some(p) = mp {
                    let _ = proc_ref.namespace.unbind(&VfsPath::parse(p)?)?;
                    if let Ok(mut sm) = proc_ref.space_mounts.write() {
                        sm.retain(|b| b.mount_point != p);
                    }
                }
                if matches!(revoked.node, SpaceTreeNode::Files { .. }) {
                    let files_prefix = VfsPath::parse("/files")?;
                    let to_unbind: Vec<String> = proc_ref
                        .space_mounts
                        .read()
                        .ok()
                        .map(|sm| {
                            sm.iter()
                                .filter(|b| {
                                    if b.mount_point.starts_with("/open/")
                                        || b.mount_point.starts_with("/spaces/")
                                        || b.mount_point.starts_with("/domains/")
                                        || b.mount_point == "/data"
                                        || b.mount_point == "/space-root"
                                        || b.mount_point == "/etc/members"
                                        || b.mount_point == "/home/etc/members"
                                    {
                                        return false;
                                    }
                                    let sub = VfsPath::parse(&b.space_subpath)
                                        .ok()
                                        .and_then(|p| {
                                            p.strip_prefix(&files_prefix)
                                                .map(|rel| (!rel.is_root()).then_some(rel))
                                        })
                                        .flatten();
                                    !proc_ref.has_vfs_mount(
                                        SpaceScope::Current,
                                        SpaceTreeNode::Files { subpath: sub },
                                        false,
                                    )
                                })
                                .map(|b| b.mount_point.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    for p in to_unbind {
                        if let Ok(vp) = VfsPath::parse(&p) {
                            let _ = proc_ref.namespace.unbind(&vp)?;
                        }
                        if let Ok(mut sm) = proc_ref.space_mounts.write() {
                            sm.retain(|b| b.mount_point != p);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Commits a host-confirmed L5 Unified Grant Sheet verdict by consuming the single-use
    /// kernel `PendingHostApproval` token.
    pub async fn permissions_commit_approval(
        &self,
        pid: u64,
        approval_id: &str,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let ticket = self
            .grants
            .take_pending_approval(approval_id, pid, &subject)?;
        let host_dec = host_grant_decision_from(decision);
        match ticket.kind {
            PendingApprovalKind::Capability(cap) => {
                let effective = self.package_effective_caps_for_subject(&subject, None);
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap.clone(),
                        host_dec,
                        Some(pid),
                        &effective,
                        proc_ref.manifest_scope,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Capability(cap),
                        state,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            PendingApprovalKind::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep.clone(), host_dec, Some(pid))
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::HttpEndpoint(ep),
                        state,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            PendingApprovalKind::HandleRegrant { handle_id } => {
                let Some((grant, state)) = self
                    .grants
                    .set_handle_state(&subject, &handle_id, host_dec, Some(pid))
                    .await?
                else {
                    return Err(VfsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
                    )
                    .await?;
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    }
                );
                Ok(permission_commit_info_from(
                    state,
                    Some(picked_handle_info_from(&grant, persistent, None)),
                    updates,
                ))
            }
            PendingApprovalKind::KernelWrite { .. } => Err(VfsError::PermissionDenied),
        }
    }

    /// Lets a process cleanly revoke its own `/open/<handle>`, HTTP endpoint, or dynamic grant
    /// (immediately unmounting handles and bumping `mount_revocation_epoch`).
    pub async fn permissions_revoke_self(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let target = Self::parse_permission_target(input)?;
        match target.clone() {
            GrantTarget::Handle(handle_id) => {
                let _ = self
                    .grants
                    .set_handle_state(&subject, &handle_id, HostGrantDecision::Deny, Some(pid))
                    .await?;
                let _ = Self::unmount_handle_on_process(&proc_ref, &handle_id)?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        GrantState::Denied,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(
                    GrantState::Denied,
                    None,
                    updates,
                ))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep, HostGrantDecision::Prompt, Some(pid))
                    .await?;
                Ok(permission_commit_info_from(state, None, Vec::new()))
            }
            GrantTarget::Capability(cap) => {
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap,
                        HostGrantDecision::Prompt,
                        Some(pid),
                        &BTreeSet::new(),
                        proc_ref.manifest_scope,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(&subject, &target, state, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
        }
    }

    /// Lists all subjects and their capabilities, HTTP endpoints, and `/open/<handle>` grants
    /// for the local actor (used by Settings Permissions view and trusted L5 host).
    pub async fn permissions_list_for_actor(&self) -> Result<Vec<SubjectPermissionsInfo>, VfsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let actor_hex = hex::encode(actor.as_bytes());
        let personal = SpaceId::personal(actor);
        let stored = self.grants.list_for_actor(actor).await?;
        let installed = self.list_installed_packages(personal).await?;
        let mut by_subject: BTreeMap<SubjectKey, SubjectPermissionsInfo> = BTreeMap::new();

        for pkg in &installed {
            let pkg_ref = match pkg.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let sp = parse_space_id_hex(hex_str)?;
                    PackageRef::domain(sp.default_domain(), &pkg.app_id)
                }
                None => PackageRef::bundled(&pkg.app_id),
            };
            let ctx_domain = personal.default_domain();
            let approved_set =
                parse_capability_set(pkg.approved_capabilities.iter().map(String::as_str))
                    .unwrap_or_default();
            for unit in &pkg.units {
                let subject = SubjectKey::from_unit_subject(&UnitSubject {
                    actor,
                    context_domain: ctx_domain,
                    package_ref: pkg_ref.clone(),
                    unit_id: unit.id.clone(),
                });
                let snap = stored.get(&subject);
                let mut entries: Vec<SubjectGrantItemInfo> = Vec::new();
                let mut seen_caps = BTreeSet::new();
                for cap_str in &unit.capabilities {
                    let Some(cap) = GrantedCapability::parse_key(cap_str) else {
                        continue;
                    };
                    seen_caps.insert(cap.clone());
                    let state = snap
                        .and_then(|s| s.capabilities.get(&cap).copied())
                        .unwrap_or_else(|| {
                            if approved_set.contains(&cap) {
                                if matches!(
                                    cap,
                                    GrantedCapability::Srv(super::manifest::SrvGrant::Userland(
                                        super::manifest::ContractPattern::Any
                                    ))
                                ) {
                                    GrantState::Prompt
                                } else {
                                    GrantState::Granted {
                                        persistence: GrantPersistence::Persistent,
                                    }
                                }
                            } else {
                                GrantState::Denied
                            }
                        });
                    entries.push(subject_grant_item_cap(cap, state));
                }
                if let Some(s) = snap {
                    for (cap, st) in &s.capabilities {
                        if !seen_caps.contains(cap) {
                            entries.push(subject_grant_item_cap(cap.clone(), *st));
                        }
                    }
                    for (ep, st) in &s.http_endpoints {
                        entries.push(SubjectGrantItemInfo {
                            target: PermissionTargetInput::HttpEndpoint {
                                scheme: ep.scheme.as_str().to_owned(),
                                host: ep.host.clone(),
                                port: ep.port,
                            },
                            state: grant_state_kind(*st),
                            persistence: grant_persistence_kind(*st),
                            handle: None,
                        });
                    }
                    for (hid, (grant, st)) in &s.handles {
                        let persistent = matches!(
                            st,
                            GrantState::Granted {
                                persistence: GrantPersistence::Persistent
                            } | GrantState::Prompt
                        );
                        entries.push(SubjectGrantItemInfo {
                            target: PermissionTargetInput::Handle {
                                handle_id: hid.clone(),
                            },
                            state: grant_state_kind(*st),
                            persistence: grant_persistence_kind(*st),
                            handle: Some(picked_handle_info_from(grant, persistent, None)),
                        });
                    }
                }
                by_subject.insert(
                    subject.clone(),
                    SubjectPermissionsInfo {
                        actor_hex: actor_hex.clone(),
                        context_domain_hex: subject.context_domain_hex.clone(),
                        package_ref_key: subject.package_ref_key.clone(),
                        app_id: pkg.app_id.clone(),
                        source_space_hex: pkg.source_space_hex.clone(),
                        unit_id: unit.id.clone(),
                        app_name: pkg.name.clone(),
                        icon_data_url: pkg.icon_data_url.clone(),
                        scope: match pkg.scope {
                            DomainKind::Home => DomainKindInfo::Home,
                            DomainKind::Space => DomainKindInfo::Space,
                        },
                        entries,
                    },
                );
            }
        }

        // Also surface any Space-context subject grants stored in GrantStore (e.g. per-Space handles/HTTP).
        for (subject, snap) in stored {
            if by_subject.contains_key(&subject) {
                continue;
            }
            let mut entries = Vec::new();
            for (cap, st) in snap.capabilities {
                entries.push(subject_grant_item_cap(cap, st));
            }
            for (ep, st) in snap.http_endpoints {
                entries.push(SubjectGrantItemInfo {
                    target: PermissionTargetInput::HttpEndpoint {
                        scheme: ep.scheme.as_str().to_owned(),
                        host: ep.host,
                        port: ep.port,
                    },
                    state: grant_state_kind(st),
                    persistence: grant_persistence_kind(st),
                    handle: None,
                });
            }
            for (hid, (grant, st)) in snap.handles {
                let persistent = matches!(
                    st,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    } | GrantState::Prompt
                );
                entries.push(SubjectGrantItemInfo {
                    target: PermissionTargetInput::Handle { handle_id: hid },
                    state: grant_state_kind(st),
                    persistence: grant_persistence_kind(st),
                    handle: Some(picked_handle_info_from(&grant, persistent, None)),
                });
            }
            let (app_id, source_space_hex) = parse_package_ref_key_display(&subject.package_ref_key);
            let pkg_meta = installed.iter().find(|p| {
                p.app_id == app_id && p.source_space_hex == source_space_hex
            });
            let mut fallback_name = BTreeMap::new();
            fallback_name.insert("en".to_owned(), app_id.clone());
            by_subject.insert(
                subject.clone(),
                SubjectPermissionsInfo {
                    actor_hex: subject.actor_hex,
                    context_domain_hex: subject.context_domain_hex,
                    package_ref_key: subject.package_ref_key,
                    app_id,
                    source_space_hex,
                    unit_id: subject.unit_id,
                    app_name: pkg_meta.map(|p| p.name.clone()).unwrap_or(fallback_name),
                    icon_data_url: pkg_meta.and_then(|p| p.icon_data_url.clone()),
                    scope: pkg_meta
                        .map(|p| match p.scope {
                            DomainKind::Home => DomainKindInfo::Home,
                            DomainKind::Space => DomainKindInfo::Space,
                        })
                        .unwrap_or(DomainKindInfo::Space),
                    entries,
                },
            );
        }

        Ok(by_subject.into_values().collect())
    }

    /// Trusted host-confirmed permission mutation (e.g. from Settings after L5 confirmation).
    /// Enforces dual redlines, persists to `GrantStore`, and immediately hot-updates / revokes
    /// all live processes matching `subject`.
    pub async fn permissions_set_by_host(
        &self,
        context_domain_hex: &str,
        package_ref_key: &str,
        unit_id: &str,
        input: &PermissionTargetInput,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let subject = SubjectKey::from_raw(actor, context_domain_hex, package_ref_key, unit_id)?;
        let target = Self::parse_permission_target(input)?;
        let host_dec = host_grant_decision_from(decision);
        if matches!(host_dec, HostGrantDecision::GrantSession) {
            return Err(VfsError::InvalidInput(
                "host settings mutation must be persistent, prompt, or deny".into(),
            ));
        }
        match target.clone() {
            GrantTarget::Capability(cap) => {
                // Determine package manifest scope & declared capability ceiling.
                let (app_id, source_space_hex) = parse_package_ref_key_display(&subject.package_ref_key);
                let personal = SpaceId::personal(actor);
                let installed = self.list_installed_packages(personal).await?;
                let matched_pkg = installed.iter().find(|p| {
                    p.app_id == app_id && p.source_space_hex == source_space_hex
                });
                let manifest_scope = matched_pkg.map(|p| p.scope).unwrap_or(DomainKind::Space);
                if matches!(host_dec, HostGrantDecision::GrantPersistent)
                    && let Some(pkg) = matched_pkg
                {
                    let unit_declared = pkg
                        .units
                        .iter()
                        .find(|u| u.id == subject.unit_id)
                        .map(|u| {
                            parse_capability_set(u.capabilities.iter().map(String::as_str))
                                .unwrap_or_default()
                        })
                        .unwrap_or_default();
                    if !unit_declared.iter().any(|d| cap.is_covered_by(d)) {
                        return Err(VfsError::PermissionDenied);
                    }
                }
                let mut base_caps = matched_pkg
                    .and_then(|p| {
                        parse_capability_set(p.approved_capabilities.iter().map(String::as_str))
                            .ok()
                    })
                    .unwrap_or_default();
                let snap = self.grants.snapshot_for_subject(&subject, None).await?;
                for (c, st) in &snap.capabilities {
                    if st.is_granted() {
                        base_caps.insert(c.clone());
                    } else {
                        base_caps.remove(c);
                    }
                }
                let effective = self.package_effective_caps_for_subject(&subject, Some(&base_caps));
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap,
                        host_dec,
                        None,
                        &effective,
                        manifest_scope,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(&subject, &target, state, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep, host_dec, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, Vec::new()))
            }
            GrantTarget::Handle(handle_id) => {
                let Some((grant, state)) = self
                    .grants
                    .set_handle_state(&subject, &handle_id, host_dec, None)
                    .await?
                else {
                    return Err(VfsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
                    )
                    .await?;
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    }
                );
                Ok(permission_commit_info_from(
                    state,
                    Some(picked_handle_info_from(&grant, persistent, None)),
                    updates,
                ))
            }
        }
    }

    pub fn ensure_pubsub_watch(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PubsubWatch) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_pubsub_ephemeral(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub async fn list_space_unit_triggers(
        &self,
        space: SpaceId,
    ) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        let sources = {
            let _guard = self.registry_lock.lock().await;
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
            list_installed_unit_sources(&self.sys, &self.local_fs, space).await?
        };
        let mut out = Vec::new();
        for src in sources {
            for unit in &src.manifest.units {
                if !matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot) {
                    continue;
                }
                let effective_mounts =
                    narrow_unit_mounts(&src.approved_mounts, &unit.requested_mounts())?;
                for trig in &unit.triggers {
                    let UnitTrigger::VfsChange { mount } = trig else {
                        continue;
                    };
                    let Ok(mount_norm) = VfsPath::parse(mount) else {
                        continue;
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
                && p.unit_id == unit_id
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
    ) -> Result<(ResolvedRunnablePackage, UnitSpec, bool), VfsError> {
        let can_write = self.space_is_writable(space).await?;
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        let mut resolved = resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            space,
            personal_space,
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
        let unit_caps = unit.capability_keys();
        let allowed_unit_caps: BTreeSet<&str> = unit_caps.iter().map(String::as_str).collect();
        resolved
            .approved_capabilities
            .retain(|cap| allowed_unit_caps.contains(cap.as_str()));

        resolved.approved_mounts =
            narrow_unit_mounts(&resolved.approved_mounts, &unit.requested_mounts())?;
        resolved.manifest.entry = unit.entry.clone();
        resolved.manifest.launch_type = unit.launch_type;
        Ok((resolved, unit, can_write))
    }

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
        if matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot)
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
                    unit,
                    can_write_space: can_write,
                    safe_mode: false,
                },
            )
            .await?;
        Ok((launched.pid, true))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "open-file deduplication matches domain, package provenance, target ref, path, and writability"
    )]
    fn find_existing_open_file(
        &self,
        desktop_pid: u64,
        context_space: SpaceId,
        app_id: &str,
        unit_id: &str,
        source_space: Option<SpaceId>,
        target_ref: Option<(AccessDomainId, ObjectId)>,
        space_path: &VfsPath,
        writable: bool,
    ) -> Result<Option<ExistingOpenHandle>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for proc_ref in map.values() {
            if (proc_ref.ppid == Some(desktop_pid) || proc_ref.ppid.is_some())
                && proc_ref.kind == ProcessKind::Gui
                && proc_ref.space == Some(context_space)
                && proc_ref.app_id == app_id
                && proc_ref.unit_id == unit_id
                && proc_ref.source_space == source_space
                && !proc_ref.namespace.is_invalidated()
                && let Ok(handles) = proc_ref.open_handles.read()
                && let Some(found) = handles.iter().find(|h| {
                    let ref_match = match &h.source {
                        BoundOpenSource::Space {
                            space_path: h_space_path,
                            resource,
                            ..
                        } => match target_ref {
                            Some((td, to)) => resource.domain() == td && resource.object() == to,
                            None => h_space_path == space_path,
                        },
                        BoundOpenSource::NonSpace => false,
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
        context_space: SpaceId,
        app_id: &str,
        unit_id: &str,
        source_space: Option<SpaceId>,
    ) -> Result<Option<Arc<AppProcess>>, VfsError> {
        let map = self
            .processes
            .read()
            .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
        for proc_ref in map.values() {
            if (proc_ref.ppid == Some(desktop_pid) || proc_ref.ppid.is_some())
                && proc_ref.kind == ProcessKind::Gui
                && proc_ref.space == Some(context_space)
                && proc_ref.app_id == app_id
                && proc_ref.unit_id == unit_id
                && proc_ref.source_space == source_space
                && !proc_ref.namespace.is_invalidated()
            {
                return Ok(Some(Arc::clone(proc_ref)));
            }
        }
        Ok(None)
    }
}

async fn bind_source_to_process(
    target: &AppProcess,
    source: ResolvedCallerSource,
    file_name: &VfsSegment,
    mime: String,
    action: &str,
    writable: bool,
) -> Result<OpenTargetInfo, VfsError> {
    match source {
        ResolvedCallerSource::Space {
            space_path,
            space_backend,
            source_resource,
            display_path,
            ..
        } => {
            let res_backend = match source_resource {
                Some(existing) => Arc::new(SpaceResourceBackend::new(
                    Arc::clone(space_backend.fabric()),
                    existing.domain(),
                    existing.object(),
                    file_name.clone(),
                    writable,
                )),
                None => {
                    let resolved = space_backend.resolve_object_ref(&space_path).await?;
                    Arc::new(SpaceResourceBackend::new(
                        Arc::clone(space_backend.fabric()),
                        resolved.domain,
                        resolved.object,
                        file_name.clone(),
                        writable,
                    ))
                }
            };
            target.bind_single_file_handle(BindSingleFileParams {
                source: BindFileSource::Space {
                    space_path,
                    space_backend,
                    resource: res_backend,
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

fn vfs_mount_info_from(m: MountInfo) -> VfsMountInfo {
    VfsMountInfo {
        mount_point: m.mount_point.as_str().to_owned(),
        readonly: !m.writable,
        source: m.label,
    }
}

fn picked_handle_info_from(
    grant: &HandleGrant,
    persistent: bool,
    size: Option<u64>,
) -> PickedHandleInfo {
    PickedHandleInfo {
        handle_id: grant.handle_id.clone(),
        kind: grant.resource.kind.as_str().to_owned(),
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

fn subject_grant_item_cap(cap: GrantedCapability, state: GrantState) -> SubjectGrantItemInfo {
    SubjectGrantItemInfo {
        target: PermissionTargetInput::Capability { key: cap.to_key() },
        state: grant_state_kind(state),
        persistence: grant_persistence_kind(state),
        handle: None,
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
