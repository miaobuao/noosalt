use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, BlobCompressionPolicy, ObjectId, SpaceId};
use space_vfs::{
    HandleId, MountInfo, Namespace, ReadOnlyBackend, SingleFileBackend, SubtreeBackend, VfsBackend,
    VfsError, VfsFileTip, VfsFileVersion, VfsLogEvent, VfsLogFlags, VfsLogMutationOp,
    VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath, VfsReadChunk,
};

use super::{
    BindFileSource, BindSingleFileParams, BoundOpenFile, BoundOpenSource, BoundSpaceMount,
    EphemeralObjectBinding, NamespaceReadBridge, OpenTargetInfo, ProcessKind,
    ProcessStreamingWriteTarget, ResolvedCallerSource, ResolvedOpenHandle,
    ResolvedSpaceMountWithEpoch,
};
use crate::projectors::NodeKind;
use crate::runtime_services::grants::{HandleGrant, SubjectKey};
use crate::runtime_services::manifest::{
    Actor, ContextDomain, DomainKind, GrantedCapability, IoGrant, KernelContract, PackageRef,
    SpaceMountGrant, SpaceScope, SpaceTreeNode, SpaceTreeNodeKind, UnitKind, UnitSubject, VfsGrant,
    VfsMountMode,
};
use crate::vfs::SpaceVfsBackend;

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
    pub name: crate::runtime_services::manifest::LocalizedText,
    pub safe_mode: bool,
    pub namespace: Arc<Namespace>,
    pub(super) space_mounts: RwLock<Vec<BoundSpaceMount>>,
    pub(super) open_handles: RwLock<Vec<BoundOpenFile>>,
    pub(super) durable_handles: RwLock<BTreeMap<String, HandleGrant>>,
    pub(super) declared_capabilities: BTreeSet<GrantedCapability>,
    pub(super) capabilities: RwLock<BTreeSet<GrantedCapability>>,
    pub(super) next_handle_seq: AtomicU64,
}

pub(super) fn http_hosts_in(caps: &BTreeSet<GrantedCapability>) -> Vec<String> {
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

    pub(super) fn resolve_caller_source(
        &self,
        vfs_path: &VfsPath,
    ) -> Result<ResolvedCallerSource, VfsError> {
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

    pub(super) fn bind_single_file_handle(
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
            action: params.action,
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

pub(super) fn vfs_mount_mode_in(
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

pub(super) fn all_spaces_mount_grants_in(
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

pub(super) fn all_spaces_mount_point(space: SpaceId, node: SpaceTreeNodeKind) -> String {
    let sp_hex = hex::encode(space.as_bytes());
    match node {
        SpaceTreeNodeKind::Root => format!("/spaces/{sp_hex}"),
        SpaceTreeNodeKind::Files => format!("/spaces/{sp_hex}/files"),
        SpaceTreeNodeKind::OwnData => format!("/spaces/{sp_hex}/data"),
        SpaceTreeNodeKind::Apps => format!("/spaces/{sp_hex}/apps"),
        SpaceTreeNodeKind::Members => format!("/spaces/{sp_hex}/etc/members"),
    }
}

pub(super) fn all_spaces_label_prefix(node: SpaceTreeNodeKind) -> &'static str {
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
pub(super) fn slice_backend_subtree(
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
