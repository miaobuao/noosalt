use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, BlobCompressionPolicy, SpaceId};
use space_vfs::{
    HandleId, MountInfo, Namespace, ReadOnlyBackend, ScopedFuture, SingleFileBackend,
    SubtreeBackend, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion, VfsLogEvent,
    VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath,
    VfsReadChunk, VfsStat, VfsWritePolicy,
};

use super::{
    BindFileSource, BindSingleFileParams, BoundOpenFile, BoundOpenSource, BoundSpaceMount,
    NamespaceReadBridge, OpenTargetInfo, ProcessKind, ProcessStreamingWriteTarget,
    ResolvedCallerSource, ResolvedOpenHandle, ResolvedSpaceMountWithEpoch, VfsAnchorTarget,
    VfsPathAnchor,
};
use crate::projectors::NodeKind;
use crate::runtime_services::grants::{HandleGrant, SpaceBinding, SubjectKey};
use crate::runtime_services::manifest::{
    Actor, GrantedCapability, IoGrant, KernelContract, PackageRef, SpaceMountGrant, UnitKind,
    UnitSubject, VfsGrant, VfsMountMode,
};
use crate::vfs::SpaceVfsBackend;

pub struct AppProcess {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKind,
    pub actor: Actor,
    pub personal_space: SpaceId,
    pub package_ref: PackageRef,
    pub package_revision_hex: String,
    pub unit_id: String,
    pub unit_kind: UnitKind,
    pub unit_exported: bool,
    pub unit_provides: Vec<String>,
    pub source_space: Option<SpaceId>,
    pub app_id: String,
    pub name: crate::runtime_services::manifest::LocalizedText,
    pub safe_mode: bool,
    pub namespace: Arc<Namespace>,
    pub(super) space_mounts: RwLock<Vec<BoundSpaceMount>>,
    pub(super) space_bindings: RwLock<BTreeMap<SpaceMountGrant, SpaceBinding>>,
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

    pub fn has_vfs_mount(&self, path: &VfsPath, require_writable: bool) -> bool {
        let mode = if require_writable {
            VfsMountMode::Rw
        } else {
            VfsMountMode::Ro
        };
        self.has_capability(&GrantedCapability::vfs_space(path.clone(), mode))
    }

    pub fn space_mount_grants(&self) -> Vec<(SpaceMountGrant, SpaceBinding)> {
        let Ok(caps) = self.capabilities.read() else {
            return Vec::new();
        };
        let bindings = self
            .space_bindings
            .read()
            .map(|b| b.clone())
            .unwrap_or_default();
        space_mount_grants_in(&caps, &bindings)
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

    pub fn has_any_mounted_domain(&self) -> bool {
        if self.namespace.is_invalidated() {
            return false;
        }
        self.space_mounts
            .read()
            .is_ok_and(|mounts| !mounts.is_empty())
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

    pub(super) fn matching_space_mount_subpath(&self, vfs_path: &VfsPath) -> Option<VfsPath> {
        let mounts = self.space_mounts.read().ok()?;
        let mut best: Option<(usize, String)> = None;
        for m in mounts.iter() {
            let Ok(mp) = VfsPath::parse(&m.mount_point) else {
                continue;
            };
            if vfs_path.strip_prefix(&mp).is_some() {
                let depth = mp.as_str().len();
                if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                    best = Some((depth, m.space_subpath.clone()));
                }
            }
        }
        best.and_then(|(_, sub)| VfsPath::parse(&sub).ok())
    }

    pub fn resolve_space_mount(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
    ) -> Result<(Arc<SpaceVfsBackend>, VfsPath), VfsError> {
        self.resolve_space_mount_with_epoch(vfs_path, require_writable)
            .map(|(backend, path, _)| (backend, path))
    }

    /// Resolves any authorized Space VFS path — mounted Space files/dirs/logs, mounted child
    /// domains, `/open/<fileHandle>`, or `/open/<dirHandle>[/subpath]` — into a unified
    /// [`VfsPathAnchor`] bound to its exact per-mount `(mount_point, mount_generation)`.
    ///
    /// When `allow_missing_subtree` is `true` (used by `vfs.watch`), paths inside a valid Space
    /// mount that do not yet exist locally or await lazy subtree sync resolve to
    /// `VfsAnchorTarget::SpaceSubtree`.
    pub async fn resolve_path_anchor(
        &self,
        vfs_path: &VfsPath,
        require_writable: bool,
        allow_missing_subtree: bool,
    ) -> Result<VfsPathAnchor, VfsError> {
        if self.namespace.is_invalidated() {
            return Err(VfsError::SessionInvalidated);
        }
        let (mount_point, mount_generation, mount_writable) = self
            .namespace
            .mount_generation_at(vfs_path)
            .ok_or(VfsError::NotFound)?;
        if require_writable && !mount_writable {
            return Err(VfsError::ReadOnly);
        }

        // 1. Check single-file open handles (`/open/<handle_id>/<name>`, or `/open/<handle_id>` for RO watches).
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| VfsError::Backend("process lock poisoned".into()))?;
            for h in handles.iter() {
                let exact_file = &h.file_vfs_path == vfs_path;
                let handle_root_watch = !require_writable
                    && allow_missing_subtree
                    && h.file_vfs_path.parent().as_ref() == Some(vfs_path);
                if exact_file || handle_root_watch {
                    if require_writable && !h.target_info.writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let anchor = match &h.source {
                        BoundOpenSource::Space { resource, .. } => {
                            let obj = resource.object();
                            VfsPathAnchor {
                                vfs_path: vfs_path.clone(),
                                mount_point,
                                mount_generation,
                                require_writable,
                                target: VfsAnchorTarget::SpaceObject {
                                    domain: resource.domain(),
                                    object: obj,
                                    siblings: vec![obj],
                                    kind: NodeKind::File,
                                },
                            }
                        }
                        BoundOpenSource::NonSpace => return Err(VfsError::PermissionDenied),
                    };
                    if !self.is_anchor_valid(&anchor) {
                        return Err(VfsError::NotFound);
                    }
                    return Ok(anchor);
                }
            }
        }

        // 2. Resolve any mounted Space path (`/spaces/*`, `/domains/*`, `/open/<dirHandle>/*`).
        let (space_backend, space_path) = self.resolve_space_mount(vfs_path, require_writable)?;
        let anchor = match space_backend
            .resolve_object_refs_with_siblings(&space_path)
            .await
        {
            Ok((primary, siblings)) => VfsPathAnchor {
                vfs_path: vfs_path.clone(),
                mount_point,
                mount_generation,
                require_writable,
                target: VfsAnchorTarget::SpaceObject {
                    domain: primary.domain,
                    object: primary.object,
                    siblings,
                    kind: primary.kind,
                },
            },
            Err(VfsError::NotFound | VfsError::MissingObject) if allow_missing_subtree => {
                VfsPathAnchor {
                    vfs_path: vfs_path.clone(),
                    mount_point,
                    mount_generation,
                    require_writable,
                    target: VfsAnchorTarget::SpaceSubtree {
                        domain: space_backend.domain(),
                        space_path,
                    },
                }
            }
            Err(err) => return Err(err),
        };
        if !self.is_anchor_valid(&anchor) {
            return Err(VfsError::NotFound);
        }
        Ok(anchor)
    }

    /// O(1) per-mount liveness check: returns `true` iff this process's namespace is still valid
    /// and `anchor.vfs_path` still resolves to the exact same `(mount_point, mount_generation)`
    /// with sufficient writability.
    pub fn is_anchor_valid(&self, anchor: &VfsPathAnchor) -> bool {
        if self.namespace.is_invalidated() {
            return false;
        }
        let Some((cur_mp, cur_gen, cur_writable)) =
            self.namespace.mount_generation_at(&anchor.vfs_path)
        else {
            return false;
        };
        cur_mp == anchor.mount_point
            && cur_gen == anchor.mount_generation
            && (!anchor.require_writable || cur_writable)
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
                let stream = match space_backend
                    .begin_streaming_write(
                        &space_path,
                        expected_version_hex,
                        BlobCompressionPolicy::default(),
                    )
                    .await
                {
                    Ok(s) => s,
                    Err(VfsError::NotFound) => {
                        let mount_root = self.matching_space_mount_subpath(vfs_path);
                        let created = match mount_root {
                            Some(root) => {
                                ensure_data_mount_root(space_backend.as_ref(), &root).await?
                            }
                            None => false,
                        };
                        if !created {
                            return Err(VfsError::NotFound);
                        }
                        space_backend
                            .begin_streaming_write(
                                &space_path,
                                expected_version_hex,
                                BlobCompressionPolicy::default(),
                            )
                            .await?
                    }
                    Err(e) => return Err(e),
                };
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

pub(super) fn space_mount_grants_in(
    caps: &BTreeSet<GrantedCapability>,
    bindings: &BTreeMap<SpaceMountGrant, SpaceBinding>,
) -> Vec<(SpaceMountGrant, SpaceBinding)> {
    let mut out = Vec::new();
    for cap in caps {
        if let GrantedCapability::Vfs(VfsGrant::Space(grant)) = cap {
            let binding = bindings.get(grant).cloned().unwrap_or(SpaceBinding::All);
            out.push((grant.clone(), binding));
        }
    }
    out
}

pub(super) fn space_mount_point(space: SpaceId, path: &VfsPath) -> String {
    let sp_hex = hex::encode(space.as_bytes());
    if path.is_root() {
        format!("/spaces/{sp_hex}")
    } else {
        format!("/spaces/{sp_hex}{}", path.as_str())
    }
}

/// Ensures missing ancestor directories for a writable `/data/<...>` mount root exist on demand.
/// Returns `Ok(true)` if at least one directory was materialized, `Ok(false)` if the path is not
/// a descendant of `/data` or already existed.
pub(super) async fn ensure_data_mount_root(
    backend: &dyn VfsBackend,
    mount_root: &VfsPath,
) -> Result<bool, VfsError> {
    let segs: Vec<&str> = mount_root.segments().collect();
    if segs.len() < 2 || segs[0] != crate::vfs::DATA_DIR_NAME {
        return Ok(false);
    }
    let mut current = VfsPath::parse("/data")?;
    let mut created_any = false;
    for (idx, &seg) in segs.iter().skip(1).enumerate() {
        current = current.join_segment(seg)?;
        match backend.stat(&current).await {
            Ok(st) if st.kind == VfsNodeKind::Directory => continue,
            Ok(_) => return Err(VfsError::NotADirectory),
            Err(VfsError::NotFound) => {
                let res = if idx == 0 && seg == "apps" {
                    backend
                        .mkdir_with_policy(&current, VfsWritePolicy::ManagersOnly)
                        .await
                } else {
                    backend.mkdir(&current).await
                };
                match res {
                    Ok(()) => created_any = true,
                    Err(VfsError::AlreadyExists) => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(created_any)
}

/// Writable subtree adapter for `/data/<...>` mounts that lazily materializes missing mount-root
/// directories on the first write/mkdir/create_log without polluting untouched Spaces on mount.
struct LazyDataSubtreeBackend {
    inner: Arc<dyn VfsBackend>,
    root: VfsPath,
    subtree: SubtreeBackend,
}

impl LazyDataSubtreeBackend {
    fn new(inner: Arc<dyn VfsBackend>, root: VfsPath) -> Self {
        let subtree = SubtreeBackend::new(Arc::clone(&inner), root.clone());
        Self {
            inner,
            root,
            subtree,
        }
    }
}

impl VfsBackend for LazyDataSubtreeBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        self.subtree.stat(path)
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        self.subtree.readdir(path)
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        self.subtree.read(path)
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.subtree.write(path, data).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.write(path, data).await
                }
                other => other,
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.subtree.mkdir(path).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.mkdir(path).await
                }
                other => other,
            }
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        self.subtree.remove(path)
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.subtree.rename(from, to).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.rename(from, to).await
                }
                other => other,
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        self.subtree.read_range(path, offset, len)
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            match self
                .subtree
                .write_cas(path, data, expected_version_hex)
                .await
            {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree
                        .write_cas(path, data, expected_version_hex)
                        .await
                }
                other => other,
            }
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.subtree.mkdir_with_policy(path, policy).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.mkdir_with_policy(path, policy).await
                }
                other => other,
            }
        })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            match self.subtree.write_with_policy(path, data, policy).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.write_with_policy(path, data, policy).await
                }
                other => other,
            }
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        self.subtree.file_history(path)
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        self.subtree.read_tips(path)
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        self.subtree.read_version(path, version_hex)
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        self.subtree.merge_write(path, parent_version_hexes, data)
    }

    fn create_log<'a>(
        &'a self,
        path: &'a VfsPath,
        flags: VfsLogFlags,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.subtree.create_log(path, flags).await {
                Err(VfsError::NotFound)
                    if ensure_data_mount_root(self.inner.as_ref(), &self.root).await? =>
                {
                    self.subtree.create_log(path, flags).await
                }
                other => other,
            }
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a VfsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        self.subtree.append_log(path, body)
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a VfsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        self.subtree
            .mutate_log(path, owner_hex, nonce_hex, parent_record_hexes, op)
    }

    fn read_log<'a>(
        &'a self,
        path: &'a VfsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        self.subtree.read_log(path, cursor, limit, direction)
    }
}

/// Unified root-slicing helper: all Space volume mounts derive from the same
/// domain-root backend (`SpaceVfsBackend::for_space`) by slicing an optional
/// path subtree and optionally sealing it read-only.
pub(super) fn slice_backend_subtree(
    root_backend: Arc<dyn VfsBackend>,
    subpath: Option<VfsPath>,
    writable: bool,
) -> Arc<dyn VfsBackend> {
    let sliced: Arc<dyn VfsBackend> = match subpath {
        Some(sub) if !sub.is_root() => {
            let is_data_subdir = {
                let mut segs = sub.segments();
                segs.next() == Some(crate::vfs::DATA_DIR_NAME) && segs.next().is_some()
            };
            if writable && is_data_subdir {
                Arc::new(LazyDataSubtreeBackend::new(root_backend, sub))
            } else {
                Arc::new(SubtreeBackend::new(root_backend, sub))
            }
        }
        _ => root_backend,
    };
    if writable {
        sliced
    } else {
        Arc::new(ReadOnlyBackend::new(sliced))
    }
}
