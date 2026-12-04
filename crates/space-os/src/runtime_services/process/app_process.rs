use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, SpaceId};
use space_fs::{
    FsBackend, FsDirEntry, FsError, FsFileTip, FsFileVersion, FsLogEvent, FsLogFlags,
    FsLogMutationOp, FsLogReadDirection, FsLogReadPage, FsNodeKind, FsPath, FsReadChunk, FsStat,
    FsWritePolicy, HandleId, Namespace, ReadOnlyBackend, ScopedFuture, SingleFileBackend,
    SubtreeBackend,
};

use super::{
    BindFileSource, BindSingleFileParams, BoundOpenFile, BoundOpenSource, BoundSpaceMount,
    FsAnchorTarget, FsPathAnchor, NamespaceReadBridge, OpenTargetInfo, ProcessKind,
    ProcessStreamingWriteTarget, ResolvedCallerSource, ResolvedSpaceMountWithEpoch,
};
use crate::fs::SpaceFsBackend;
use crate::projectors::NodeKind;
use crate::runtime_services::grants::{HandleGrant, SpaceBinding, SubjectKey};
use crate::runtime_services::manifest::{
    Actor, FsGrant, FsMountMode, GrantedCapability, IoGrant, KernelContract, PackageRef,
    SpaceMountGrant, UnitKind, UnitSubject,
};
use crate::runtime_services::sys_views::SysWatchTopic;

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
    pub(super) host_handle_revocations: RwLock<BTreeMap<String, Arc<AtomicBool>>>,
    pub(super) declared_capabilities: BTreeSet<GrantedCapability>,
    pub(super) capabilities: Arc<RwLock<BTreeSet<GrantedCapability>>>,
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

    pub fn can_read_sys_topic(&self, topic: SysWatchTopic) -> bool {
        let Ok(caps) = self.capabilities.read() else {
            return false;
        };
        topic.is_readable_with(&caps)
    }

    pub fn has_http_egress(&self) -> bool {
        let Ok(caps) = self.capabilities.read() else {
            return false;
        };
        caps.iter()
            .any(|c| matches!(c, GrantedCapability::Io(IoGrant::Http(_))))
    }

    pub fn has_fs_mount(&self, path: &FsPath, require_writable: bool) -> bool {
        let mode = if require_writable {
            FsMountMode::Rw
        } else {
            FsMountMode::Ro
        };
        self.has_capability(&GrantedCapability::fs_space(path.clone(), mode))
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

    pub(super) fn revoke_host_handle(&self, handle_id: &str) {
        if let Ok(mut revocations) = self.host_handle_revocations.write()
            && let Some(flag) = revocations.remove(handle_id)
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub(super) fn revoke_all_host_handles(&self) {
        if let Ok(mut revocations) = self.host_handle_revocations.write() {
            for (_, flag) in std::mem::take(&mut *revocations) {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    fn resolve_space_mount_with_epoch(
        &self,
        fs_path: &FsPath,
        require_writable: bool,
    ) -> Result<ResolvedSpaceMountWithEpoch, FsError> {
        if self.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            let epoch = self.namespace.mount_revocation_epoch();
            for h in handles.iter() {
                if &h.file_fs_path == fs_path {
                    if require_writable && !h.target_info.writable {
                        return Err(FsError::ReadOnly);
                    }
                    return match &h.source {
                        BoundOpenSource::Space {
                            space_path,
                            space_backend,
                            ..
                        } => Ok((Arc::clone(space_backend), space_path.clone(), epoch)),
                        BoundOpenSource::NonSpace => Err(FsError::NotFound),
                    };
                }
            }
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        let epoch = self.namespace.mount_revocation_epoch();
        let mut best: Option<(usize, &BoundSpaceMount, FsPath)> = None;
        for m in mounts.iter() {
            let mp = FsPath::parse(&m.mount_point)?;
            if let Some(rel) = fs_path.strip_prefix(&mp) {
                let depth = mp.as_str().len();
                if best.as_ref().is_none_or(|(d, _, _)| depth >= *d) {
                    best = Some((depth, m, rel));
                }
            }
        }
        let (_, matched, rel) = best.ok_or(FsError::NotFound)?;
        if require_writable && !matched.writable {
            return Err(FsError::ReadOnly);
        }
        let sub = FsPath::parse(&matched.space_subpath)?;
        let resolved_path = if rel.is_root() {
            sub
        } else {
            sub.join(rel.as_str().trim_start_matches('/'))?
        };
        Ok((Arc::clone(&matched.backend), resolved_path, epoch))
    }

    pub fn resolve_space_mount(
        &self,
        fs_path: &FsPath,
        require_writable: bool,
    ) -> Result<(Arc<SpaceFsBackend>, FsPath), FsError> {
        self.resolve_space_mount_with_epoch(fs_path, require_writable)
            .map(|(backend, path, _)| (backend, path))
    }

    /// Resolves any authorized Space FS path — mounted Space files/dirs/logs, mounted child
    /// domains, `/open/<fileHandle>`, or `/open/<dirHandle>[/subpath]` — into a unified
    /// [`FsPathAnchor`] bound to its exact per-mount `(mount_point, mount_generation)`.
    ///
    /// When `allow_missing_subtree` is `true` (used by `fs.watch`), paths inside a valid Space
    /// mount that do not yet exist locally or await lazy subtree sync resolve to
    /// `FsAnchorTarget::SpaceSubtree`.
    pub async fn resolve_path_anchor(
        &self,
        fs_path: &FsPath,
        require_writable: bool,
        allow_missing_subtree: bool,
    ) -> Result<FsPathAnchor, FsError> {
        if self.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        let (mount_point, mount_generation, mount_writable) = self
            .namespace
            .mount_generation_at(fs_path)
            .ok_or(FsError::NotFound)?;
        if require_writable && !mount_writable {
            return Err(FsError::ReadOnly);
        }

        // 1. Check single-file open handles (`/open/<handle_id>/<name>`, or `/open/<handle_id>` for RO watches).
        let matched_open_source = {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            let mut found = None;
            for h in handles.iter() {
                let exact_file = &h.file_fs_path == fs_path;
                let handle_root_watch = !require_writable
                    && allow_missing_subtree
                    && h.file_fs_path.parent().as_ref() == Some(fs_path);
                if exact_file || handle_root_watch {
                    if require_writable && !h.target_info.writable {
                        return Err(FsError::ReadOnly);
                    }
                    found = Some(match &h.source {
                        BoundOpenSource::Space {
                            space_path,
                            space_backend,
                            resource,
                        } => Ok((
                            space_path.clone(),
                            Arc::clone(space_backend),
                            resource.as_ref().map(Arc::clone),
                        )),
                        BoundOpenSource::NonSpace => Err(FsError::PermissionDenied),
                    });
                    break;
                }
            }
            found
        };
        if let Some(res) = matched_open_source {
            let (space_path, space_backend, resource) = res?;
            let anchor = if let Some(resource) = resource {
                let obj = resource.object();
                FsPathAnchor {
                    fs_path: fs_path.clone(),
                    mount_point,
                    mount_generation,
                    require_writable,
                    target: FsAnchorTarget::SpaceObject {
                        domain: resource.domain(),
                        object: obj,
                        siblings: vec![obj],
                        kind: NodeKind::File,
                    },
                }
            } else {
                match space_backend
                    .resolve_object_refs_with_siblings(&space_path)
                    .await
                {
                    Ok((primary, siblings)) => FsPathAnchor {
                        fs_path: fs_path.clone(),
                        mount_point,
                        mount_generation,
                        require_writable,
                        target: FsAnchorTarget::SpaceObject {
                            domain: primary.domain,
                            object: primary.object,
                            siblings,
                            kind: primary.kind,
                        },
                    },
                    Err(FsError::NotFound | FsError::MissingObject) if allow_missing_subtree => {
                        FsPathAnchor {
                            fs_path: fs_path.clone(),
                            mount_point,
                            mount_generation,
                            require_writable,
                            target: FsAnchorTarget::SpaceSubtree {
                                domain: space_backend.domain(),
                                space_path,
                            },
                        }
                    }
                    Err(err) => return Err(err),
                }
            };
            if !self.is_anchor_valid(&anchor) {
                return Err(FsError::NotFound);
            }
            return Ok(anchor);
        }

        // 2. Resolve any mounted Space path (`/spaces/*`, `/domains/*`, `/open/<dirHandle>/*`).
        let (space_backend, space_path) = self.resolve_space_mount(fs_path, require_writable)?;
        let anchor = match space_backend
            .resolve_object_refs_with_siblings(&space_path)
            .await
        {
            Ok((primary, siblings)) => FsPathAnchor {
                fs_path: fs_path.clone(),
                mount_point,
                mount_generation,
                require_writable,
                target: FsAnchorTarget::SpaceObject {
                    domain: primary.domain,
                    object: primary.object,
                    siblings,
                    kind: primary.kind,
                },
            },
            Err(FsError::NotFound | FsError::MissingObject) if allow_missing_subtree => {
                FsPathAnchor {
                    fs_path: fs_path.clone(),
                    mount_point,
                    mount_generation,
                    require_writable,
                    target: FsAnchorTarget::SpaceSubtree {
                        domain: space_backend.domain(),
                        space_path,
                    },
                }
            }
            Err(err) => return Err(err),
        };
        if !self.is_anchor_valid(&anchor) {
            return Err(FsError::NotFound);
        }
        Ok(anchor)
    }

    /// O(1) per-mount liveness check: returns `true` iff this process's namespace is still valid
    /// and `anchor.fs_path` still resolves to the exact same `(mount_point, mount_generation)`
    /// with sufficient writability.
    pub fn is_anchor_valid(&self, anchor: &FsPathAnchor) -> bool {
        if self.namespace.is_invalidated() {
            return false;
        }
        let Some((cur_mp, cur_gen, cur_writable)) =
            self.namespace.mount_generation_at(&anchor.fs_path)
        else {
            return false;
        };
        cur_mp == anchor.mount_point
            && cur_gen == anchor.mount_generation
            && (!anchor.require_writable || cur_writable)
    }

    pub(super) fn resolve_caller_source(
        &self,
        fs_path: &FsPath,
    ) -> Result<ResolvedCallerSource, FsError> {
        if self.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        {
            let handles = self
                .open_handles
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            for h in handles.iter() {
                if &h.file_fs_path == fs_path
                    && let BoundOpenSource::Space {
                        space_path,
                        space_backend,
                        resource,
                    } = &h.source
                {
                    return Ok(ResolvedCallerSource::Space {
                        space_path: space_path.clone(),
                        space_backend: Arc::clone(space_backend),
                        source_resource: resource.as_ref().map(Arc::clone),
                        display_path: h.target_info.display_path.clone(),
                        writable: h.target_info.writable,
                    });
                }
            }
        }

        let mounts = self
            .space_mounts
            .read()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        let mut best: Option<(usize, &BoundSpaceMount, FsPath)> = None;
        for m in mounts.iter() {
            let mp = FsPath::parse(&m.mount_point)?;
            if let Some(rel) = fs_path.strip_prefix(&mp) {
                let depth = mp.as_str().len();
                if best.as_ref().is_none_or(|(d, _, _)| depth >= *d) {
                    best = Some((depth, m, rel));
                }
            }
        }
        if let Some((_, matched, rel)) = best {
            let sub = FsPath::parse(&matched.space_subpath)?;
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
            backend_path: fs_path.clone(),
            display_path: fs_path.as_str().to_owned(),
            writable: false,
        })
    }

    pub async fn fs_open_handle(&self, path: &FsPath, writable: bool) -> Result<u64, FsError> {
        self.namespace.open(path, writable).await.map(HandleId::get)
    }

    pub async fn fs_read_handle_range(
        &self,
        handle_id: u64,
        offset: u64,
        len: u64,
    ) -> Result<FsReadChunk, FsError> {
        let handle = HandleId::new(handle_id)
            .ok_or_else(|| FsError::InvalidInput("handle_id must be non-zero".into()))?;
        self.namespace.read_handle_range(handle, offset, len).await
    }

    pub async fn fs_write_cas(
        &self,
        path: &FsPath,
        data: &[u8],
        expected_version_hex: Option<&str>,
    ) -> Result<Option<String>, FsError> {
        self.namespace
            .write_cas(path, data, expected_version_hex)
            .await
    }

    pub fn fs_close_handle(&self, handle_id: u64) -> Result<(), FsError> {
        let handle = HandleId::new(handle_id)
            .ok_or_else(|| FsError::InvalidInput("handle_id must be non-zero".into()))?;
        self.namespace.close_handle(handle)
    }

    pub fn verify_streaming_epoch(&self, expected_epoch: u64) -> Result<(), FsError> {
        if self.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        if self.namespace.mount_revocation_epoch() != expected_epoch {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }

    pub async fn begin_streaming_write(
        &self,
        fs_path: &FsPath,
        expected_version_hex: Option<&str>,
    ) -> Result<ProcessStreamingWriteTarget, FsError> {
        if self.namespace.is_invalidated() {
            return Err(FsError::SessionInvalidated);
        }
        let epoch = self.namespace.mount_revocation_epoch();
        if let Some(stream) = self
            .namespace
            .begin_write_stream(fs_path, expected_version_hex)
            .await?
        {
            return Ok(ProcessStreamingWriteTarget::Stream {
                stream,
                mount_revocation_epoch: epoch,
            });
        }
        if expected_version_hex.is_some() {
            return Err(FsError::Unsupported);
        }
        match self.namespace.stat(fs_path).await {
            Ok(st) if st.kind == FsNodeKind::Directory => Err(FsError::IsADirectory),
            Ok(_) | Err(FsError::NotFound) => Ok(ProcessStreamingWriteTarget::SmallBuffered {
                fs_path: fs_path.clone(),
                mount_revocation_epoch: epoch,
                buffer: Vec::new(),
            }),
            Err(e) => Err(e),
        }
    }

    pub async fn file_history(&self, fs_path: &FsPath) -> Result<Vec<FsFileVersion>, FsError> {
        self.namespace.file_history(fs_path).await
    }

    pub async fn read_tips(&self, fs_path: &FsPath) -> Result<Vec<FsFileTip>, FsError> {
        self.namespace.read_tips(fs_path).await
    }

    pub async fn read_version(
        &self,
        fs_path: &FsPath,
        version_hex: &str,
    ) -> Result<Vec<u8>, FsError> {
        self.namespace.read_version(fs_path, version_hex).await
    }

    pub async fn merge_write(
        &self,
        fs_path: &FsPath,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, FsError> {
        self.namespace
            .merge_write(fs_path, parent_version_hexes, data)
            .await
    }

    pub async fn fs_create_log(&self, path: &FsPath, flags: FsLogFlags) -> Result<(), FsError> {
        self.namespace.create_log(path, flags).await
    }

    pub async fn fs_create_log_with_policy(
        &self,
        path: &FsPath,
        flags: FsLogFlags,
        policy: FsWritePolicy,
    ) -> Result<(), FsError> {
        self.namespace
            .create_log_with_policy(path, flags, policy)
            .await
    }

    pub async fn fs_append_log(&self, path: &FsPath, body: &[u8]) -> Result<FsLogEvent, FsError> {
        self.namespace.append_log(path, body).await
    }

    pub async fn fs_mutate_log(
        &self,
        path: &FsPath,
        owner_hex: &str,
        nonce_hex: &str,
        parent_record_hexes: &[String],
        op: FsLogMutationOp,
    ) -> Result<String, FsError> {
        self.namespace
            .mutate_log(path, owner_hex, nonce_hex, parent_record_hexes, op)
            .await
    }

    pub async fn fs_read_log(
        &self,
        path: &FsPath,
        cursor: Option<&str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> Result<FsLogReadPage, FsError> {
        self.namespace
            .read_log(path, cursor, limit, direction)
            .await
    }

    pub(super) fn bind_single_file_handle(
        &self,
        params: BindSingleFileParams<'_>,
    ) -> Result<OpenTargetInfo, FsError> {
        let seq = self.next_handle_seq.fetch_add(1, Ordering::Relaxed);
        let handle_id = format!("h{seq}");
        let mount_point = FsPath::parse(&format!("/open/{handle_id}"))?;
        let file_fs_path = mount_point.join_validated_segment(params.file_name);
        // `SpaceResourceBackend` already presents a root directory containing `file_name`!
        let (mount_backend, bound_source): (Arc<dyn FsBackend>, BoundOpenSource) =
            match params.source {
                BindFileSource::Space {
                    space_path,
                    space_backend,
                    resource,
                } => {
                    let backend: Arc<dyn FsBackend> = match &resource {
                        Some(res) => Arc::clone(res) as Arc<dyn FsBackend>,
                        None => Arc::new(SingleFileBackend::new(
                            Arc::clone(&space_backend) as Arc<dyn FsBackend>,
                            space_path.clone(),
                            params.file_name.as_str(),
                            params.writable,
                        )?),
                    };
                    (
                        backend,
                        BoundOpenSource::Space {
                            space_path,
                            space_backend,
                            resource,
                        },
                    )
                }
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
            path: file_fs_path.as_str().to_owned(),
            display_path: params.display_path,
            name: params.file_name.as_str().to_owned(),
            mime: params.mime,
            action: params.action,
            writable: params.writable,
        };
        let mut handles = self
            .open_handles
            .write()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        handles.push(BoundOpenFile {
            file_fs_path,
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
        if let GrantedCapability::Fs(FsGrant::Space(grant)) = cap {
            let binding = bindings.get(grant).cloned().unwrap_or(SpaceBinding::All);
            out.push((grant.clone(), binding));
        }
    }
    out
}

pub(super) fn space_mount_point(space: SpaceId, path: &FsPath) -> String {
    let sp_hex = hex::encode(space.as_bytes());
    if path.is_root() {
        format!("/spaces/{sp_hex}")
    } else {
        format!("/spaces/{sp_hex}{}", path.as_str())
    }
}

/// Ensures missing descendant directories for a writable subpath mount (`depth >= 2`) exist on
/// demand beneath an already-initialized top-level volume directory.
/// Returns `Ok(true)` if at least one directory was materialized, `Ok(false)` otherwise.
pub(super) async fn ensure_mount_root(
    backend: &dyn FsBackend,
    mount_root: &FsPath,
    requested_policy: Option<FsWritePolicy>,
) -> Result<bool, FsError> {
    let segs: Vec<&str> = mount_root.segments().collect();
    if segs.len() < 2 {
        return Ok(false);
    }
    let mut current = FsPath::root().join_segment(segs[0])?;
    match backend.stat(&current).await {
        Ok(st) if st.kind == FsNodeKind::Directory => {}
        Ok(_) => return Err(FsError::NotADirectory),
        Err(FsError::NotFound) => return Ok(false),
        Err(e) => return Err(e),
    }
    let mut created_any = false;
    for &seg in segs.iter().skip(1) {
        current = current.join_segment(seg)?;
        match backend.stat(&current).await {
            Ok(st) if st.kind == FsNodeKind::Directory => continue,
            Ok(_) => return Err(FsError::NotADirectory),
            Err(FsError::NotFound) => {
                let res = match requested_policy {
                    Some(FsWritePolicy::ManagersOnly) => {
                        backend
                            .mkdir_with_policy(&current, FsWritePolicy::ManagersOnly)
                            .await
                    }
                    _ => backend.mkdir(&current).await,
                };
                match res {
                    Ok(()) => created_any = true,
                    Err(FsError::AlreadyExists) => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(created_any)
}

/// Writable subtree adapter for subpath mounts (`depth >= 2`) that lazily materializes missing
/// mount-root directories on the first write/mkdir/create_log without polluting untouched Spaces.
struct LazySubtreeBackend {
    inner: Arc<dyn FsBackend>,
    root: FsPath,
    subtree: SubtreeBackend,
}

impl LazySubtreeBackend {
    fn new(inner: Arc<dyn FsBackend>, root: FsPath) -> Self {
        let subtree = SubtreeBackend::new(Arc::clone(&inner), root.clone());
        Self {
            inner,
            root,
            subtree,
        }
    }
}

impl FsBackend for LazySubtreeBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        self.subtree.stat(path)
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        self.subtree.readdir(path)
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        self.subtree.read(path)
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.subtree.write(path, data).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
                {
                    self.subtree.write(path, data).await
                }
                other => other,
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.subtree.mkdir(path).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
                {
                    self.subtree.mkdir(path).await
                }
                other => other,
            }
        })
    }

    fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        self.subtree.remove(path)
    }

    fn rename<'a>(
        &'a self,
        from: &'a FsPath,
        to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.subtree.rename(from, to).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
                {
                    self.subtree.rename(from, to).await
                }
                other => other,
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        self.subtree.read_range(path, offset, len)
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn space_fs::FsWriteStream>>, FsError>> {
        Box::pin(async move {
            match self
                .subtree
                .begin_write_stream(path, expected_version_hex)
                .await
            {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
                {
                    self.subtree
                        .begin_write_stream(path, expected_version_hex)
                        .await
                }
                other => other,
            }
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            match self
                .subtree
                .write_cas(path, data, expected_version_hex)
                .await
            {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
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
        path: &'a FsPath,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.subtree.mkdir_with_policy(path, policy).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, Some(policy)).await? =>
                {
                    self.subtree.mkdir_with_policy(path, policy).await
                }
                other => other,
            }
        })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            match self.subtree.write_with_policy(path, data, policy).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, Some(policy)).await? =>
                {
                    self.subtree.write_with_policy(path, data, policy).await
                }
                other => other,
            }
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        self.subtree.file_history(path)
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        self.subtree.read_tips(path)
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        self.subtree.read_version(path, version_hex)
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        self.subtree
            .read_version_range(path, version_hex, offset, len)
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        self.subtree.merge_write(path, parent_version_hexes, data)
    }

    fn create_log<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.subtree.create_log(path, flags).await {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, None).await? =>
                {
                    self.subtree.create_log(path, flags).await
                }
                other => other,
            }
        })
    }

    fn create_log_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self
                .subtree
                .create_log_with_policy(path, flags, policy)
                .await
            {
                Err(FsError::NotFound)
                    if ensure_mount_root(self.inner.as_ref(), &self.root, Some(policy)).await? =>
                {
                    self.subtree
                        .create_log_with_policy(path, flags, policy)
                        .await
                }
                other => other,
            }
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        self.subtree.append_log(path, body)
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        self.subtree
            .mutate_log(path, owner_hex, nonce_hex, parent_record_hexes, op)
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        self.subtree.read_log(path, cursor, limit, direction)
    }
}

/// Unified root-slicing helper: all Space volume mounts derive from the same
/// domain-root backend (`SpaceFsBackend::for_space`) by slicing an optional
/// path subtree and optionally sealing it read-only.
pub(super) fn slice_backend_subtree(
    root_backend: Arc<dyn FsBackend>,
    subpath: Option<FsPath>,
    writable: bool,
) -> Arc<dyn FsBackend> {
    let sliced: Arc<dyn FsBackend> = match subpath {
        Some(sub) if !sub.is_root() => {
            if writable && sub.segments().count() >= 2 {
                Arc::new(LazySubtreeBackend::new(root_backend, sub))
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
