use std::sync::Arc;
use std::sync::atomic::Ordering;

use peer_fabric::SpaceId;
use space_fs::{
    FsBackend, FsDirEntry, FsError, FsNodeKind, FsPath, FsReadChunk, FsSegment, FsStat,
    FsWritePolicy, ReadOnlyBackend, ScopedFuture, SingleFileBackend,
};

use super::lifecycle::SpawnProcessOptions;
use super::mounts::narrow_package_to_surface_unit;
use super::{
    AppProcess, BoundOpenFile, BoundOpenSource, CommittedOpen, CommittedOpenOutcome,
    OpenTargetInfo, ProcessKind, ProcessManager, ResolvedCallerSource, ResolvedTransferTarget,
    TransferredHandleMount, bind_source_to_process, fs_mount_info_from, picked_handle_info_from,
};
use crate::fs::{SpaceControlWatchPolicy, SpaceFsBackend, map_fabric_err};
use crate::runtime_services::bindings::{BindingMatchKind, BindingScope};
use crate::runtime_services::content_type::sniff_content_type;
use crate::runtime_services::grants::{
    HandleGrant, HandleResourceKind, HostGrantDecision, ResourceRef, derive_space_handle_id,
    sanitize_handle_display_name, validate_handle_id,
};
use crate::runtime_services::instances::{LaunchOrigin, SpecifiedTargetMeta};
use crate::runtime_services::manifest::{
    CONTRACT_SURFACE_WM, FsMountMode, KernelContract, LaunchType, UnitKind, UnitTrigger,
};
use crate::runtime_services::model::{
    FsMountInfo, HandleResourceKindInfo, PickedHandleInfo, PickedHandleOutcomeInfo,
    SpacePickerEntryInfo,
};
use crate::runtime_services::open::{
    OpenAction, OpenDecision, OpenHandlerCandidate, OpenResolution, OpenResolveRequest,
    resolve_open_candidates,
};

const EXTERNAL_WEB_HANDLE_PREFIX: &str = "web_h";

/// Authoritative mount-table stub representing a host-bridged external handle (such as a browser
/// File System Access API target under `/open/web_h*`). Direct Rust I/O fails closed with
/// `FsError::Unsupported` while `Namespace` remains the single source of truth for `/dev/mounts`,
/// `/open` directory listing, and `/dev/mounts` `fs.watch` notifications.
struct ExternalMountStubBackend;

impl FsBackend for ExternalMountStubBackend {
    fn stat<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn readdir<'a>(
        &'a self,
        _path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn read<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn read_range<'a>(
        &'a self,
        _path: &'a FsPath,
        _offset: u64,
        _len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn write<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
}

impl ProcessManager {
    /// Registers a host-bridged external Web handle (`/open/web_h*`) in `pid`'s `Namespace` so
    /// `/dev/mounts`, `readdir("/open")`, and `fs.watch("/dev/mounts")` stay authoritative in the
    /// kernel without JS mount-table splicing.
    pub fn register_external_mount(
        &self,
        pid: u64,
        handle_id: &str,
        writable: bool,
        source_label: Option<&str>,
    ) -> Result<Vec<FsMountInfo>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(FsError::PermissionDenied);
        }
        let valid_id = validate_handle_id(handle_id)?;
        if !valid_id.starts_with(EXTERNAL_WEB_HANDLE_PREFIX) {
            return Err(FsError::InvalidInput(format!(
                "external mount handle id must start with '{EXTERNAL_WEB_HANDLE_PREFIX}'"
            )));
        }
        let mount_root = FsPath::parse(&format!("/open/{valid_id}"))?;
        let label = source_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("device-web")
            .to_owned();
        proc_ref.namespace.bind(
            mount_root,
            Arc::new(ExternalMountStubBackend),
            writable,
            label,
        )?;
        Ok(proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(fs_mount_info_from)
            .collect())
    }

    /// Unregisters a previously bound host-bridged external Web handle (`/open/web_h*`) from
    /// `pid`'s `Namespace`, updating `/dev/mounts` and waking `/dev/mounts` watchers.
    pub fn unregister_external_mount(
        &self,
        pid: u64,
        handle_id: &str,
    ) -> Result<Vec<FsMountInfo>, FsError> {
        let proc_ref = self.process(pid)?;
        let valid_id = validate_handle_id(handle_id)?;
        if !valid_id.starts_with(EXTERNAL_WEB_HANDLE_PREFIX) {
            return Err(FsError::InvalidInput(format!(
                "external mount handle id must start with '{EXTERNAL_WEB_HANDLE_PREFIX}'"
            )));
        }
        let mount_root = FsPath::parse(&format!("/open/{valid_id}"))?;
        let _removed = proc_ref.namespace.unbind(&mount_root)?;
        Ok(proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(fs_mount_info_from)
            .collect())
    }

    async fn resolve_transfer_source(
        &self,
        sender_proc: &AppProcess,
        source_fs_path: &str,
        requested_writable: bool,
    ) -> Result<ResolvedTransferTarget, FsError> {
        let fs_path = FsPath::parse(source_fs_path)?;
        let st = sender_proc.namespace.stat(&fs_path).await?;
        let handle_kind = match st.kind {
            FsNodeKind::File => HandleResourceKind::File,
            FsNodeKind::Directory => HandleResourceKind::Directory,
            FsNodeKind::AppendLog => {
                return Err(FsError::InvalidInput(
                    "append-log objects cannot be passed as file/directory handles".into(),
                ));
            }
        };
        let raw_name = fs_path.segments().last().unwrap_or(match handle_kind {
            HandleResourceKind::File => "file",
            HandleResourceKind::Directory => "folder",
        });
        let display_name = sanitize_handle_display_name(raw_name, handle_kind);
        let source = sender_proc.resolve_caller_source(&fs_path)?;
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
                    .ok_or(FsError::NotFound)?;
                if !info.crypto_ready
                    || info.domain_roots.is_empty()
                    || info.local_role.is_none()
                    || info.parent_access_blocked
                {
                    return Err(FsError::PermissionDenied);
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
            ResolvedCallerSource::NonSpace {
                backend,
                backend_path,
                ..
            } => {
                if handle_kind != HandleResourceKind::File {
                    return Err(FsError::InvalidInput(
                        "non-space directory handles cannot be transferred across services".into(),
                    ));
                }
                Ok(ResolvedTransferTarget::NonSpaceFile {
                    backend,
                    backend_path,
                    display_name,
                })
            }
        }
    }

    async fn mount_transfer_target(
        &self,
        receiver_proc: &AppProcess,
        target: ResolvedTransferTarget,
        register_receiver_owned: bool,
    ) -> Result<TransferredHandleMount, FsError> {
        match target {
            ResolvedTransferTarget::Space {
                resource,
                display_name,
                writable,
            } => {
                let handle_id = if register_receiver_owned {
                    derive_space_handle_id(&receiver_proc.subject_key(), &resource)
                } else {
                    let seq = receiver_proc
                        .next_handle_seq
                        .fetch_add(1, Ordering::Relaxed);
                    let mut raw = [0u8; 6];
                    self.fabric.fill_random(&mut raw);
                    format!("sh_{seq}_{}", hex::encode(raw))
                };
                let grant = HandleGrant {
                    handle_id: handle_id.clone(),
                    resource: resource.clone(),
                    mode: if writable {
                        FsMountMode::Rw
                    } else {
                        FsMountMode::Ro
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
                    .ok_or(FsError::PermissionDenied)?;
                Self::record_mounted_handle_on_process(
                    receiver_proc,
                    &mounted,
                    sm_entry,
                    oh_entry,
                )?;
                let mounts = receiver_proc
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(fs_mount_info_from)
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
            ResolvedTransferTarget::NonSpaceFile {
                backend,
                backend_path,
                display_name,
            } => {
                let seq = receiver_proc
                    .next_handle_seq
                    .fetch_add(1, Ordering::Relaxed);
                let mut raw = [0u8; 6];
                self.fabric.fill_random(&mut raw);
                let handle_id = format!("sh_{seq}_{}", hex::encode(raw));
                let single = SingleFileBackend::new(backend, backend_path, &display_name, false)?;
                let mount_root = FsPath::parse(&format!("/open/{handle_id}"))?;
                receiver_proc.namespace.bind(
                    mount_root,
                    Arc::new(ReadOnlyBackend::new(Arc::new(single) as Arc<dyn FsBackend>)),
                    false,
                    format!("srv-handle:{handle_id}"),
                )?;
                let full_path = FsPath::parse(&format!("/open/{handle_id}/{display_name}"))?;
                let oh_entry = BoundOpenFile {
                    file_fs_path: full_path.clone(),
                    source: BoundOpenSource::NonSpace,
                    target_info: OpenTargetInfo {
                        handle_id: handle_id.clone(),
                        path: full_path.as_str().to_owned(),
                        display_path: display_name.clone(),
                        name: display_name.clone(),
                        mime: "application/octet-stream".to_owned(),
                        action: OpenAction::View,
                        writable: false,
                    },
                };
                if let Ok(mut st) = receiver_proc.mount_state.write() {
                    st.open_handles
                        .retain(|h| h.target_info.handle_id != handle_id);
                    st.open_handles.push(oh_entry);
                }
                let mounts = receiver_proc
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(fs_mount_info_from)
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
        source_fs_path: &str,
        requested_writable: bool,
    ) -> Result<TransferredHandleMount, FsError> {
        let caller_proc = self.process(caller_pid)?;
        let provider_proc = self.process(provider_pid)?;
        let target = self
            .resolve_transfer_source(&caller_proc, source_fs_path, requested_writable)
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
        source_fs_path: &str,
        requested_writable: bool,
    ) -> Result<TransferredHandleMount, FsError> {
        let provider_proc = self.process(provider_pid)?;
        let caller_proc = self.process(caller_pid)?;
        let target = self
            .resolve_transfer_source(&provider_proc, source_fs_path, requested_writable)
            .await?;
        self.mount_transfer_target(&caller_proc, target, true).await
    }

    /// Immediately unmounts transferred `/open/<handle>` entries on `pid`, bumping
    /// `mount_revocation_epoch` so any stale open file handles or in-flight writes fail closed.
    pub fn unmount_transferred_handles(&self, pid: u64, handle_ids: &[String]) -> Vec<FsMountInfo> {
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
            .map(fs_mount_info_from)
            .collect()
    }

    /// Trusted host directory listing for the Space File/Folder Picker (`kernel.portal.pick@1`),
    /// listing the requested Space volume path directly.
    pub async fn list_space_picker_entries(
        &self,
        target_space: SpaceId,
        subpath: &str,
    ) -> Result<Vec<SpacePickerEntryInfo>, FsError> {
        let info = self
            .fabric
            .domain_info(target_space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        if info.parent_domain.is_some()
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Err(FsError::PermissionDenied);
        }
        let clean_sub = if subpath.trim().is_empty() {
            FsPath::root()
        } else {
            FsPath::parse(subpath)?
        };
        let backend = SpaceFsBackend::for_space(Arc::clone(&self.fabric), target_space);
        let mut entries = backend.readdir(&clean_sub).await?;
        entries.sort_by(|a, b| {
            (b.kind == FsNodeKind::Directory)
                .cmp(&(a.kind == FsNodeKind::Directory))
                .then_with(|| a.name.as_str().cmp(b.name.as_str()))
        });
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child_rel = clean_sub.join_validated_segment(&entry.name);
            out.push(SpacePickerEntryInfo {
                name: entry.name.as_str().to_owned(),
                path: child_rel.as_str().to_owned(),
                is_dir: entry.kind == FsNodeKind::Directory,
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
    ) -> Result<PickedHandleOutcomeInfo, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(FsError::PermissionDenied);
        }
        let info = self
            .fabric
            .domain_info(target_space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        if info.parent_domain.is_some()
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Err(FsError::PermissionDenied);
        }
        let can_write = matches!(info.local_role, Some(role) if role.can_edit());
        let effective_writable = writable && can_write;
        let clean_sub = if space_files_subpath.trim().is_empty() {
            FsPath::root()
        } else {
            FsPath::parse(space_files_subpath)?
        };
        if clean_sub.is_root() {
            return Err(FsError::PermissionDenied);
        }
        let backend = SpaceFsBackend::for_space(Arc::clone(&self.fabric), target_space);
        let st = backend.stat(&clean_sub).await?;
        let expected_kind = match kind {
            HandleResourceKind::Directory => FsNodeKind::Directory,
            HandleResourceKind::File => FsNodeKind::File,
        };
        if st.kind != expected_kind {
            return Err(FsError::InvalidInput(format!(
                "picked target '{}' is not a {}",
                clean_sub.as_str(),
                kind.as_str()
            )));
        }
        let obj_ref = backend.resolve_object_ref(&clean_sub).await?;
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
                HandleResourceKind::Directory => "space",
                HandleResourceKind::File => "file",
            });
        let display_name = sanitize_handle_display_name(raw_name, kind);
        let grant = HandleGrant {
            handle_id: handle_id.clone(),
            resource,
            mode: if effective_writable {
                FsMountMode::Rw
            } else {
                FsMountMode::Ro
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
            .ok_or(FsError::NotFound)?;
        Self::record_mounted_handle_on_process(&proc_ref, &mounted, sm_entry, oh_entry)?;
        let mounts = proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(fs_mount_info_from)
            .collect();
        Ok(PickedHandleOutcomeInfo {
            handle: picked_handle_info_from(&mounted, persistent, Some(st.size)),
            mounts,
        })
    }

    /// Mounts a single-file Space save destination at `/open/<handle>/<file_name>` using
    /// `SingleFileBackend` (strictly confined to that single file; zero sibling visibility or
    /// parent directory enumeration; supports both new and existing files and streaming writes).
    pub async fn grant_picked_space_save_file(
        &self,
        pid: u64,
        target_space: SpaceId,
        dir_subpath: &str,
        file_name: &str,
    ) -> Result<PickedHandleOutcomeInfo, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(FsError::PermissionDenied);
        }
        let info = self
            .fabric
            .domain_info(target_space.default_domain())
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        if info.parent_domain.is_some()
            || !info.crypto_ready
            || info.domain_roots.is_empty()
            || info.local_role.is_none()
            || info.parent_access_blocked
        {
            return Err(FsError::PermissionDenied);
        }
        let can_write = matches!(info.local_role, Some(role) if role.can_edit());
        if !can_write {
            return Err(FsError::ReadOnly);
        }
        let space_backend = Arc::new(
            SpaceFsBackend::for_space(Arc::clone(&self.fabric), target_space).with_watch_hub(
                Arc::clone(&self.space_watch_hub),
                SpaceControlWatchPolicy::Deny,
            ),
        );
        let dir_path = if dir_subpath.trim().is_empty() {
            FsPath::root()
        } else {
            FsPath::parse(dir_subpath)?
        };
        if dir_path.is_root() {
            return Err(FsError::PermissionDenied);
        }
        let dir_stat = space_backend.stat(&dir_path).await?;
        if dir_stat.kind != FsNodeKind::Directory {
            return Err(FsError::NotADirectory);
        }
        let file_seg = FsSegment::parse(file_name)?;
        let target_space_path = dir_path.join_validated_segment(&file_seg);
        let existing_size = match space_backend.stat(&target_space_path).await {
            Ok(st) if st.kind == FsNodeKind::File => Some(st.size),
            Ok(st) if st.kind == FsNodeKind::Directory => return Err(FsError::IsADirectory),
            Ok(_) => {
                return Err(FsError::InvalidInput(
                    "save destination cannot overwrite a non-file object".into(),
                ));
            }
            Err(FsError::NotFound) => None,
            Err(err) => return Err(err),
        };

        let handle_id = self.grants.allocate_ephemeral_handle_id();
        let mount_root = FsPath::parse(&format!("/open/{handle_id}"))?;
        let full_path = format!("/open/{handle_id}/{}", file_seg.as_str());
        let full_fs_path = FsPath::parse(&full_path)?;
        let single_backend = Arc::new(SingleFileBackend::new(
            Arc::clone(&space_backend) as Arc<dyn FsBackend>,
            target_space_path.clone(),
            file_seg.as_str(),
            true,
        )?);
        proc_ref.namespace.bind(
            mount_root,
            single_backend,
            true,
            format!("handle-save:{handle_id}"),
        )?;

        let space_hex = hex::encode(target_space.as_bytes());
        let display_path = format!("/spaces/{space_hex}{}", target_space_path.as_str());
        let content = sniff_content_type(file_seg.as_str(), &[]);
        if let Ok(mut st) = proc_ref.mount_state.write() {
            st.open_handles.push(BoundOpenFile {
                file_fs_path: full_fs_path,
                source: BoundOpenSource::Space {
                    space_path: target_space_path,
                    space_backend,
                    resource: None,
                },
                target_info: OpenTargetInfo {
                    handle_id: handle_id.clone(),
                    path: full_path.clone(),
                    display_path,
                    name: file_seg.as_str().to_owned(),
                    mime: content.mime,
                    action: OpenAction::Edit,
                    writable: true,
                },
            });
        }
        let mounts = proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(fs_mount_info_from)
            .collect();
        Ok(PickedHandleOutcomeInfo {
            handle: PickedHandleInfo {
                handle_id,
                kind: HandleResourceKindInfo::File,
                path: full_path,
                display_name: file_seg.as_str().to_owned(),
                writable: true,
                persistent: false,
                space_hex: Some(space_hex),
                size: existing_size,
            },
            mounts,
        })
    }

    /// Mounts a trusted native OS file or directory selected through the platform file dialog
    /// directly via Plan 9 `HostFileBackend` (bounded-memory streaming, zero full-file RAM copy,
    /// `O_NOFOLLOW` symlink confinement, and immediate handle revocation).
    ///
    /// Raw OS paths MUST only come from trusted native Rust file dialogs and MUST NEVER be
    /// accepted from WebView or remote HTTP RPC callers.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn grant_picked_host_path(
        &self,
        pid: u64,
        os_path: &std::path::Path,
        kind: HandleResourceKind,
        writable: bool,
        allow_create: bool,
    ) -> Result<PickedHandleOutcomeInfo, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PortalPick) {
            return Err(FsError::PermissionDenied);
        }
        let handle_id = self.grants.allocate_ephemeral_handle_id();
        let mount_root = FsPath::parse(&format!("/open/{handle_id}"))?;

        match kind {
            HandleResourceKind::File => {
                let (backend, file_seg) =
                    crate::fs::HostFileBackend::open_single_file(os_path, writable, allow_create)?;
                let rel_file = FsPath::parse(&format!("/{}", file_seg.as_str()))?;
                let size = backend.stat(&rel_file).await.ok().map(|s| s.size);
                let rev_flag = backend.revocation_flag();
                let full_path = format!("/open/{handle_id}/{}", file_seg.as_str());
                let full_fs_path = FsPath::parse(&full_path)?;
                let backend_arc: Arc<dyn FsBackend> = if writable {
                    Arc::new(backend)
                } else {
                    Arc::new(ReadOnlyBackend::new(Arc::new(backend)))
                };
                proc_ref.namespace.bind(
                    mount_root,
                    backend_arc,
                    writable,
                    format!("host-file:{handle_id}"),
                )?;
                let content = sniff_content_type(file_seg.as_str(), &[]);
                if let Ok(mut st) = proc_ref.mount_state.write() {
                    st.host_handle_revocations
                        .insert(handle_id.clone(), rev_flag);
                    st.open_handles.push(BoundOpenFile {
                        file_fs_path: full_fs_path,
                        source: BoundOpenSource::NonSpace,
                        target_info: OpenTargetInfo {
                            handle_id: handle_id.clone(),
                            path: full_path.clone(),
                            display_path: file_seg.as_str().to_owned(),
                            name: file_seg.as_str().to_owned(),
                            mime: content.mime,
                            action: if writable {
                                OpenAction::Edit
                            } else {
                                OpenAction::View
                            },
                            writable,
                        },
                    });
                }
                let mounts = proc_ref
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(fs_mount_info_from)
                    .collect();
                Ok(PickedHandleOutcomeInfo {
                    handle: PickedHandleInfo {
                        handle_id,
                        kind: HandleResourceKindInfo::File,
                        path: full_path,
                        display_name: file_seg.as_str().to_owned(),
                        writable,
                        persistent: false,
                        space_hex: None,
                        size,
                    },
                    mounts,
                })
            }
            HandleResourceKind::Directory => {
                let backend = crate::fs::HostFileBackend::open_directory(os_path, writable)?;
                let rev_flag = backend.revocation_flag();
                let raw_name = os_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("folder");
                let display_name =
                    sanitize_handle_display_name(raw_name, HandleResourceKind::Directory);
                let full_path = mount_root.as_str().to_owned();
                let backend_arc: Arc<dyn FsBackend> = if writable {
                    Arc::new(backend)
                } else {
                    Arc::new(ReadOnlyBackend::new(Arc::new(backend)))
                };
                proc_ref.namespace.bind(
                    mount_root,
                    backend_arc,
                    writable,
                    format!("host-dir:{handle_id}"),
                )?;
                if let Ok(mut st) = proc_ref.mount_state.write() {
                    st.host_handle_revocations
                        .insert(handle_id.clone(), rev_flag);
                }
                let mounts = proc_ref
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(fs_mount_info_from)
                    .collect();
                Ok(PickedHandleOutcomeInfo {
                    handle: PickedHandleInfo {
                        handle_id,
                        kind: HandleResourceKindInfo::Directory,
                        path: full_path,
                        display_name,
                        writable,
                        persistent: false,
                        space_hex: None,
                        size: None,
                    },
                    mounts,
                })
            }
        }
    }

    async fn resolve_open_inner(
        &self,
        caller: &AppProcess,
        raw_path: &str,
        action: OpenAction,
        force_chooser: bool,
    ) -> Result<(OpenResolution, FsPath, ResolvedCallerSource, SpaceId, bool), FsError> {
        if !caller.has_kernel_contract(KernelContract::PortalOpen) {
            return Err(FsError::PermissionDenied);
        }

        let fs_path = FsPath::parse(raw_path)?;
        let st = caller.namespace.stat(&fs_path).await?;
        if st.kind == FsNodeKind::Directory {
            return Err(FsError::IsADirectory);
        }
        let file_name = fs_path.file_name().ok_or(FsError::InvalidPath)?;
        let source = caller.resolve_caller_source(&fs_path)?;
        let local_root = FsPath::parse("/local")?;
        let target_space = match &source {
            ResolvedCallerSource::Space {
                space_path,
                space_backend,
                source_resource,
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
                // Cryptographic policy boundary guard: on root Spaces, delegated open handles
                // may only be issued for files beneath a collaborative (`DomainEditors`) top-level
                // directory — never directly inside `DomainRoot` or a `ManagersOnly` admin subtree.
                if source_resource.is_none() && parent_dom.is_none() {
                    let mut segs = space_path.segments();
                    let Some(top_seg) = segs.next() else {
                        return Err(FsError::PermissionDenied);
                    };
                    if segs.next().is_none() {
                        return Err(FsError::PermissionDenied);
                    }
                    let top_dir = FsPath::root().join_segment(top_seg)?;
                    let top_stat = space_backend.stat(&top_dir).await?;
                    if top_stat.write_policy != Some(FsWritePolicy::DomainEditors) {
                        return Err(FsError::PermissionDenied);
                    }
                }
                match parent_dom {
                    Some(parent) => SpaceId::from_domain(parent),
                    None => SpaceId::from_domain(dom),
                }
            }
            ResolvedCallerSource::NonSpace { backend_path, .. } => {
                if backend_path == &local_root || backend_path.strip_prefix(&local_root).is_some() {
                    return Err(FsError::PermissionDenied);
                }
                caller.personal_space
            }
        };
        let space_writable = self.space_is_writable(target_space).await?;
        let source_writable = match &source {
            ResolvedCallerSource::Space { writable, .. } => *writable && space_writable,
            ResolvedCallerSource::NonSpace { writable, .. } => *writable,
        };
        let effective_writable = source_writable && action == OpenAction::Edit;

        let content = if crate::runtime_services::content_type::has_known_extension(file_name) {
            sniff_content_type(file_name, &[])
        } else {
            let prefix_bytes = match caller.namespace.read_range(&fs_path, 0, 4096).await {
                Ok(chunk) => chunk.into_data(),
                Err(FsError::MissingObject) => Vec::new(),
                Err(e) => return Err(e),
            };
            sniff_content_type(file_name, &prefix_bytes)
        };
        let installed = self.packages.list_installed_packages().await?;
        let bindings = self.bindings.list_bindings(target_space).await?;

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
        Ok((resolution, fs_path, source, target_space, space_writable))
    }

    pub async fn resolve_open(
        &self,
        caller_pid: u64,
        raw_path: &str,
        action: OpenAction,
        force_chooser: bool,
    ) -> Result<OpenResolution, FsError> {
        let caller = self.process(caller_pid)?;
        let (resolution, _, _, _, _) = self
            .resolve_open_inner(&caller, raw_path, action, force_chooser)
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
        action: OpenAction,
        target_app_id: &str,
        target_source_space_hex: Option<&str>,
        save_binding: Option<(BindingScope, BindingMatchKind)>,
    ) -> Result<CommittedOpen, FsError> {
        let caller = self.process(caller_pid)?;
        let desktop = self.process(desktop_pid)?;
        if !caller.has_kernel_contract(KernelContract::PortalOpen)
            || !desktop.has_kernel_contract(KernelContract::Wm)
        {
            return Err(FsError::PermissionDenied);
        }
        if save_binding.is_some() && !(desktop.has_pkg_manage() || caller.has_pkg_manage()) {
            return Err(FsError::PermissionDenied);
        }

        let (resolution, fs_path, source, target_space, _can_write) =
            Box::pin(self.resolve_open_inner(&caller, raw_path, action, true)).await?;
        if matches!(resolution.decision, OpenDecision::NoHandler) {
            return Err(FsError::NotFound);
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
            return Err(FsError::PermissionDenied);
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
                return Err(FsError::InvalidInput(format!(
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
                    return Err(FsError::InvalidInput(
                        "sys.open cannot save a contract binding".into(),
                    ));
                }
            };
            Box::pin(self.bindings.set_binding(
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

        let file_name = fs_path.file_segment().ok_or(FsError::InvalidPath)?;

        let mut resolved_pkg = Box::pin(self.packages.resolve_runnable_package(
            chosen_cand.source_space_hex.as_deref(),
            target_app_id,
            desktop.safe_mode,
        ))
        .await?;
        if resolved_pkg.manifest.provides_contract(CONTRACT_SURFACE_WM) {
            return Err(FsError::PermissionDenied);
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
                target_app_id,
                &unit.id,
                resolved_source_space,
                target_ref,
                space_path,
                resolution.writable,
            )? {
                let (instance_id, surface_id) = self
                    .instances
                    .read()
                    .ok()
                    .and_then(|g| {
                        Some((
                            g.instance_id_for_pid(existing_proc.pid)?.to_owned(),
                            g.surface_id_for_pid(existing_proc.pid)?.to_owned(),
                        ))
                    })
                    .unwrap_or_else(|| {
                        (
                            format!("inst-{}", existing_proc.pid),
                            format!("surf-{}", existing_proc.pid),
                        )
                    });
                return Ok(CommittedOpen {
                    outcome: CommittedOpenOutcome::ReusedExisting {
                        pid: existing_proc.pid,
                    },
                    target: existing_target,
                    instance_id,
                    surface_id,
                });
            }
        }

        if launch_type == LaunchType::Singleton
            && let Some(existing_proc) = self.find_running_child(
                desktop_pid,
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
                resolution.action,
                resolution.writable,
            )
            .await?;
            let (instance_id, surface_id) = self
                .instances
                .read()
                .ok()
                .and_then(|g| {
                    Some((
                        g.instance_id_for_pid(existing_proc.pid)?.to_owned(),
                        g.surface_id_for_pid(existing_proc.pid)?.to_owned(),
                    ))
                })
                .unwrap_or_else(|| {
                    (
                        format!("inst-{}", existing_proc.pid),
                        format!("surf-{}", existing_proc.pid),
                    )
                });
            return Ok(CommittedOpen {
                outcome: CommittedOpenOutcome::ReusedExisting {
                    pid: existing_proc.pid,
                },
                target,
                instance_id,
                surface_id,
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
        let title = crate::runtime_services::manifest::resolve_localized_text(
            &resolved_pkg.manifest.name,
            "en",
        )
        .to_owned();
        let app_id_owned = resolved_pkg.app_id.clone();
        let (target_proc, mut launched) = Box::pin(self.build_and_register_process(
            resolved_pkg,
            SpawnProcessOptions {
                ppid: Some(desktop_pid),
                kind: ProcessKind::Gui,
                unit,
                safe_mode: desktop.safe_mode,
            },
        ))
        .await?;
        let target = bind_source_to_process(
            &target_proc,
            source,
            &file_name,
            resolution.mime,
            resolution.action,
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
                requested_action: target.action,
                writable: target.writable,
            })
        } else {
            None
        };
        let (instance_id, surface_id) = {
            let mut guard = self
                .instances
                .write()
                .map_err(|_| FsError::Backend("instance registry lock poisoned".into()))?;
            match guard.register_new_running(
                launched.pid,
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
            ) {
                crate::runtime_services::instances::WmEvent::InstanceReady { instance, .. } => {
                    (instance.instance_id, instance.surface_id)
                }
                _ => (
                    format!("inst-{}", launched.pid),
                    format!("surf-{}", launched.pid),
                ),
            }
        };

        Ok(CommittedOpen {
            outcome: CommittedOpenOutcome::SpawnedNew(Box::new(launched)),
            target,
            instance_id,
            surface_id,
        })
    }
}
