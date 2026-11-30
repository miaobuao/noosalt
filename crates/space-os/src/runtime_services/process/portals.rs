use std::sync::Arc;
use std::sync::atomic::Ordering;

use peer_fabric::{BlobCompressionPolicy, SpaceId};
use space_vfs::{
    MemoryBackend, ReadOnlyBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath, VfsSegment,
};

use super::lifecycle::SpawnProcessOptions;
use super::mounts::narrow_package_to_surface_unit;
use super::{
    AppProcess, BindFileSource, BindSingleFileParams, BoundOpenFile, BoundOpenSource,
    CommittedOpen, CommittedOpenOutcome, OpenTargetInfo, ProcessKind, ProcessManager,
    ResolvedCallerSource, ResolvedTransferTarget, SaveAsStreamTarget, TransferredHandleMount,
    bind_source_to_process, picked_handle_info_from, vfs_mount_info_from,
};
use crate::runtime_services::bindings::{
    BindingMatchKind, BindingScope, list_bindings, set_binding,
};
use crate::runtime_services::content_type::sniff_content_type;
use crate::runtime_services::grants::{
    HandleGrant, HandleResourceKind, HostGrantDecision, ResourceRef, derive_space_handle_id,
    sanitize_handle_display_name,
};
use crate::runtime_services::instances::{LaunchOrigin, SpecifiedTargetMeta};
use crate::runtime_services::manifest::{
    CONTRACT_SURFACE_WM, KernelContract, LaunchType, UnitKind, UnitTrigger, VfsMountMode,
};
use crate::runtime_services::model::{
    HandleResourceKindInfo, PickedHandleInfo, PickedHandleOutcomeInfo, SpacePickerEntryInfo,
    VfsMountInfo,
};
use crate::runtime_services::open::{
    OpenAction, OpenDecision, OpenHandlerCandidate, OpenResolution, OpenResolveRequest,
    resolve_open_candidates,
};
use crate::runtime_services::package::resolve_runnable_package;
use crate::vfs::{SpaceResourceBackend, SpaceVfsBackend, anchor_files_subpath, map_fabric_err};

impl ProcessManager {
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
                let seq = receiver_proc
                    .next_handle_seq
                    .fetch_add(1, Ordering::Relaxed);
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
                        action: OpenAction::View,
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
    pub fn unmount_transferred_handles(
        &self,
        pid: u64,
        handle_ids: &[String],
    ) -> Vec<VfsMountInfo> {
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
        let mounts = proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(vfs_mount_info_from)
            .collect();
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
                    action: OpenAction::View,
                    writable: false,
                },
            });
        }
        let mounts = proc_ref
            .namespace
            .mounts()?
            .into_iter()
            .map(vfs_mount_info_from)
            .collect();
        Ok(PickedHandleOutcomeInfo {
            handle: PickedHandleInfo {
                handle_id,
                kind: HandleResourceKindInfo::File,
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

    async fn resolve_open_inner(
        &self,
        caller: &AppProcess,
        raw_path: &str,
        action: OpenAction,
        force_chooser: bool,
    ) -> Result<(OpenResolution, VfsPath, ResolvedCallerSource, SpaceId, bool), VfsError> {
        if !caller.has_kernel_contract(KernelContract::PortalOpen) {
            return Err(VfsError::PermissionDenied);
        }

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
        let effective_writable = source_writable && action == OpenAction::Edit;

        let content = if crate::runtime_services::content_type::has_known_extension(file_name) {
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
        action: OpenAction,
        force_chooser: bool,
    ) -> Result<OpenResolution, VfsError> {
        let caller = self.process(caller_pid)?;
        let _guard = self.registry_lock.lock().await;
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
            Box::pin(self.resolve_open_inner(&caller, raw_path, action, true)).await?;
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
                resolution.action,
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
        let title = crate::runtime_services::manifest::resolve_localized_text(
            &resolved_pkg.manifest.name,
            "en",
        )
        .to_owned();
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
            return SpaceId::from_hex(raw)
                .map_err(|_| VfsError::InvalidInput("invalid target_space_hex".into()));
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
            action: OpenAction::Edit,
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
            action: OpenAction::Edit,
            writable: true,
        })
    }
}
