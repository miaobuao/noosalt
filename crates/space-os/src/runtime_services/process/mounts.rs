use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{AccessDomainId, SpaceId};
use space_vfs::{
    Namespace, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
    VfsSegment,
};

use super::app_process::{all_spaces_label_prefix, all_spaces_mount_point, slice_backend_subtree};
use super::{
    AppProcess, BoundOpenFile, BoundOpenSource, BoundSpaceMount, OpenTargetInfo, ProcessManager,
};
use crate::runtime_services::grants::{HandleGrant, HandleResourceKind, validate_handle_id};
use crate::runtime_services::manifest::{
    ApprovedMount, KernelContract, RequestedMount, SpaceTreeNodeKind, UnitKind, UnitSpec,
    VfsMountMode,
};
use crate::runtime_services::open::OpenAction;
use crate::runtime_services::package::ResolvedRunnablePackage;
use crate::vfs::{
    SpaceResourceBackend, SpaceVfsBackend, ensure_app_data_dir, ensure_etc_members_layout,
    map_fabric_err, resolve_app_data_dir,
};

pub(super) fn narrow_unit_mounts(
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
pub(super) fn narrow_package_to_unit(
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
pub(super) fn narrow_package_to_surface_unit(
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

impl ProcessManager {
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

    pub(super) async fn bind_all_spaces_partition_mount(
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

    pub(super) async fn mount_handle_grant_on_ns(
        &self,
        ns: &Arc<Namespace>,
        grant: &HandleGrant,
    ) -> Result<Option<(HandleGrant, Option<BoundSpaceMount>, Option<BoundOpenFile>)>, VfsError>
    {
        self.mount_handle_grant_on_ns_inner(ns, grant, false).await
    }

    pub(super) async fn mount_handle_grant_on_ns_inner(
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
                            OpenAction::Edit
                        } else {
                            OpenAction::View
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

    pub(super) fn record_mounted_handle_on_process(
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

    pub(super) fn unmount_handle_on_process(
        proc_ref: &AppProcess,
        handle_id: &str,
    ) -> Result<bool, VfsError> {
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
}
