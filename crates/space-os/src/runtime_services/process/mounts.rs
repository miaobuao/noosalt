use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, SpaceId};
use space_fs::{
    FsBackend, FsError, FsNodeKind, FsPath, FsSegment, Namespace, ReadOnlyBackend,
    SingleFileBackend,
};

use super::app_process::{slice_backend_subtree, space_mount_point};
use super::{
    AppProcess, BoundOpenFile, BoundOpenSource, BoundSpaceMount, OpenTargetInfo, ProcessManager,
};
use crate::fs::{
    SpaceControlWatchPolicy, SpaceFsBackend, SpaceResourceBackend, is_kernel_reserved_path,
    map_fabric_err,
};
use crate::runtime_services::grants::{
    HandleGrant, HandleResourceKind, SpaceBinding, validate_handle_id,
};
use crate::runtime_services::manifest::{
    FsMountMode, GrantedCapability, KernelContract, SpaceMountGrant, UnitKind, UnitSpec,
};
use crate::runtime_services::open::OpenAction;
use crate::runtime_services::package::ResolvedRunnablePackage;

/// Narrow a package strictly to the specified `UnitSpec` so each unit runs with its own
/// entrypoint and launch settings (capability grants are scoped per-unit directly from `GrantStore`).
pub(super) fn narrow_package_to_unit(
    pkg: &mut ResolvedRunnablePackage,
    unit: UnitSpec,
) -> Result<UnitSpec, FsError> {
    pkg.manifest.entry = unit.entry.clone();
    pkg.manifest.ui_kit = unit.ui_kit;
    pkg.manifest.launch_type = unit.launch_type;
    Ok(unit)
}

/// Narrow a GUI Surface process strictly to its target `Surface` Unit's declared
/// capabilities so a Surface never inherits Service/Oneshot unit privileges.
pub(super) fn narrow_package_to_surface_unit(
    pkg: &mut ResolvedRunnablePackage,
    target_unit_id: Option<&str>,
) -> Result<UnitSpec, FsError> {
    let unit = match target_unit_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(uid) => pkg
            .manifest
            .unit(uid)
            .filter(|u| u.kind == UnitKind::Surface)
            .cloned()
            .ok_or(FsError::PermissionDenied)?,
        None => pkg
            .manifest
            .units
            .iter()
            .find(|u| u.kind == UnitKind::Surface)
            .cloned()
            .ok_or(FsError::PermissionDenied)?,
    };
    narrow_package_to_unit(pkg, unit)
}

/// Computes the canonical desired `/spaces/<hex>[<path>]` mount table from a process's
/// granted `fs:mount` entries, their `SpaceBinding`s, and the current ready root Spaces.
pub(super) fn compute_desired_space_mounts(
    grants: &[(SpaceMountGrant, SpaceBinding)],
    ready_spaces: &[(SpaceId, bool)],
) -> BTreeMap<String, (SpaceId, FsPath, bool)> {
    let mut desired: BTreeMap<String, (SpaceId, FsPath, bool)> = BTreeMap::new();
    for (grant, binding) in grants {
        for &(sp, can_edit) in ready_spaces {
            if !binding.allows(sp) {
                continue;
            }
            let mp_str = space_mount_point(sp, &grant.path);
            let writable = grant.mode.is_writable() && can_edit;
            desired
                .entry(mp_str)
                .and_modify(|(_, _, w)| *w |= writable)
                .or_insert_with(|| (sp, grant.path.clone(), writable));
        }
    }
    desired
}

impl ProcessManager {
    pub(super) async fn prepare_space_path_mount(
        &self,
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
        sp: SpaceId,
        subpath: &FsPath,
        writable: bool,
    ) -> Result<(FsPath, Arc<dyn FsBackend>, bool, String, BoundSpaceMount), FsError> {
        if is_kernel_reserved_path(subpath) {
            return Err(FsError::PermissionDenied);
        }
        let mp_str = space_mount_point(sp, subpath);
        let mp = FsPath::parse(&mp_str)?;
        let sp_hex = hex::encode(sp.as_bytes());
        let label = format!("space:{sp_hex}:{}", subpath.as_str());

        let space_backend = Arc::new(
            SpaceFsBackend::for_space(Arc::clone(&self.fabric), sp).with_watch_hub(
                Arc::clone(&self.space_watch_hub),
                Self::build_space_control_watch_policy(caps),
            ),
        );
        // Leave read-only sealing to `Namespace::bind` / `Namespace::set_mount_writable` so
        // benign `Viewer <-> Editor` role toggles can flip writability in place without breaking
        // read-only watches.
        let mount_backend = slice_backend_subtree(
            Arc::clone(&space_backend) as Arc<dyn FsBackend>,
            (!subpath.is_root()).then(|| subpath.clone()),
            false,
        );
        Ok((
            mp,
            mount_backend,
            writable,
            label,
            BoundSpaceMount {
                backend: space_backend,
                mount_point: mp_str,
                space_subpath: subpath.as_str().to_owned(),
                writable,
            },
        ))
    }

    pub(super) async fn bind_space_path_mount(
        &self,
        ns: &Namespace,
        sm: &mut Vec<BoundSpaceMount>,
        caps: Arc<RwLock<BTreeSet<GrantedCapability>>>,
        sp: SpaceId,
        subpath: &FsPath,
        writable: bool,
    ) -> Result<(), FsError> {
        let (mp, mount_backend, eff_writable, label, bound) = self
            .prepare_space_path_mount(caps, sp, subpath, writable)
            .await?;
        ns.bind(mp, mount_backend, eff_writable, label)?;
        sm.push(bound);
        Ok(())
    }

    /// Reconciles all `/spaces/<spaceHex>[<path>]` mounts on a single live process against its
    /// current `fs:mount` grants and `SpaceBinding`s. Returns `true` if any mount changed.
    pub(super) async fn reconcile_process_space_mounts(
        &self,
        proc_ref: &AppProcess,
        ready_spaces: &[(SpaceId, bool)],
    ) -> Result<bool, FsError> {
        if proc_ref.namespace.is_invalidated() {
            return Ok(false);
        }
        let grants = proc_ref.space_mount_grants();
        let desired = compute_desired_space_mounts(&grants, ready_spaces);

        let mut unchanged: BTreeSet<String> = BTreeSet::new();
        let mut changed = false;
        {
            let mut st = proc_ref
                .mount_state
                .write()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            let sm = &mut st.space_mounts;

            let existing_spaces: Vec<(String, AccessDomainId, String, bool)> = sm
                .iter()
                .filter(|m| m.mount_point.starts_with("/spaces/"))
                .map(|m| {
                    (
                        m.mount_point.clone(),
                        m.backend.domain(),
                        m.space_subpath.clone(),
                        m.writable,
                    )
                })
                .collect();

            for (mp_str, cur_domain, cur_subpath, cur_writable) in existing_spaces {
                match desired.get(&mp_str) {
                    Some((sp, subpath, want_writable))
                        if *want_writable == cur_writable
                            && sp.default_domain() == cur_domain
                            && subpath.as_str() == cur_subpath =>
                    {
                        unchanged.insert(mp_str);
                    }
                    Some((sp, subpath, want_writable))
                        if sp.default_domain() == cur_domain && subpath.as_str() == cur_subpath =>
                    {
                        // Benign `Viewer <-> Editor` writability toggle on the exact same Space
                        // subtree: toggle in place so read-only watches survive while open handles
                        // and streaming writes are revoked immediately.
                        let mp = FsPath::parse(&mp_str)?;
                        match proc_ref.namespace.set_mount_writable(&mp, *want_writable) {
                            Ok(true) => {
                                for m in sm.iter_mut() {
                                    if m.mount_point == mp_str {
                                        m.writable = *want_writable;
                                    }
                                }
                                unchanged.insert(mp_str);
                                changed = true;
                            }
                            Ok(false) => {
                                unchanged.insert(mp_str);
                            }
                            Err(FsError::SessionInvalidated) => return Ok(false),
                            Err(e) => return Err(e),
                        }
                    }
                    _ => {
                        let mp = FsPath::parse(&mp_str)?;
                        match proc_ref.namespace.unbind(&mp) {
                            Ok(_) => {
                                sm.retain(|m| m.mount_point != mp_str);
                                changed = true;
                            }
                            Err(FsError::SessionInvalidated) => return Ok(false),
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
        }

        let mut to_bind = Vec::new();
        for (mp_str, (sp, subpath, writable)) in desired {
            if unchanged.contains(&mp_str) {
                continue;
            }
            to_bind.push(
                self.prepare_space_path_mount(
                    Arc::clone(&proc_ref.capabilities),
                    sp,
                    &subpath,
                    writable,
                )
                .await?,
            );
        }

        if !to_bind.is_empty() {
            let mut st = proc_ref
                .mount_state
                .write()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            let sm = &mut st.space_mounts;
            for (mp, mount_backend, eff_writable, label, bound) in to_bind {
                match proc_ref
                    .namespace
                    .bind(mp, mount_backend, eff_writable, label)
                {
                    Ok(()) => {
                        sm.push(bound);
                        changed = true;
                    }
                    Err(FsError::SessionInvalidated) => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
        }

        // Reconcile mounted child domains (`/domains/*`) against live capability & membership.
        if self.reconcile_process_child_domain_mounts(proc_ref).await? {
            changed = true;
        }
        // Reconcile mounted Space handles (`/open/*`) against live domain access & role.
        if self.reconcile_process_open_handle_mounts(proc_ref).await? {
            changed = true;
        }

        Ok(changed)
    }

    async fn reconcile_process_child_domain_mounts(
        &self,
        proc_ref: &AppProcess,
    ) -> Result<bool, FsError> {
        if proc_ref.namespace.is_invalidated() {
            return Ok(false);
        }
        let existing_domains: Vec<(String, AccessDomainId, bool, Arc<SpaceFsBackend>)> = {
            let st = proc_ref
                .mount_state
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            st.space_mounts
                .iter()
                .filter(|m| m.mount_point.starts_with("/domains/"))
                .map(|m| {
                    (
                        m.mount_point.clone(),
                        m.backend.domain(),
                        m.writable,
                        Arc::clone(&m.backend),
                    )
                })
                .collect()
        };
        if existing_domains.is_empty() {
            return Ok(false);
        }
        let has_read = proc_ref.has_kernel_contract(KernelContract::DomainsChildrenRead);
        let has_manage = proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage);
        let expected_tag = proc_ref.package_ref.canonical_key();
        let mut changed = false;

        for (mp_str, child_domain, cur_writable, child_backend) in existing_domains {
            let mp = FsPath::parse(&mp_str)?;
            let mut allow_read = false;
            let mut allow_write = false;

            if has_read
                && let Some(info) = self
                    .fabric
                    .domain_info(child_domain)
                    .await
                    .map_err(map_fabric_err)?
            {
                let allowed_parent = info.parent_domain.is_some_and(|parent| {
                    parent == proc_ref.personal_space.default_domain()
                        || proc_ref.has_domain_mount(parent, false)
                        || proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                });
                if allowed_parent
                    && info.app_tag.as_deref() == Some(expected_tag.as_str())
                    && info.crypto_ready
                    && info.local_role.is_some()
                {
                    allow_read = true;
                    allow_write = has_manage
                        && !info.parent_access_blocked
                        && info.local_role.is_some_and(|r| r.can_edit());
                }
            }

            if !allow_read {
                match proc_ref.namespace.unbind(&mp) {
                    Ok(_) => {
                        if let Ok(mut st) = proc_ref.mount_state.write() {
                            st.space_mounts.retain(|m| m.mount_point != mp_str);
                        }
                        changed = true;
                    }
                    Err(FsError::SessionInvalidated) => return Ok(false),
                    Err(e) => return Err(e),
                }
            } else if cur_writable && !allow_write {
                let child_hex = hex::encode(child_domain.as_bytes());
                let ro_backend: Arc<dyn FsBackend> =
                    Arc::new(ReadOnlyBackend::new(child_backend as Arc<dyn FsBackend>));
                match proc_ref
                    .namespace
                    .bind(mp, ro_backend, false, format!("domain:{child_hex}"))
                {
                    Ok(()) => {
                        if let Ok(mut st) = proc_ref.mount_state.write() {
                            for m in &mut st.space_mounts {
                                if m.mount_point == mp_str {
                                    m.writable = false;
                                }
                            }
                        }
                        changed = true;
                    }
                    Err(FsError::SessionInvalidated) => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(changed)
    }

    async fn reconcile_process_open_handle_mounts(
        &self,
        proc_ref: &AppProcess,
    ) -> Result<bool, FsError> {
        if proc_ref.namespace.is_invalidated() {
            return Ok(false);
        }
        let mut changed = false;

        // 1. Directory handles mounted at `/open/<handle_id>`.
        let dir_handles: Vec<(String, String, AccessDomainId, bool, Arc<SpaceFsBackend>)> = {
            let st = proc_ref
                .mount_state
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            st.space_mounts
                .iter()
                .filter_map(|m| {
                    let handle_id = m.mount_point.strip_prefix("/open/")?;
                    if handle_id.contains('/') || handle_id.is_empty() {
                        return None;
                    }
                    Some((
                        m.mount_point.clone(),
                        handle_id.to_owned(),
                        m.backend.domain(),
                        m.writable,
                        Arc::clone(&m.backend),
                    ))
                })
                .collect()
        };

        for (mp_str, handle_id, domain, cur_writable, dir_backend) in dir_handles {
            let info = self
                .fabric
                .domain_info(domain)
                .await
                .map_err(map_fabric_err)?;
            let Some(info) = info else {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            };
            if !info.crypto_ready
                || info.domain_roots.is_empty()
                || info.local_role.is_none()
                || info.parent_access_blocked
            {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            }
            if let Some(root_obj) = dir_backend.explicit_root()
                && dir_backend.is_kernel_reserved_object(root_obj).await?
            {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            }
            let can_write = info.local_role.is_some_and(|r| r.can_edit());
            if cur_writable && !can_write {
                let mp = FsPath::parse(&mp_str)?;
                let ro_backend: Arc<dyn FsBackend> =
                    Arc::new(ReadOnlyBackend::new(dir_backend as Arc<dyn FsBackend>));
                match proc_ref
                    .namespace
                    .bind(mp, ro_backend, false, format!("handle:{handle_id}"))
                {
                    Ok(()) => {
                        if let Ok(mut st) = proc_ref.mount_state.write() {
                            for m in &mut st.space_mounts {
                                if m.mount_point == mp_str {
                                    m.writable = false;
                                }
                            }
                            if let Some(g) = st.durable_handles.get_mut(&handle_id) {
                                g.mode = FsMountMode::Ro;
                            }
                        }
                        changed = true;
                    }
                    Err(FsError::SessionInvalidated) => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
        }

        // 2. Single-file handles mounted at `/open/<handle_id>/<name>`.
        type ReconciledFileHandle = (
            String,
            String,
            AccessDomainId,
            bool,
            FsPath,
            Arc<SpaceFsBackend>,
            Option<Arc<SpaceResourceBackend>>,
        );
        let file_handles: Vec<ReconciledFileHandle> = {
            let st = proc_ref
                .mount_state
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            st.open_handles
                .iter()
                .filter_map(|h| {
                    let BoundOpenSource::Space {
                        space_path,
                        space_backend,
                        resource,
                    } = &h.source
                    else {
                        return None;
                    };
                    let domain = resource
                        .as_ref()
                        .map_or_else(|| space_backend.domain(), |r| r.domain());
                    Some((
                        h.target_info.handle_id.clone(),
                        h.target_info.name.clone(),
                        domain,
                        h.target_info.writable,
                        space_path.clone(),
                        Arc::clone(space_backend),
                        resource.as_ref().map(Arc::clone),
                    ))
                })
                .collect()
        };

        for (handle_id, file_name, domain, cur_writable, space_path, space_backend, resource) in
            file_handles
        {
            let info = self
                .fabric
                .domain_info(domain)
                .await
                .map_err(map_fabric_err)?;
            let Some(info) = info else {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            };
            if !info.crypto_ready
                || info.domain_roots.is_empty()
                || info.local_role.is_none()
                || info.parent_access_blocked
            {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            }
            let reserved_target = match &resource {
                Some(res) => match res.ensure_not_kernel_reserved().await {
                    Ok(()) => false,
                    Err(FsError::PermissionDenied) => true,
                    Err(e) => return Err(e),
                },
                None => is_kernel_reserved_path(&space_path),
            };
            if reserved_target {
                let _ = Self::unmount_handle_on_process(proc_ref, &handle_id)?;
                changed = true;
                continue;
            }
            let can_write = info.local_role.is_some_and(|r| r.can_edit());
            if cur_writable && !can_write {
                let mount_root = FsPath::parse(&format!("/open/{handle_id}"))?;
                let seg = FsSegment::parse(&file_name)?;
                let (ro_backend, ro_res_opt): (
                    Arc<dyn FsBackend>,
                    Option<Arc<SpaceResourceBackend>>,
                ) = match resource {
                    Some(res) => {
                        let ro_res = Arc::new(
                            SpaceResourceBackend::new(
                                Arc::clone(&self.fabric),
                                domain,
                                res.object(),
                                seg,
                                false,
                            )
                            .with_watch_hub(Arc::clone(&self.space_watch_hub)),
                        );
                        (Arc::clone(&ro_res) as Arc<dyn FsBackend>, Some(ro_res))
                    }
                    None => (
                        Arc::new(SingleFileBackend::new(
                            space_backend as Arc<dyn FsBackend>,
                            space_path,
                            seg.as_str(),
                            false,
                        )?),
                        None,
                    ),
                };
                match proc_ref.namespace.bind(
                    mount_root,
                    ro_backend,
                    false,
                    format!("handle:{handle_id}"),
                ) {
                    Ok(()) => {
                        if let Ok(mut st) = proc_ref.mount_state.write() {
                            for h in &mut st.open_handles {
                                if h.target_info.handle_id == handle_id {
                                    h.target_info.writable = false;
                                    h.target_info.action = OpenAction::View;
                                    if let BoundOpenSource::Space { resource: r, .. } =
                                        &mut h.source
                                    {
                                        *r = ro_res_opt.clone();
                                    }
                                }
                            }
                            if let Some(g) = st.durable_handles.get_mut(&handle_id) {
                                g.mode = FsMountMode::Ro;
                            }
                        }
                        changed = true;
                    }
                    Err(FsError::SessionInvalidated) => return Ok(false),
                    Err(e) => return Err(e),
                }
            }
        }

        Ok(changed)
    }

    /// Synchronizes `/spaces/<spaceHex>[<path>]` mounts on all active processes holding
    /// `fs:mount` grants. Returns the PIDs whose mount table changed so callers can prune
    /// ephemeral/streaming state.
    pub async fn refresh_cross_space_mounts(&self) -> Result<Vec<u64>, FsError> {
        let targets: Vec<Arc<AppProcess>> = {
            let map = self
                .processes
                .read()
                .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| !p.namespace.is_invalidated())
                .cloned()
                .collect()
        };
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let ready_spaces = self.list_ready_root_spaces_with_access().await?;
        let mut updated_pids = Vec::new();
        for proc_ref in targets {
            if self
                .reconcile_process_space_mounts(&proc_ref, &ready_spaces)
                .await?
            {
                updated_pids.push(proc_ref.pid);
            }
        }
        Ok(updated_pids)
    }

    pub(super) async fn mount_handle_grant_on_ns(
        &self,
        ns: &Arc<Namespace>,
        grant: &HandleGrant,
    ) -> Result<Option<(HandleGrant, Option<BoundSpaceMount>, Option<BoundOpenFile>)>, FsError>
    {
        self.mount_handle_grant_on_ns_inner(ns, grant, false).await
    }

    pub(super) async fn mount_handle_grant_on_ns_inner(
        &self,
        ns: &Arc<Namespace>,
        grant: &HandleGrant,
        allow_child_domain: bool,
    ) -> Result<Option<(HandleGrant, Option<BoundSpaceMount>, Option<BoundOpenFile>)>, FsError>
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
            FsMountMode::Rw
        } else {
            FsMountMode::Ro
        };
        let mount_root = FsPath::parse(&grant.mount_root())?;
        let mount_root_str = mount_root.as_str().to_owned();
        let mut sm_entry = None;
        let mut oh_entry = None;

        let probe = SpaceFsBackend::for_domain(Arc::clone(&self.fabric), grant.resource.domain);
        if probe
            .is_kernel_reserved_object(grant.resource.object)
            .await?
        {
            return Ok(None);
        }

        match grant.resource.kind {
            HandleResourceKind::Directory => {
                let dir_backend = Arc::new(
                    SpaceFsBackend::new(
                        Arc::clone(&self.fabric),
                        grant.resource.domain,
                        grant.resource.object,
                    )
                    .with_watch_hub(
                        Arc::clone(&self.space_watch_hub),
                        SpaceControlWatchPolicy::Deny,
                    ),
                );
                let Ok(st) = dir_backend.stat(&FsPath::root()).await else {
                    return Ok(None);
                };
                if st.kind != FsNodeKind::Directory {
                    return Ok(None);
                }
                let backend: Arc<dyn FsBackend> = if effective_writable {
                    Arc::clone(&dir_backend) as Arc<dyn FsBackend>
                } else {
                    Arc::new(ReadOnlyBackend::new(
                        Arc::clone(&dir_backend) as Arc<dyn FsBackend>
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
                let seg = FsSegment::parse(&grant.display_name)?;
                let res_backend = Arc::new(
                    SpaceResourceBackend::new(
                        Arc::clone(&self.fabric),
                        grant.resource.domain,
                        grant.resource.object,
                        seg,
                        effective_writable,
                    )
                    .with_watch_hub(Arc::clone(&self.space_watch_hub)),
                );
                let rel_file = FsPath::parse(&format!("/{}", grant.display_name))?;
                if res_backend.stat(&rel_file).await.is_err() {
                    return Ok(None);
                }
                let full_fs_path = FsPath::parse(&grant.accessible_path())?;
                let space_backend = Arc::new(
                    SpaceFsBackend::for_space(Arc::clone(&self.fabric), grant.resource.space)
                        .with_watch_hub(
                            Arc::clone(&self.space_watch_hub),
                            SpaceControlWatchPolicy::Deny,
                        ),
                );
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "unbind prior mount at same handle root if upgrading mode"
                )]
                let _ = ns.unbind(&mount_root);
                ns.bind(
                    mount_root,
                    Arc::clone(&res_backend) as Arc<dyn FsBackend>,
                    effective_writable,
                    format!("handle:{}", grant.handle_id),
                )?;
                oh_entry = Some(BoundOpenFile {
                    file_fs_path: full_fs_path.clone(),
                    source: BoundOpenSource::Space {
                        space_path: FsPath::parse(&format!("/{}", grant.display_name))?,
                        space_backend,
                        resource: Some(res_backend),
                    },
                    target_info: OpenTargetInfo {
                        handle_id: grant.handle_id.clone(),
                        path: full_fs_path.as_str().to_owned(),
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
    ) -> Result<(), FsError> {
        let mut st = proc_ref
            .mount_state
            .write()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        if let Some(entry) = sm_entry {
            st.space_mounts
                .retain(|m| m.mount_point != entry.mount_point);
            st.space_mounts.push(entry);
        }
        if let Some(entry) = oh_entry {
            st.open_handles
                .retain(|h| h.target_info.handle_id != entry.target_info.handle_id);
            st.open_handles.push(entry);
        }
        st.durable_handles
            .insert(mounted.handle_id.clone(), mounted.clone());
        Ok(())
    }

    pub(super) fn unmount_handle_on_process(
        proc_ref: &AppProcess,
        handle_id: &str,
    ) -> Result<bool, FsError> {
        let valid_id = validate_handle_id(handle_id)?;
        let mount_root = FsPath::parse(&format!("/open/{valid_id}"))?;
        let mount_root_str = mount_root.as_str().to_owned();
        let mut st = proc_ref
            .mount_state
            .write()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        if let Some(flag) = st.host_handle_revocations.remove(&valid_id) {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let removed = proc_ref.namespace.unbind(&mount_root)?;
        st.space_mounts.retain(|m| m.mount_point != mount_root_str);
        st.open_handles
            .retain(|h| h.target_info.handle_id != valid_id);
        st.durable_handles.remove(&valid_id);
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
    ) -> Result<(String, bool), FsError> {
        let proc_ref = self.ensure_domains_read(pid)?;
        let info = self
            .fabric
            .domain_info(child_domain)
            .await
            .map_err(map_fabric_err)?
            .ok_or(FsError::NotFound)?;
        let allowed_parent = info.parent_domain.is_some_and(|parent| {
            parent == proc_ref.personal_space.default_domain()
                || proc_ref.has_domain_mount(parent, false)
                || proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
        });
        if !allowed_parent {
            return Err(FsError::PermissionDenied);
        }
        let expected_tag = proc_ref.package_ref.canonical_key();
        if info.app_tag.as_deref() != Some(expected_tag.as_str()) {
            return Err(FsError::PermissionDenied);
        }
        let child_hex = hex::encode(child_domain.as_bytes());
        let raw_mp = match mount_point.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s.to_owned(),
            None => format!("/domains/{child_hex}"),
        };
        let mp = FsPath::parse(&raw_mp)?;
        let domains_root = FsPath::parse("/domains")?;
        let Some(rel) = mp.strip_prefix(&domains_root) else {
            return Err(FsError::PermissionDenied);
        };
        if rel.is_root() {
            return Err(FsError::PermissionDenied);
        }
        let can_write =
            !info.parent_access_blocked && matches!(info.local_role, Some(role) if role.can_edit());
        // Mounting a child domain writable requires explicit `kernel.domains.children.manage@1`.
        let pid_can_write_domains =
            proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage);
        let effective_writable = writable && can_write && pid_can_write_domains;
        let norm_mp = mp.as_str().to_owned();
        {
            let st = proc_ref
                .mount_state
                .read()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            if st.space_mounts.iter().any(|m| {
                m.mount_point == norm_mp
                    && m.backend.domain() == child_domain
                    && m.writable == effective_writable
            }) {
                return Ok((norm_mp, effective_writable));
            }
        }
        let child_backend = Arc::new(
            SpaceFsBackend::for_domain(Arc::clone(&self.fabric), child_domain).with_watch_hub(
                Arc::clone(&self.space_watch_hub),
                Self::build_space_control_watch_policy(Arc::clone(&proc_ref.capabilities)),
            ),
        );
        let backend: Arc<dyn FsBackend> = if effective_writable {
            Arc::clone(&child_backend) as Arc<dyn FsBackend>
        } else {
            Arc::new(ReadOnlyBackend::new(
                Arc::clone(&child_backend) as Arc<dyn FsBackend>
            ))
        };
        proc_ref.namespace.bind(
            mp,
            backend,
            effective_writable,
            format!("domain:{child_hex}"),
        )?;
        {
            let mut st = proc_ref
                .mount_state
                .write()
                .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
            st.space_mounts.retain(|m| m.mount_point != norm_mp);
            st.space_mounts.push(BoundSpaceMount {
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
    ) -> Result<Option<AccessDomainId>, FsError> {
        let proc_ref = self.ensure_domains_read(pid)?;
        let mp = FsPath::parse(mount_point)?;
        let domains_root = FsPath::parse("/domains")?;
        let Some(rel) = mp.strip_prefix(&domains_root) else {
            return Err(FsError::PermissionDenied);
        };
        if rel.is_root() {
            return Err(FsError::PermissionDenied);
        }
        let norm_mp = mp.as_str().to_owned();
        let mut st = proc_ref
            .mount_state
            .write()
            .map_err(|_| FsError::Backend("process lock poisoned".into()))?;
        let removed_domain = st
            .space_mounts
            .iter()
            .find(|m| m.mount_point == norm_mp)
            .map(|m| m.backend.domain());
        let removed = proc_ref.namespace.unbind(&mp)?;
        if removed {
            st.space_mounts.retain(|m| m.mount_point != norm_mp);
            return Ok(removed_domain);
        }
        Ok(None)
    }
}
