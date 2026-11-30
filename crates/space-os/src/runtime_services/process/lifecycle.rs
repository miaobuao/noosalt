use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, ObjectId, SpaceId};
use space_vfs::{
    DevBackend, MemoryBackend, Namespace, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError,
    VfsPath,
};

use super::app_process::{
    all_spaces_mount_grants_in, http_hosts_in, slice_backend_subtree, vfs_mount_mode_in,
};
use super::mounts::{narrow_package_to_surface_unit, narrow_package_to_unit, narrow_unit_mounts};
use super::{
    AppBundleFile, AppProcess, BoundOpenFile, BoundOpenSource, BoundSpaceMount, ExistingOpenHandle,
    LaunchedProcess, ProcessKind, ProcessManager, TargetKind, UnitTriggerMatch,
};
use crate::runtime_services::bindings::{list_bindings, resolve_contract_binding};
use crate::runtime_services::grants::{GrantState, HandleGrant, SubjectKey};
use crate::runtime_services::instances::{
    CompleteResumeOutcome, HideDuringResumeOutcome, InstanceCloseReason, LaunchOrigin,
    MatchExistingOutcome, SessionSnapshot, VisibleResumeOutcome, WmEvent,
};
use crate::runtime_services::manifest::{
    CONTRACT_SURFACE_WM, DomainKind, GrantedCapability, KernelContract, PackageRef, SpaceScope,
    SpaceTreeNode, SpaceTreeNodeKind, UnitKind, UnitSpec, UnitSubject, UnitTrigger, VfsGrant,
    VfsMountMode, collect_tree_entries, guess_bundle_mime, load_safe_icon_data_url,
    parse_capability_set, topic_pattern_matches, validate_app_mount_point,
    validate_capability_invariants, validate_event_topic, validate_package_id,
};
use crate::runtime_services::package::{
    PackageAvailabilityScope, ResolvedRunnablePackage, list_installed_unit_sources,
    ready_personal_space, resolve_bundled_contract_provider, resolve_cold_boot_global_package,
    resolve_installed_contract_provider, resolve_runnable_package,
};
use crate::vfs::{
    LocalFsBackend, SpaceVfsBackend, anchor_files_subpath, ensure_app_data_dir,
    ensure_etc_members_layout, map_fabric_err, resolve_app_data_dir,
};

pub(super) struct SpawnProcessOptions {
    pub(super) ppid: Option<u64>,
    pub(super) kind: ProcessKind,
    pub(super) unit: UnitSpec,
    pub(super) can_write_space: bool,
    pub(super) safe_mode: bool,
}

impl ProcessManager {
    pub(super) async fn build_and_register_process(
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
        if let Some(own_data_mode) = vfs_mount_mode_in(
            &granted_caps,
            SpaceScope::Current,
            SpaceTreeNodeKind::OwnData,
        ) {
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
        if let Some(cur_members_mode) = vfs_mount_mode_in(
            &granted_caps,
            SpaceScope::Current,
            SpaceTreeNodeKind::Members,
        ) && self.space_is_ready(context_space).await
        {
            let eff_w = cur_members_mode.is_writable() && can_write_context;
            if eff_w {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort layout initialization before mounting writable etc/members"
                )]
                let _ =
                    ensure_etc_members_layout(&self.fabric, context_space.default_domain()).await;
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
        // and `All` covers `Current`). Private member aliases live in userland `/data` and are
        // queried read-only over `/srv`, never via a kernel mount.
        let home_etc_members_mode = if domain_kind == DomainKind::Home {
            match (
                vfs_mount_mode_in(
                    &granted_caps,
                    SpaceScope::Current,
                    SpaceTreeNodeKind::Members,
                ),
                vfs_mount_mode_in(&granted_caps, SpaceScope::All, SpaceTreeNodeKind::Members),
            ) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        } else {
            None
        };
        if let Some(members_mode) = home_etc_members_mode
            && self.space_is_ready(home_space).await
        {
            let home_writable = self.space_is_writable(home_space).await.unwrap_or(false);
            let home_backend = Arc::new(SpaceVfsBackend::for_space(
                Arc::clone(&self.fabric),
                home_space,
            ));
            let eff_w = members_mode.is_writable() && home_writable;
            if eff_w {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort layout initialization before mounting writable home etc/members"
                )]
                let _ = ensure_etc_members_layout(&self.fabric, home_space.default_domain()).await;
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
                    initial_open_handles
                        .retain(|h| h.target_info.handle_id != oh.target_info.handle_id);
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
        let title = crate::runtime_services::manifest::resolve_localized_text(
            &resolved.manifest.name,
            "en",
        )
        .to_owned();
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
    pub(super) fn find_existing_open_file(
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

    pub(super) fn find_running_child(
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
