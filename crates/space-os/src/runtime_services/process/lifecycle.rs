use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use peer_fabric::{AccessDomainId, ObjectId, SpaceId};
use space_vfs::{
    DevBackend, MemoryBackend, Namespace, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError,
    VfsPath,
};

use super::app_process::{http_hosts_in, slice_backend_subtree, space_mount_grants_in};
use super::mounts::{
    compute_desired_space_mounts, narrow_package_to_surface_unit, narrow_package_to_unit,
};
use super::{
    AppBundleFile, AppProcess, BoundOpenFile, BoundOpenSource, BoundSpaceMount, ExistingOpenHandle,
    LaunchedProcess, ProcessKind, ProcessManager, TargetKind, UnitTriggerMatch,
};
use crate::runtime_services::bindings::{list_bindings, resolve_contract_binding};
use crate::runtime_services::grants::{GrantState, HandleGrant, SpaceBinding, SubjectKey};
use crate::runtime_services::instances::{
    CompleteResumeOutcome, HideDuringResumeOutcome, InstanceCloseReason, LaunchOrigin,
    MatchExistingOutcome, SessionSnapshot, VisibleResumeOutcome, WmEvent,
};
use crate::runtime_services::manifest::{
    CONTRACT_SURFACE_WM, GrantedCapability, KernelContract, PackageRef, UnitKind, UnitSpec,
    UnitSubject, UnitTrigger, VfsGrant, collect_tree_entries, guess_bundle_mime,
    load_safe_icon_data_url, parse_capability_set, topic_pattern_matches,
    validate_capability_invariants, validate_event_topic, validate_package_id,
};
use crate::runtime_services::package::{
    ResolvedRunnablePackage, list_installed_unit_sources, ready_personal_space,
    resolve_bundled_contract_provider, resolve_installed_contract_provider,
    resolve_runnable_package,
};
use crate::vfs::{LocalFsBackend, map_fabric_err};

pub(super) struct SpawnProcessOptions {
    pub(super) ppid: Option<u64>,
    pub(super) kind: ProcessKind,
    pub(super) unit: UnitSpec,
    pub(super) safe_mode: bool,
}

impl ProcessManager {
    pub(super) async fn build_and_register_process(
        &self,
        pkg: ResolvedRunnablePackage,
        opts: SpawnProcessOptions,
    ) -> Result<(Arc<AppProcess>, LaunchedProcess), VfsError> {
        let SpawnProcessOptions {
            ppid,
            kind,
            unit,
            safe_mode,
        } = opts;
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        let personal_space_hex = hex::encode(personal_space.as_bytes());

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let package_ref = pkg.package_ref();
        let unit_id = unit.id.clone();
        let declared_caps = unit.granted_capabilities()?;
        let subject_key = SubjectKey::from_unit_subject(&UnitSubject {
            actor,
            package_ref: package_ref.clone(),
            unit_id: unit_id.clone(),
        });

        let var_backend = Arc::new(LocalFsBackend::for_unit_var(
            Arc::clone(&self.fabric),
            actor,
            package_ref.source_domain(),
            &pkg.app_id,
            &unit_id,
        ));
        let dev_backend = Arc::new(DevBackend::new(pid, &personal_space_hex, &pkg.app_id));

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
        validate_capability_invariants(&granted_caps).map_err(|_| VfsError::PermissionDenied)?;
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

        // Device-local read-only `/local` mount (`VfsGrant::LocalRead`):
        if granted_caps.contains(&GrantedCapability::Vfs(VfsGrant::LocalRead)) {
            let local_ro = slice_backend_subtree(
                Arc::clone(&self.local_fs) as Arc<dyn VfsBackend>,
                None,
                false,
            );
            ns.bind(VfsPath::parse("/local")?, local_ro, false, "local-root")?;
        }

        // Uniform Space volume mounts (`/spaces/<spaceHex>[<path>]`) governed by per-mount `SpaceBinding`:
        let mut effective_mounts: Vec<BoundSpaceMount> = Vec::new();
        let space_grants = space_mount_grants_in(&granted_caps, &grant_snap.space_bindings);
        if !space_grants.is_empty() {
            let ready_spaces = self.list_ready_root_spaces_with_access().await?;
            let desired = compute_desired_space_mounts(&space_grants, &ready_spaces);
            for (_, (sp, subpath, writable)) in desired {
                self.bind_space_path_mount(&ns, &mut effective_mounts, sp, &subpath, writable)
                    .await?;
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
            personal_space,
            package_ref,
            package_revision_hex: pkg.tree_hash_hex.clone(),
            unit_id,
            unit_kind: unit.kind,
            unit_exported: unit.exported,
            unit_provides: unit.provides.clone(),
            source_space: pkg.source_space,
            app_id: pkg.app_id.clone(),
            name: pkg.manifest.name.clone(),
            safe_mode,
            namespace: ns,
            space_mounts: RwLock::new(effective_mounts),
            space_bindings: RwLock::new(grant_snap.space_bindings),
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
            personal_space_hex,
            name: pkg.manifest.name,
            icon_data_url,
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

    /// Spawns the global Session Workbench (`sys.surface.wm@1`).
    ///
    /// Device-local contract bindings are honored in `SessionGraphical`; `SessionRescue`
    /// bypasses custom bindings and runs the read-only distribution fallback provider for
    /// `CONTRACT_SURFACE_WM` with `safe_mode = true`.
    pub async fn spawn_workbench(&self, target: TargetKind) -> Result<LaunchedProcess, VfsError> {
        let rescue_mode = target == TargetKind::SessionRescue;
        let ready_home = ready_personal_space(&self.fabric).await?;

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
            } else if let Some(installed_wm) =
                resolve_installed_contract_provider(&self.sys, &self.local_fs, CONTRACT_SURFACE_WM)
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
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Gui,
                    unit,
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

    /// Privileged launch for the global Session Workbench (`kernel.wm@1`):
    /// enforces `singleton`/`specified`/`multiton` deduplication on stable `InstanceId`,
    /// and returns `(Option<LaunchedProcess>, WmEvent)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "instance spawn carries package provenance and focus metadata"
    )]
    pub async fn spawn_instance(
        &self,
        workbench_pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
        launch_origin: LaunchOrigin,
        source_surface: Option<String>,
        focus_grant: Option<String>,
        seat_epoch: Option<u64>,
    ) -> Result<(Option<LaunchedProcess>, WmEvent), VfsError> {
        validate_package_id(app_id)?;
        let wb = self.ensure_wm(workbench_pid)?;

        let _guard = self.registry_lock.lock().await;
        let mut resolved = resolve_runnable_package(
            &self.sys,
            &self.local_fs,
            source_space_hex,
            app_id,
            wb.safe_mode,
        )
        .await?;
        drop(_guard);

        if resolved.manifest.provides_contract(CONTRACT_SURFACE_WM) {
            return Err(VfsError::PermissionDenied);
        }

        let unit = narrow_package_to_surface_unit(&mut resolved, None)?;
        let pkg_ref = resolved.package_ref();

        // Check `singleton` deduplication before spawning a new process.
        let existing_id = {
            let guard = self
                .instances
                .read()
                .map_err(|_| VfsError::Backend("instance registry lock poisoned".into()))?;
            guard.find_dedup_instance(&pkg_ref, &unit.id, unit.launch_type, None)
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
                                resolved,
                                SpawnProcessOptions {
                                    ppid: Some(workbench_pid),
                                    kind: ProcessKind::Gui,
                                    unit,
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
                resolved,
                SpawnProcessOptions {
                    ppid: Some(workbench_pid),
                    kind: ProcessKind::Gui,
                    unit,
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
    /// unit capabilities (refusing `Surface` units).
    pub async fn spawn_service_unit(
        &self,
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id: &str,
    ) -> Result<(Arc<AppProcess>, LaunchedProcess), VfsError> {
        validate_package_id(app_id)?;
        let _guard = self.registry_lock.lock().await;
        let mut resolved =
            resolve_runnable_package(&self.sys, &self.local_fs, source_space_hex, app_id, false)
                .await?;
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
        self.build_and_register_process(
            resolved,
            SpawnProcessOptions {
                ppid: None,
                kind: ProcessKind::Service,
                unit: narrowed_unit,
                safe_mode: false,
            },
        )
        .await
    }

    pub async fn list_unit_triggers(&self) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        let sources = {
            let _guard = self.registry_lock.lock().await;
            list_installed_unit_sources(&self.sys, &self.local_fs).await?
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
        topic: &str,
    ) -> Result<Vec<UnitTriggerMatch>, VfsError> {
        validate_event_topic(topic, false)?;
        let all = self.list_unit_triggers().await?;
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
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let sub_path = match vfs_subpath {
            Some(raw) => Some(VfsPath::parse(raw)?),
            None => None,
        };
        let sources = {
            let _guard = self.registry_lock.lock().await;
            list_installed_unit_sources(&self.sys, &self.local_fs).await?
        };
        let mut out = Vec::new();
        for src in sources {
            let pkg_ref = match src.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let sp = SpaceId::from_hex(hex_str)
                        .map_err(|_| VfsError::InvalidInput("invalid source_space_hex".into()))?;
                    PackageRef::domain(sp.default_domain(), &src.app_id)
                }
                None => PackageRef::bundled(&src.app_id),
            };
            for unit in &src.manifest.units {
                if !matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot) {
                    continue;
                }
                let subject = SubjectKey::from_unit_subject(&UnitSubject {
                    actor,
                    package_ref: pkg_ref.clone(),
                    unit_id: unit.id.clone(),
                });
                let snap = self.grants.snapshot_for_subject(&subject, None).await?;
                let grants = unit.granted_capabilities().unwrap_or_default();
                for trig in &unit.triggers {
                    let UnitTrigger::VfsChange { mount } = trig else {
                        continue;
                    };
                    let Ok(mount_norm) = VfsPath::parse(mount) else {
                        continue;
                    };
                    let approved_match = grants.iter().any(|g| {
                        let GrantedCapability::Vfs(VfsGrant::Space(sm)) = g else {
                            return false;
                        };
                        if snap.capabilities.get(g).is_some_and(|st| !st.is_granted()) {
                            return false;
                        }
                        let binding = snap
                            .space_bindings
                            .get(sm)
                            .cloned()
                            .unwrap_or(SpaceBinding::All);
                        if !binding.allows(space) {
                            return false;
                        }
                        if mount_norm.strip_prefix(&sm.path).is_none() && !mount_norm.is_root() {
                            return false;
                        }
                        match &sub_path {
                            Some(sp) => sp.strip_prefix(&sm.path).is_some(),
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
        source_space_hex: Option<&str>,
        app_id: &str,
        unit_id_trimmed: &str,
    ) -> Result<(ResolvedRunnablePackage, UnitSpec), VfsError> {
        let mut resolved =
            resolve_runnable_package(&self.sys, &self.local_fs, source_space_hex, app_id, false)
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
        let narrowed = narrow_package_to_unit(&mut resolved, unit)?;
        Ok((resolved, narrowed))
    }

    pub async fn ensure_service_unit_running(
        &self,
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
        let (resolved, unit) = self
            .prepare_service_unit_unlocked(source_space_hex, app_id, unit_id_trimmed)
            .await?;
        if matches!(unit.kind, UnitKind::Service | UnitKind::Oneshot)
            && let Some(pid) =
                self.find_running_service_unit(resolved.source_space, app_id, &unit.id)?
        {
            return Ok((pid, false));
        }
        let (_, launched) = self
            .build_and_register_process(
                resolved,
                SpawnProcessOptions {
                    ppid: None,
                    kind: ProcessKind::Service,
                    unit,
                    safe_mode: false,
                },
            )
            .await?;
        Ok((launched.pid, true))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "open-file deduplication matches package provenance, target ref, path, and writability"
    )]
    pub(super) fn find_existing_open_file(
        &self,
        desktop_pid: u64,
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
