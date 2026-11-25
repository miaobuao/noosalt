use peer_workflows::HostLockState;
use protocol_types::SpaceId;
use space_apps::{
    ApprovedMount, BindingMatchKind, MatchTier, OpenDecisionKind as CoreOpenDecision,
};
use space_vfs::{VfsError, VfsPath};

use super::helpers::{
    map_binding_match_kind, map_binding_scope, map_launched_process, map_mounts, map_open_target,
    map_package_summary, map_process_kind, map_target_kind, map_vfs_error, now_epoch_ms,
    parse_hex_32, unmap_binding_match_kind, unmap_binding_scope, unmap_package_availability,
};
#[cfg(not(target_arch = "wasm32"))]
use super::state::get_node_shell_state;
use super::state::{
    flush_if_web_for_handle, get_node_service_bus, get_node_streaming, get_node_vfs, run_on_runtime,
};
use super::streaming::{
    STREAMING_CHUNK_BYTES_HINT, STREAMING_MAX_CHUNK_BYTES, STREAMING_SESSION_IDLE_TIMEOUT_MS,
    SaveAsWriteSession,
};
use crate::error::{ClientError, ClientErrorCode};
use crate::model::*;

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientError> {
    let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("sys asset path", e))?;
    let rel_path = VfsPath::parse("/sys")
        .ok()
        .and_then(|prefix| vfs_path.strip_prefix(&prefix))
        .unwrap_or(vfs_path);
    let sys = crate::sys_backend::shared_sys_tree()?;
    sys.backend().read(&rel_path).await.map_err(|e| match e {
        VfsError::NotFound => ClientError::not_found(format!("missing sys asset '{path}'")),
        other => map_vfs_error("read sys asset", other),
    })
}

pub async fn proc_spawn_desktop(
    node_id: u64,
    space_hex: String,
    target: TargetKindInfo,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if status.lock_state != HostLockState::Unlocked {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "node is locked",
            ));
        }
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        if !spaces.iter().any(|s| s.space == space) {
            return Err(ClientError::not_found(format!(
                "unknown space '{space_hex}'"
            )));
        }
        let launched = pm
            .spawn_desktop(space, map_target_kind(target))
            .await
            .map_err(|e| map_vfs_error("spawn desktop", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn sync_personal_state(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        pm.sync_personal_state()
            .await
            .map_err(|e| map_vfs_error("sync personal state", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn proc_spawn_app(
    node_id: u64,
    desktop_pid: u64,
    app_id: String,
    source_space_hex: Option<String>,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let launched = pm
            .spawn_app_from(desktop_pid, source_space_hex.as_deref(), &app_id)
            .await
            .map_err(|e| map_vfs_error("spawn app", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_spawn_standalone_app(
    node_id: u64,
    app_id: String,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if status.lock_state != HostLockState::Unlocked {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "node is locked",
            ));
        }
        let launched = pm
            .spawn_standalone_app(&app_id)
            .await
            .map_err(|e| map_vfs_error("spawn standalone app", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_list(node_id: u64, pid: u64) -> Result<Vec<ProcessSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_processes_for_pid(pid)
            .map_err(|e| map_vfs_error("list processes", e))?;
        Ok(list
            .into_iter()
            .map(|p| ProcessSummaryInfo {
                pid: p.pid,
                ppid: p.ppid,
                kind: map_process_kind(p.kind),
                app_id: p.app_id,
                source_space_hex: p.source_space_hex,
                name: p.name,
                space_hex: p.space_hex,
                built_in: p.built_in,
                active_target: p.active_target.map(map_open_target),
            })
            .collect())
    })
    .await
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| map_vfs_error("kill process", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !killed.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&killed).await;
        }
        if !killed.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&killed);
            }
            streaming.abort_for_pids(&handle, &killed).await;
        }
        Ok(killed)
    })
    .await
}

pub async fn proc_grant_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = pm
            .grant_process_mount(pid, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| map_vfs_error("grant mount", e))?;
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_realtime_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &handle,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn proc_revoke_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = pm
            .revoke_process_mount(pid, &mount_point)
            .map_err(|e| map_vfs_error("revoke mount", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.remove_pids(&[pid]).await;
        }
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_realtime_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &handle,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn proc_grant_space_mount(
    node_id: u64,
    pid: u64,
    space_hex: String,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let target_space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let mounts = pm
            .grant_space_mount(pid, target_space, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| map_vfs_error("grant space mount", e))?;
        if let Ok(service_bus) = get_node_service_bus(node_id) {
            service_bus.prune_realtime_for_pid(pid, &pm);
        }
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
                    &handle,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_mounts(mounts))
    })
    .await
}

pub async fn pkg_list_installed(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_installed_packages_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list installed packages", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

pub async fn pkg_list_catalog(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_catalog_packages_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list package catalog", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}

pub async fn pkg_inspect_catalog(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
) -> Result<PackageSummaryInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let pkg = pm
            .inspect_catalog_package_for_pid(pid, source_space_hex.as_deref(), &app_id)
            .await
            .map_err(|e| map_vfs_error("inspect package", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_package_summary(pkg))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn pkg_install_or_update(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
    approved_mounts: Vec<AppMountSpec>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityKind,
    installed_at_ms: u64,
) -> Result<PackageInstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let mounts = approved_mounts
            .into_iter()
            .map(|m| ApprovedMount {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect();
        let outcome = pm
            .install_or_update_package_for_pid(
                pid,
                source_space_hex.as_deref(),
                &app_id,
                mounts,
                approved_capabilities,
                unmap_package_availability(availability),
                installed_at_ms,
            )
            .await
            .map_err(|e| map_vfs_error("install package", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        if !outcome.killed_pids.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&outcome.killed_pids);
            }
            streaming
                .abort_for_pids(&handle, &outcome.killed_pids)
                .await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PackageInstallOutcomeInfo {
            summary: map_package_summary(outcome.summary),
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn pkg_uninstall(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
) -> Result<PackageUninstallOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .uninstall_package_for_pid(pid, source_space_hex.as_deref(), &app_id)
            .await
            .map_err(|e| map_vfs_error("uninstall package", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !outcome.killed_pids.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&outcome.killed_pids).await;
        }
        if !outcome.killed_pids.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids(&outcome.killed_pids);
            }
            streaming
                .abort_for_pids(&handle, &outcome.killed_pids)
                .await;
        }
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(PackageUninstallOutcomeInfo {
            removed: outcome.removed,
            killed_pids: outcome.killed_pids,
        })
    })
    .await
}

pub async fn sys_resolve_open(
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: String,
    force_chooser: bool,
) -> Result<OpenResolutionInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let res = pm
            .resolve_open(caller_pid, &path, &action, force_chooser)
            .await
            .map_err(|e| map_vfs_error("resolve open", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(OpenResolutionInfo {
            path: res.path,
            file_name: res.file_name,
            mime: res.mime,
            extension: res.extension,
            action: res.action,
            writable: res.writable,
            decision: match res.decision {
                CoreOpenDecision::AutoLaunch => OpenDecisionKind::AutoLaunch,
                CoreOpenDecision::Choose => OpenDecisionKind::Choose,
                CoreOpenDecision::NoHandler => OpenDecisionKind::NoHandler,
            },
            auto_app_id: res.auto_app_id,
            auto_source_space_hex: res.auto_source_space_hex,
            active_pref_scope: res.active_pref_scope.map(map_binding_scope),
            active_pref_app_id: res.active_pref_app_id,
            active_pref_source_space_hex: res.active_pref_source_space_hex,
            candidates: res
                .candidates
                .into_iter()
                .map(|c| OpenHandlerCandidateInfo {
                    app_id: c.app_id,
                    source_space_hex: c.source_space_hex,
                    name: c.name,
                    icon_data_url: c.icon_data_url,
                    accent: c.accent,
                    built_in: c.built_in,
                    handler_id: c.handler_id,
                    tier: match c.tier {
                        MatchTier::Exact => OpenHandlerMatchTierKind::Exact,
                        MatchTier::Family => OpenHandlerMatchTierKind::Family,
                        MatchTier::Fallback => OpenHandlerMatchTierKind::Fallback,
                    },
                    match_reason: c.match_reason,
                })
                .collect(),
        })
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn sys_commit_open(
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: String,
    target_app_id: String,
    target_source_space_hex: Option<String>,
    save_binding_scope: Option<BindingScopeKind>,
    save_binding_match_kind: Option<BindingMatchKindInfo>,
) -> Result<CommittedOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let save_binding = match (save_binding_scope, save_binding_match_kind) {
            (Some(s), Some(k)) => Some((unmap_binding_scope(s), unmap_binding_match_kind(k))),
            (Some(s), None) => Some((unmap_binding_scope(s), BindingMatchKind::Extension)),
            _ => None,
        };
        let committed = pm
            .commit_open(
                caller_pid,
                desktop_pid,
                &path,
                &action,
                &target_app_id,
                target_source_space_hex.as_deref(),
                save_binding,
            )
            .await
            .map_err(|e| map_vfs_error("commit open", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(CommittedOpenInfo {
            reused_existing: committed.reused_existing,
            launched: committed.launched.map(map_launched_process),
            pid: committed.pid,
            target: map_open_target(committed.target),
        })
    })
    .await
}

pub async fn sys_commit_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    data: Vec<u8>,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let target = pm
            .commit_save_as(caller_pid, &dir_subpath, &file_name, &data)
            .await
            .map_err(|e| map_vfs_error("save as", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_open_target(target))
    })
    .await
}

pub async fn sys_begin_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    total_size: Option<u64>,
) -> Result<SaveAsStreamSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        streaming.ensure_pid_quota(caller_pid)?;
        let target = pm
            .begin_save_as_stream(caller_pid, &dir_subpath, &file_name)
            .await
            .map_err(|e| map_vfs_error("begin save as", e))?;
        let session_id = match streaming.mint_id("saveas") {
            Ok(id) => id,
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "rollback save_as streaming import when minting session id fails"
                )]
                let _ = target
                    .space_backend
                    .abort_streaming_write(&target.stream)
                    .await;
                return Err(err);
            }
        };
        let rollback_import = target.stream.import_id;
        if let Err(err) = streaming.insert_save_as(
            session_id.clone(),
            SaveAsWriteSession {
                node_id,
                pid: caller_pid,
                expected_total_size: total_size,
                received_bytes: 0,
                last_activity_ms: now_ms,
                target,
            },
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rollback save_as streaming import when registering session fails"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(rollback_import)
                .await;
            return Err(err);
        }
        Ok(SaveAsStreamSessionInfo {
            session_id,
            max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
            chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
        })
    })
    .await
}

pub async fn sys_write_save_as_chunk(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckInfo, ClientError> {
    run_on_runtime(async move {
        if data.is_empty() || (data.len() as u64) > STREAMING_MAX_CHUNK_BYTES {
            return Err(ClientError::invalid_input(format!(
                "chunk length must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
            )));
        }
        let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| map_vfs_error("save as chunk pid", e))?;
        if !caller.has_capability(space_apps::CAP_INTENT_SAVE_AS) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "permission denied: com.noosalt.intent@1:save_as required",
            ));
        }
        let entry = streaming
            .get_save_as(node_id, caller_pid, &session_id)
            .await?;
        let mut guard = entry.lock().await;
        if offset != guard.received_bytes {
            return Err(ClientError::invalid_input(format!(
                "offset mismatch: expected {}, got {offset}",
                guard.received_bytes
            )));
        }
        let Some(next_total) = guard.received_bytes.checked_add(data.len() as u64) else {
            return Err(ClientError::invalid_input("save_as write offset overflow"));
        };
        if guard
            .expected_total_size
            .is_some_and(|exp| next_total > exp)
        {
            return Err(ClientError::invalid_input(
                "chunk exceeds declared total_size",
            ));
        }
        guard
            .target
            .space_backend
            .feed_streaming_write_chunk(&guard.target.stream, offset, &data)
            .await
            .map_err(|e| map_vfs_error("save as chunk", e))?;
        guard.target.capture_header_bytes(&data);
        guard.received_bytes = next_total;
        guard.last_activity_ms = now_ms;
        Ok(VfsWriteChunkAckInfo {
            session_id,
            received_bytes: guard.received_bytes,
        })
    })
    .await
}

pub async fn sys_commit_save_as_stream(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let entry = streaming
            .get_save_as(node_id, caller_pid, &session_id)
            .await?;
        {
            let guard = entry.lock().await;
            if let Some(exp) = guard.expected_total_size
                && guard.received_bytes != exp
            {
                return Err(ClientError::invalid_input(format!(
                    "expected {exp} bytes, received {}",
                    guard.received_bytes
                )));
            }
        }
        let taken = streaming
            .take_save_as(node_id, caller_pid, &session_id)
            .await?;
        let guard = taken.lock().await;
        let target = match pm.commit_save_as_stream(caller_pid, &guard.target).await {
            Ok(target) => target,
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "abort save_as streaming import when commit fails"
                )]
                let _ = guard
                    .target
                    .space_backend
                    .abort_streaming_write(&guard.target.stream)
                    .await;
                return Err(map_vfs_error("commit save as stream", err));
            }
        };
        drop(guard);
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(map_open_target(target))
    })
    .await
}

pub async fn sys_abort_save_as(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, _, _, streaming) = get_node_streaming(node_id)?;
        let taken = streaming
            .take_save_as(node_id, caller_pid, &session_id)
            .await?;
        let guard = taken.lock().await;
        guard
            .target
            .space_backend
            .abort_streaming_write(&guard.target.stream)
            .await
            .map_err(|e| map_vfs_error("abort save as", e))
    })
    .await
}

pub async fn bindings_list(node_id: u64, pid: u64) -> Result<Vec<BindingEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, pm) = get_node_vfs(node_id)?;
        let list = pm
            .list_bindings_for_pid(pid)
            .await
            .map_err(|e| map_vfs_error("list bindings", e))?;
        Ok(list
            .into_iter()
            .map(|b| BindingEntryInfo {
                scope: map_binding_scope(b.scope),
                match_kind: map_binding_match_kind(b.match_kind),
                key: b.key,
                target_package_id: b.target_package_id,
                target_source_space_hex: b.target_source_space_hex,
                target_unit_id: b.target_unit_id,
            })
            .collect())
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        pm.set_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
            &target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
        .map_err(|e| map_vfs_error("set binding", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

pub async fn bindings_clear(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    match_kind: BindingMatchKindInfo,
    key: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        pm.clear_binding_for_pid(
            pid,
            unmap_binding_scope(scope),
            unmap_binding_match_kind(match_kind),
            &key,
        )
        .await
        .map_err(|e| map_vfs_error("clear binding", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}
