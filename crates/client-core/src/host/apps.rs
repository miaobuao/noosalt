use peer_workflows::HostLockState;
use protocol_types::SpaceId;
use space_apps::{
    ApprovedMount, BindingMatchKind, MatchTier, OpenDecisionKind as CoreOpenDecision,
};
use space_vfs::{VfsError, VfsPath};

use super::helpers::{
    map_binding_match_kind, map_binding_scope, map_launched_process, map_mounts, map_open_target,
    map_package_summary, map_process_kind, map_target_kind, map_vfs_error, parse_hex_32,
    unmap_binding_match_kind, unmap_binding_scope, unmap_package_availability,
};
#[cfg(not(target_arch = "wasm32"))]
use super::state::get_node_shell_state;
use super::state::{flush_if_web_for_handle, get_node_vfs, run_on_runtime};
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| map_vfs_error("kill process", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !killed.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&killed).await;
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
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let mounts = pm
            .grant_process_mount(pid, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| map_vfs_error("grant mount", e))?;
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
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let target_space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let mounts = pm
            .grant_space_mount(pid, target_space, &mount_point, &space_subpath, writable)
            .await
            .map_err(|e| map_vfs_error("grant space mount", e))?;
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let mounts = pm
            .revoke_process_mount(pid, &mount_point)
            .map_err(|e| map_vfs_error("revoke mount", e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(shell_state) = get_node_shell_state(node_id) {
            shell_state.remove_pids(&[pid]).await;
        }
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
        let (dir, handle, pm) = get_node_vfs(node_id)?;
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
        let (dir, handle, pm) = get_node_vfs(node_id)?;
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
