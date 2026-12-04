use std::num::NonZeroU16;

use peer_fabric::{FabricDataPlane, SpaceId};

use super::mappers::{
    map_binding_scope, map_launched_process, map_open_action, map_open_target, map_target_kind,
    unmap_binding_match_kind, unmap_binding_scope, unmap_handle_resource_kind, unmap_http_scheme,
    unmap_launch_origin, unmap_open_action,
};
use super::{get_node_fs, get_node_service_bus, get_node_streaming, parse_id_hex, run_on_runtime};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::cleanup_killed_pids;
use crate::runtime_services::model::*;
use crate::runtime_services::open::{MatchTier, OpenDecision as CoreOpenDecision};
use crate::runtime_services::process::{
    CommittedOpenOutcome as ProcCommittedOpenOutcome, ProcessManager,
};
use crate::runtime_services::streaming::StreamingSessionRegistry;

pub async fn srv_set_contract_binding_by_host(
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    contract: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("srv set binding process", &e))?;
        let space = proc_ref.personal_space;
        let binding_scope = match scope {
            BindingScopeKind::Global => crate::runtime_services::bindings::BindingScope::Global,
            BindingScopeKind::Space => crate::runtime_services::bindings::BindingScope::Space,
        };
        pm.set_contract_binding_by_host(
            space,
            binding_scope,
            &contract,
            &target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
        .map_err(|e| ClientError::from_fs("srv set contract binding", &e))
    })
    .await
}

pub async fn proc_spawn_service_unit(
    node_id: u64,
    app_id: String,
    source_space_hex: Option<String>,
    unit_id: String,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let (_, launched) = pm
            .spawn_service_unit(source_space_hex.as_deref(), &app_id, &unit_id)
            .await
            .map_err(|e| ClientError::from_fs("spawn service unit", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| ClientError::from_fs("kill process", &e))?;
        cleanup_killed_pids(node_id, fabric.as_ref(), &streaming, &killed).await;
        Ok(killed)
    })
    .await
}

pub async fn proc_kill_by_pid(
    node_id: u64,
    caller_pid: u64,
    target_pid: u64,
) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_fs("kill process caller", &e))?;
        if !caller.has_kernel_contract(crate::runtime_services::manifest::KernelContract::Wm) {
            return Err(ClientError::new(
                crate::runtime_services::error::ClientErrorCode::PermissionDenied,
                "kernel.wm@1 is required to terminate another process",
            ));
        }
        let killed = pm
            .kill_process(target_pid)
            .map_err(|e| ClientError::from_fs("kill process", &e))?;
        cleanup_killed_pids(node_id, fabric.as_ref(), &streaming, &killed).await;
        Ok(killed)
    })
    .await
}

async fn sync_hot_permission_revocations(
    node_id: u64,
    fabric: &dyn FabricDataPlane,
    pm: &ProcessManager,
    streaming: &StreamingSessionRegistry,
    pids: &[u64],
) {
    if pids.is_empty() {
        return;
    }
    if let Ok(service_bus) = get_node_service_bus(node_id) {
        let mut dropped = service_bus.disconnect_revoked_for_pids(pids, pm);
        for &pid in pids {
            dropped.extend(service_bus.prune_for_pid(pid, pm));
        }
        crate::runtime_services::service_bus::release_bus_resources(fabric, dropped).await;
    }
    if let Ok(watches) = super::get_node_fs_watches(node_id) {
        for &pid in pids {
            watches.prune_for_pid(pid, pm);
        }
    }
    for &pid in pids {
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_fs_writes_for_pid(
                    fabric,
                    pid,
                    proc_ref.namespace.mount_revocation_epoch(),
                )
                .await;
        }
    }
}

pub async fn portal_list_space_picker_entries(
    node_id: u64,
    space_hex: String,
    subpath: String,
) -> Result<Vec<SpacePickerEntryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let target_space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        pm.list_space_picker_entries(target_space, &subpath)
            .await
            .map_err(|e| ClientError::from_fs("list space picker entries", &e))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API parameters match bridge portal picker call contract"
)]
pub async fn portal_grant_picked_space_handle(
    node_id: u64,
    pid: u64,
    space_hex: String,
    subpath: String,
    kind: HandleResourceKindInfo,
    writable: bool,
    persistent: bool,
    display_name_override: Option<String>,
) -> Result<PickedHandleOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let target_space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let parsed_kind = unmap_handle_resource_kind(kind);
        let outcome = pm
            .grant_picked_space_handle(
                pid,
                target_space,
                &subpath,
                parsed_kind,
                writable,
                persistent,
                display_name_override.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_fs("grant picked space handle", &e))?;
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &[pid]).await;
        Ok(outcome)
    })
    .await
}

pub async fn portal_grant_picked_space_save_file(
    node_id: u64,
    pid: u64,
    space_hex: String,
    dir_subpath: String,
    file_name: String,
) -> Result<PickedHandleOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let target_space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let outcome = pm
            .grant_picked_space_save_file(pid, target_space, &dir_subpath, &file_name)
            .await
            .map_err(|e| ClientError::from_fs("grant picked space save file", &e))?;
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &[pid]).await;
        Ok(outcome)
    })
    .await
}

pub async fn portal_register_external_mount(
    node_id: u64,
    pid: u64,
    handle_id: String,
    writable: bool,
    source_label: Option<String>,
) -> Result<Vec<FsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.register_external_mount(pid, &handle_id, writable, source_label.as_deref())
            .map_err(|e| ClientError::from_fs("register external mount", &e))
    })
    .await
}

pub async fn portal_unregister_external_mount(
    node_id: u64,
    pid: u64,
    handle_id: String,
) -> Result<Vec<FsMountInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.unregister_external_mount(pid, &handle_id)
            .map_err(|e| ClientError::from_fs("unregister external mount", &e))
    })
    .await
}

/// Trusted native-only portal grant binding a real OS path selected by a platform file dialog.
/// Intentionally excluded from `host_dispatch.rs` so WebView / remote RPC callers can NEVER
/// supply raw filesystem paths.
#[cfg(not(target_arch = "wasm32"))]
pub async fn portal_grant_picked_host_path(
    node_id: u64,
    pid: u64,
    os_path: std::path::PathBuf,
    kind: HandleResourceKindInfo,
    writable: bool,
    allow_create: bool,
) -> Result<PickedHandleOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let parsed_kind = unmap_handle_resource_kind(kind);
        let outcome = pm
            .grant_picked_host_path(pid, &os_path, parsed_kind, writable, allow_create)
            .await
            .map_err(|e| ClientError::from_fs("grant picked host path", &e))?;
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &[pid]).await;
        Ok(outcome)
    })
    .await
}

pub async fn permissions_query(
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
) -> Result<PermissionQueryInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.permissions_query(pid, &target)
            .await
            .map_err(|e| ClientError::from_fs("permissions query", &e))
    })
    .await
}

pub async fn permissions_prepare_request(
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
) -> Result<PermissionRequestOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.permissions_prepare_request(pid, &target)
            .await
            .map_err(|e| ClientError::from_fs("permissions prepare request", &e))
    })
    .await
}

pub async fn permissions_commit_approval(
    node_id: u64,
    pid: u64,
    approval_id: String,
    decision: PermissionDecisionKind,
    space_binding: Option<SpaceBindingInfo>,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_commit_approval(pid, &approval_id, decision, space_binding.as_ref())
            .await
            .map_err(|e| ClientError::from_fs("permissions commit approval", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &pids).await;
        Ok(outcome)
    })
    .await
}

pub async fn permissions_revoke_self(
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_revoke_self(pid, &target)
            .await
            .map_err(|e| ClientError::from_fs("permissions revoke self", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &pids).await;
        Ok(outcome)
    })
    .await
}

pub async fn permissions_list_for_actor(
    node_id: u64,
) -> Result<Vec<SubjectPermissionsInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.permissions_list_for_actor()
            .await
            .map_err(|e| ClientError::from_fs("permissions list for actor", &e))
    })
    .await
}

pub async fn permissions_list_for_actor_by_pid(
    node_id: u64,
    caller_pid: u64,
) -> Result<Vec<SubjectPermissionsInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.permissions_list_for_actor_by_pid(caller_pid)
            .await
            .map_err(|e| ClientError::from_fs("permissions list for actor", &e))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit permission mutation parameters match host confirmation protocol"
)]
pub async fn permissions_prepare_host_mutation(
    node_id: u64,
    caller_pid: u64,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
    space_binding: Option<SpaceBindingInfo>,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.permissions_prepare_host_mutation(
            caller_pid,
            &package_ref_key,
            &unit_id,
            &target,
            decision,
            space_binding.as_ref(),
        )
        .map_err(|e| ClientError::from_fs("permissions prepare host mutation", &e))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit permission mutation parameters match host confirmation protocol"
)]
pub async fn permissions_set_by_host_for_pid(
    node_id: u64,
    caller_pid: u64,
    approval_id: String,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
    space_binding: Option<SpaceBindingInfo>,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_set_by_host_for_pid(
                caller_pid,
                &approval_id,
                &package_ref_key,
                &unit_id,
                &target,
                decision,
                space_binding.as_ref(),
            )
            .await
            .map_err(|e| ClientError::from_fs("permissions set by host", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &pids).await;
        Ok(outcome)
    })
    .await
}

pub async fn permissions_set_by_host(
    node_id: u64,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
    space_binding: Option<SpaceBindingInfo>,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_set_by_host(
                &package_ref_key,
                &unit_id,
                &target,
                decision,
                space_binding.as_ref(),
            )
            .await
            .map_err(|e| ClientError::from_fs("permissions set by host", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, fabric.as_ref(), &pm, &streaming, &pids).await;
        Ok(outcome)
    })
    .await
}

pub async fn sys_resolve_open(
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: OpenActionKind,
    force_chooser: bool,
) -> Result<OpenResolutionInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let res = pm
            .resolve_open(caller_pid, &path, unmap_open_action(action), force_chooser)
            .await
            .map_err(|e| ClientError::from_fs("resolve open", &e))?;
        Ok(OpenResolutionInfo {
            path: res.path,
            file_name: res.file_name,
            mime: res.mime,
            extension: res.extension,
            action: map_open_action(res.action),
            writable: res.writable,
            decision: match res.decision {
                CoreOpenDecision::AutoLaunch(target) => {
                    OpenDecisionInfo::AutoLaunch(PackageTargetInfo {
                        app_id: target.app_id,
                        source_space_hex: target.source_space_hex,
                    })
                }
                CoreOpenDecision::Choose => OpenDecisionInfo::Choose,
                CoreOpenDecision::NoHandler => OpenDecisionInfo::NoHandler,
            },
            active_pref: res.active_pref.map(|pref| ActiveOpenPreferenceInfo {
                scope: map_binding_scope(pref.scope),
                target: PackageTargetInfo {
                    app_id: pref.target.app_id,
                    source_space_hex: pref.target.source_space_hex,
                },
            }),
            candidates: res
                .candidates
                .into_iter()
                .map(|c| OpenHandlerCandidateInfo {
                    app_id: c.app_id,
                    source_space_hex: c.source_space_hex,
                    name: c.name,
                    icon_data_url: c.icon_data_url,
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
    action: OpenActionKind,
    target_app_id: String,
    target_source_space_hex: Option<String>,
    save_binding: Option<SaveBindingSpec>,
) -> Result<CommittedOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let save_binding = save_binding.map(|spec| {
            (
                unmap_binding_scope(spec.scope),
                unmap_binding_match_kind(spec.match_kind),
            )
        });
        let committed = pm
            .commit_open(
                caller_pid,
                desktop_pid,
                &path,
                unmap_open_action(action),
                &target_app_id,
                target_source_space_hex.as_deref(),
                save_binding,
            )
            .await
            .map_err(|e| ClientError::from_fs("commit open", &e))?;
        let outcome = match committed.outcome {
            ProcCommittedOpenOutcome::ReusedExisting { pid } => {
                CommittedOpenOutcome::ReusedExisting { pid }
            }
            ProcCommittedOpenOutcome::SpawnedNew(launched) => {
                CommittedOpenOutcome::SpawnedNew(Box::new(map_launched_process(*launched)))
            }
        };
        Ok(CommittedOpenInfo {
            outcome,
            target: map_open_target(committed.target),
            instance_id: committed.instance_id,
            surface_id: committed.surface_id,
        })
    })
    .await
}

pub async fn proc_check_http_target(
    node_id: u64,
    pid: u64,
    scheme: HttpSchemeKind,
    host: String,
    port: NonZeroU16,
) -> Result<HttpHostPolicyDecision, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        pm.check_process_http_target(pid, unmap_http_scheme(scheme), &host, port)
            .await
            .map_err(|e| ClientError::from_fs("check http target", &e))
    })
    .await
}

pub async fn proc_spawn_workbench(
    node_id: u64,
    target: TargetKindInfo,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("node status", &e))?;
        if !status.is_unlocked() {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "node is locked",
            ));
        }
        let stale_gui_pids = pm
            .reset_gui_session()
            .map_err(|e| ClientError::from_fs("reset gui session", &e))?;
        if !stale_gui_pids.is_empty() {
            cleanup_killed_pids(node_id, fabric.as_ref(), &streaming, &stale_gui_pids).await;
        }
        let launched = pm
            .spawn_workbench(map_target_kind(target))
            .await
            .map_err(|e| ClientError::from_fs("spawn workbench", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_session_snapshot_json(
    node_id: u64,
    workbench_pid: u64,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let snap = pm
            .session_snapshot_for_pid(workbench_pid)
            .map_err(|e| ClientError::from_fs("session snapshot", &e))?;
        serde_json::to_string(&snap).map_err(|e| ClientError::internal(e.to_string()))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "host bridge entry maps directly to instance spawn parameters"
)]
pub async fn proc_spawn_instance(
    node_id: u64,
    workbench_pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
    launch_origin: LaunchOriginKind,
    source_surface: Option<String>,
    focus_grant: Option<String>,
    seat_epoch: Option<u64>,
) -> Result<LaunchedInstanceResultInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
        let origin = unmap_launch_origin(launch_origin);
        let (launched, ev) = pm
            .spawn_instance(
                workbench_pid,
                source_space_hex.as_deref(),
                &app_id,
                origin,
                source_surface,
                focus_grant,
                seat_epoch,
            )
            .await
            .map_err(|e| ClientError::from_fs("spawn instance", &e))?;
        let target_space_hex = source_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                launched
                    .as_ref()
                    .and_then(|l| l.source_space_hex.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        if let Some(raw) = target_space_hex
            && let Ok(space) = SpaceId::from_hex(raw)
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort hot-set promotion of source Space after instance spawn"
            )]
            let _ = fabric.touch_domain_hot(space.default_domain()).await;
        }
        let event_json =
            serde_json::to_string(&ev).map_err(|e| ClientError::internal(e.to_string()))?;
        Ok(LaunchedInstanceResultInfo {
            launched: launched.map(map_launched_process),
            event_json,
        })
    })
    .await
}

pub async fn proc_close_instance(
    node_id: u64,
    workbench_pid: u64,
    instance_id: String,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let closed = pm
            .close_instance_for_pid(
                workbench_pid,
                &instance_id,
                crate::runtime_services::instances::InstanceCloseReason::UserClosed,
            )
            .map_err(|e| ClientError::from_fs("close instance", &e))?;
        match closed {
            Some((killed, ev)) => {
                cleanup_killed_pids(node_id, fabric.as_ref(), &streaming, &killed).await;
                let json =
                    serde_json::to_string(&ev).map_err(|e| ClientError::internal(e.to_string()))?;
                Ok(Some(json))
            }
            None => Ok(None),
        }
    })
    .await
}

pub async fn proc_report_surface_crashed(
    node_id: u64,
    pid: u64,
) -> Result<Option<String>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let (killed, ev) = pm
            .report_surface_crashed(pid)
            .map_err(|e| ClientError::from_fs("report surface crashed", &e))?;
        cleanup_killed_pids(node_id, fabric.as_ref(), &streaming, &killed).await;
        match ev {
            Some(e) => Ok(Some(
                serde_json::to_string(&e).map_err(|err| ClientError::internal(err.to_string()))?,
            )),
            None => Ok(None),
        }
    })
    .await
}
