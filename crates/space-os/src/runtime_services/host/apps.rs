use std::num::NonZeroU16;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, FabricFacade, SpaceId};

#[cfg(not(target_arch = "wasm32"))]
use super::get_node_shell_state;
use super::mappers::{
    map_binding_scope, map_launched_process, map_open_action, map_open_target, map_package_summary,
    map_target_kind, unmap_binding_match_kind, unmap_binding_scope, unmap_handle_resource_kind,
    unmap_http_scheme, unmap_launch_origin, unmap_open_action,
};
use super::spaces::list_spaces;
use super::{
    get_node, get_node_service_bus, get_node_streaming, get_node_vfs, parse_id_hex, run_on_runtime,
};
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::bindings::BindingMatchKind;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::manifest::{GrantedCapability, KernelContract};
use crate::runtime_services::model::*;
use crate::runtime_services::open::{MatchTier, OpenDecision as CoreOpenDecision};
use crate::runtime_services::process::{
    CommittedOpenOutcome as ProcCommittedOpenOutcome, ProcessManager,
};
use crate::runtime_services::streaming::{
    STREAMING_CHUNK_BYTES_HINT, STREAMING_MAX_CHUNK_BYTES, STREAMING_SESSION_IDLE_TIMEOUT_MS,
    SaveAsWriteSession, StreamingSessionRegistry,
};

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
        let (fabric, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv set binding process", &e))?;
        let actor = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("srv set binding actor", &e))?;
        let space = proc_ref.space.unwrap_or_else(|| SpaceId::personal(actor));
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
        .map_err(|e| ClientError::from_vfs("srv set contract binding", &e))
    })
    .await
}

pub async fn proc_spawn_service_unit(
    node_id: u64,
    app_id: String,
    source_space_hex: Option<String>,
    unit_id: String,
    target_space_hex: Option<String>,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = match target_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(parse_id_hex(hex_str, "target_space", SpaceId::from_hex)?),
            None => None,
        };
        let (_, launched) = pm
            .spawn_service_unit(target_space, source_space_hex.as_deref(), &app_id, &unit_id)
            .await
            .map_err(|e| ClientError::from_vfs("spawn service unit", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let killed = pm
            .kill_process(pid)
            .map_err(|e| ClientError::from_vfs("kill process", &e))?;
        #[cfg(not(target_arch = "wasm32"))]
        if !killed.is_empty()
            && let Ok(shell_state) = get_node_shell_state(node_id)
        {
            shell_state.remove_pids(&killed).await;
        }
        if !killed.is_empty() {
            if let Ok(service_bus) = get_node_service_bus(node_id) {
                service_bus.remove_pids_with_pm(&killed, &pm);
            }
            streaming.abort_for_pids(&fabric, &killed).await;
        }
        Ok(killed)
    })
    .await
}

async fn sync_hot_permission_revocations(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    streaming: &StreamingSessionRegistry,
    pids: &[u64],
) {
    if pids.is_empty() {
        return;
    }
    if let Ok(service_bus) = get_node_service_bus(node_id) {
        service_bus.disconnect_revoked_for_pids(pids, pm);
        for &pid in pids {
            service_bus.prune_for_pid(pid, pm);
        }
    }
    for &pid in pids {
        if let Ok(proc_ref) = pm.process(pid) {
            streaming
                .abort_stale_vfs_writes_for_pid(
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
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        pm.list_space_picker_entries(target_space, &subpath)
            .await
            .map_err(|e| ClientError::from_vfs("list space picker entries", &e))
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
            .map_err(|e| ClientError::from_vfs("grant picked space handle", &e))?;
        sync_hot_permission_revocations(node_id, &fabric, &pm, &streaming, &[pid]).await;
        Ok(outcome)
    })
    .await
}

pub async fn portal_grant_picked_host_file(
    node_id: u64,
    pid: u64,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<PickedHandleOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.grant_picked_host_file(pid, &file_name, bytes)
            .await
            .map_err(|e| ClientError::from_vfs("grant picked host file", &e))
    })
    .await
}

pub async fn permissions_query(
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
) -> Result<PermissionQueryInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.permissions_query(pid, &target)
            .await
            .map_err(|e| ClientError::from_vfs("permissions query", &e))
    })
    .await
}

pub async fn permissions_prepare_request(
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
) -> Result<PermissionRequestOutcomeInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.permissions_prepare_request(pid, &target)
            .await
            .map_err(|e| ClientError::from_vfs("permissions prepare request", &e))
    })
    .await
}

pub async fn permissions_commit_approval(
    node_id: u64,
    pid: u64,
    approval_id: String,
    decision: PermissionDecisionKind,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_commit_approval(pid, &approval_id, decision)
            .await
            .map_err(|e| ClientError::from_vfs("permissions commit approval", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, &fabric, &pm, &streaming, &pids).await;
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
            .map_err(|e| ClientError::from_vfs("permissions revoke self", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, &fabric, &pm, &streaming, &pids).await;
        Ok(outcome)
    })
    .await
}

pub async fn permissions_list_for_actor(
    node_id: u64,
) -> Result<Vec<SubjectPermissionsInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        pm.permissions_list_for_actor()
            .await
            .map_err(|e| ClientError::from_vfs("permissions list for actor", &e))
    })
    .await
}

pub async fn permissions_set_by_host(
    node_id: u64,
    context_domain_hex: String,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
) -> Result<PermissionCommitInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let outcome = pm
            .permissions_set_by_host(
                &context_domain_hex,
                &package_ref_key,
                &unit_id,
                &target,
                decision,
            )
            .await
            .map_err(|e| ClientError::from_vfs("permissions set by host", &e))?;
        let pids: Vec<u64> = outcome.updates.iter().map(|u| u.pid).collect();
        sync_hot_permission_revocations(node_id, &fabric, &pm, &streaming, &pids).await;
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
        let (_, pm) = get_node_vfs(node_id)?;
        let res = pm
            .resolve_open(caller_pid, &path, unmap_open_action(action), force_chooser)
            .await
            .map_err(|e| ClientError::from_vfs("resolve open", &e))?;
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
        let (_, pm) = get_node_vfs(node_id)?;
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
            .map_err(|e| ClientError::from_vfs("commit open", &e))?;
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
    target_space_hex: Option<String>,
) -> Result<OpenTargetInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target = pm
            .commit_save_as(
                caller_pid,
                &dir_subpath,
                &file_name,
                &data,
                target_space_hex.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_vfs("save as", &e))?;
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
    target_space_hex: Option<String>,
) -> Result<SaveAsStreamSessionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        streaming.ensure_pid_quota(caller_pid)?;
        let target = pm
            .begin_save_as_stream(
                caller_pid,
                &dir_subpath,
                &file_name,
                target_space_hex.as_deref(),
            )
            .await
            .map_err(|e| ClientError::from_vfs("begin save as", &e))?;
        let session_id = streaming.mint_id(&fabric, "saveas");
        let rollback_sid = target.stream.session_id();
        if let Err(err) = streaming.insert_save_as(
            session_id.clone(),
            node_id,
            caller_pid,
            SaveAsWriteSession {
                expected_total_size: total_size,
                received_bytes: 0,
                last_activity_ms: now_ms,
                target,
            },
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rollback save_as streaming blob write on session insert failure"
            )]
            let _ = fabric.abort_blob_write(rollback_sid).await;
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
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_vfs("save as chunk pid", &e))?;
        if !caller.has_capability(&GrantedCapability::kernel_srv(KernelContract::PortalSaveAs)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "permission denied: kernel.portal.save_as@1 required",
            ));
        }
        let entry = streaming.get_save_as(node_id, caller_pid, &session_id)?;
        let mut guard = entry.lock().await;
        let session = guard.as_mut().ok_or_else(|| {
            ClientError::not_found(format!("unknown save_as session '{session_id}'"))
        })?;
        if offset != session.received_bytes {
            return Err(ClientError::invalid_input(format!(
                "offset mismatch: expected {}, got {offset}",
                session.received_bytes
            )));
        }
        let Some(next_total) = session.received_bytes.checked_add(data.len() as u64) else {
            return Err(ClientError::invalid_input("save_as write offset overflow"));
        };
        if session
            .expected_total_size
            .is_some_and(|exp| next_total > exp)
        {
            return Err(ClientError::invalid_input(
                "chunk exceeds declared total_size",
            ));
        }
        session
            .target
            .space_backend
            .feed_streaming_write_chunk(&session.target.stream, &data)
            .await
            .map_err(|e| ClientError::from_vfs("save as chunk", &e))?;
        session.target.capture_header_bytes(&data);
        session.received_bytes = next_total;
        session.last_activity_ms = now_ms;
        Ok(VfsWriteChunkAckInfo {
            session_id,
            received_bytes: session.received_bytes,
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
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let now_ms = now_epoch_ms();
        streaming
            .sweep_expired(&fabric, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        let entry = streaming.get_save_as(node_id, caller_pid, &session_id)?;
        let session = {
            let mut guard = entry.lock().await;
            let session_ref = guard.as_ref().ok_or_else(|| {
                ClientError::not_found(format!("unknown save_as session '{session_id}'"))
            })?;
            if let Some(exp) = session_ref.expected_total_size
                && session_ref.received_bytes != exp
            {
                return Err(ClientError::invalid_input(format!(
                    "expected {exp} bytes, received {}",
                    session_ref.received_bytes
                )));
            }
            let taken = guard.take().ok_or_else(|| {
                ClientError::not_found(format!("unknown save_as session '{session_id}'"))
            })?;
            streaming.remove_save_as_entry(&session_id);
            taken
        };
        let target = pm
            .commit_save_as_stream(caller_pid, session.target)
            .await
            .map_err(|e| ClientError::from_vfs("commit save as stream", &e))?;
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
        let (_, _, streaming) = get_node_streaming(node_id)?;
        let entry = streaming.take_save_as(node_id, caller_pid, &session_id)?;
        let Some(session) = entry.lock().await.take() else {
            return Ok(());
        };
        session
            .target
            .abort()
            .await
            .map_err(|e| ClientError::from_vfs("abort save as", &e))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeKind,
    contract: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        pm.set_privileged_contract_binding(
            space,
            unmap_binding_scope(scope),
            &contract,
            &target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
        .map_err(|e| ClientError::from_vfs("set privileged contract binding", &e))
    })
    .await
}

pub async fn bindings_clear_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeKind,
    contract: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        if !crate::runtime_services::bindings::is_local_only_binding(
            BindingMatchKind::Contract,
            &contract,
        ) {
            return Err(ClientError::invalid_input(
                "contract is not a privileged local-only surface contract",
            ));
        }
        pm.clear_binding(
            space,
            unmap_binding_scope(scope),
            BindingMatchKind::Contract,
            &contract,
        )
        .await
        .map_err(|e| ClientError::from_vfs("clear privileged contract binding", &e))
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
        let (_, pm) = get_node_vfs(node_id)?;
        pm.check_process_http_target(pid, unmap_http_scheme(scheme), &host, port)
            .await
            .map_err(|e| ClientError::from_vfs("check http target", &e))
    })
    .await
}

pub async fn merge_app_data_conflicts(
    node_id: u64,
    domain_hex: String,
    domain_local_key: String,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let domain = parse_id_hex(&domain_hex, "domain", AccessDomainId::from_hex)?;
        let merged = crate::vfs::merge_app_data_conflicts(&fabric, domain, &domain_local_key)
            .await
            .map_err(|e| ClientError::from_vfs("merge app data conflicts", &e))?;
        Ok(merged.merged_entries as u64)
    })
    .await
}

pub async fn proc_spawn_workbench(
    node_id: u64,
    target: TargetKindInfo,
) -> Result<LaunchedProcessInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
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
        let launched = pm
            .spawn_workbench(map_target_kind(target))
            .await
            .map_err(|e| ClientError::from_vfs("spawn workbench", &e))?;
        Ok(map_launched_process(launched))
    })
    .await
}

pub async fn proc_session_snapshot_json(
    node_id: u64,
    workbench_pid: u64,
) -> Result<String, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let snap = pm
            .session_snapshot_for_pid(workbench_pid)
            .map_err(|e| ClientError::from_vfs("session snapshot", &e))?;
        serde_json::to_string(&snap).map_err(|e| ClientError::internal(e.to_string()))
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "host bridge entry maps directly to FRB multi-domain spawn parameters"
)]
pub async fn proc_spawn_instance_in_domain(
    node_id: u64,
    workbench_pid: u64,
    target_space_hex: Option<String>,
    source_space_hex: Option<String>,
    app_id: String,
    launch_origin: LaunchOriginKind,
    source_surface: Option<String>,
    focus_grant: Option<String>,
    seat_epoch: Option<u64>,
) -> Result<LaunchedInstanceResultInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = match target_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(parse_id_hex(hex_str, "target_space", SpaceId::from_hex)?),
            None => None,
        };
        let origin = unmap_launch_origin(launch_origin);
        let (launched, ev) = pm
            .spawn_instance_in_domain(
                workbench_pid,
                target_space,
                source_space_hex.as_deref(),
                &app_id,
                origin,
                source_surface,
                focus_grant,
                seat_epoch,
            )
            .await
            .map_err(|e| ClientError::from_vfs("spawn instance", &e))?;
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
        let (_, pm) = get_node_vfs(node_id)?;
        let closed = pm
            .close_instance_for_pid(
                workbench_pid,
                &instance_id,
                crate::runtime_services::instances::InstanceCloseReason::UserClosed,
            )
            .map_err(|e| ClientError::from_vfs("close instance", &e))?;
        match closed {
            Some((_, ev)) => {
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
        let (_, pm) = get_node_vfs(node_id)?;
        let ev = pm
            .report_surface_crashed(pid)
            .map_err(|e| ClientError::from_vfs("report surface crashed", &e))?;
        match ev {
            Some(e) => Ok(Some(
                serde_json::to_string(&e).map_err(|err| ClientError::internal(err.to_string()))?,
            )),
            None => Ok(None),
        }
    })
    .await
}

pub async fn proc_list_spaces_for_pid(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let _ = pm
            .ensure_spaces_read(pid)
            .map_err(|e| ClientError::from_vfs("spaces.list", &e))?;
        list_spaces(node_id).await
    })
    .await
}

pub async fn proc_list_installed_in_domain(
    node_id: u64,
    pid: u64,
    target_space_hex: Option<String>,
) -> Result<Vec<PackageSummaryInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let target_space = match target_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => Some(parse_id_hex(hex_str, "target_space", SpaceId::from_hex)?),
            None => None,
        };
        let list = pm
            .list_installed_packages_in_domain_for_pid(pid, target_space)
            .await
            .map_err(|e| ClientError::from_vfs("list installed in domain", &e))?;
        Ok(list.into_iter().map(map_package_summary).collect())
    })
    .await
}
