mod apps;
mod blind;
mod fs_ops;
mod identity;
mod lifecycle;
mod mappers;
mod push;
mod spaces;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};

use peer_fabric::{AccessDomainId, DeviceRef, FabricFacade, ObjectId, SpaceId};

use crate::fs::SpaceFsBackend;
use crate::runtime_services::accounts::AccountBinding;
use crate::runtime_services::driver::{NetworkReconcileHook, PushRuntimePort, ShutdownHook};
use crate::runtime_services::error::ClientError;
use crate::runtime_services::fs_watch::FsWatchRegistry;
use crate::runtime_services::model::{
    NetworkPreferences, WatchBatch, build_blind_custodian_policy,
};
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::service_bus::ServiceBusState;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime_services::shell::ShellRuntimeState;
use crate::runtime_services::streaming::StreamingSessionRegistry;
use crate::runtime_services::sys_views::SysWatchTopic;

pub use crate::runtime_services::export::{
    SpaceExportEntry, SpaceExportEntryKind, SpaceExportManifest, export_space_content,
};
pub use crate::runtime_services::service_bus::{
    srv_call, srv_call_with_handles, srv_connect, srv_connect_target, srv_disconnect,
    srv_list_contract_providers, srv_list_instances, srv_ready, srv_report_provider_launch_error,
    srv_send_frame, srv_unready,
};
pub use crate::runtime_services::shell::{
    shell_exec, shell_pty_close, shell_pty_open, shell_pty_resize, shell_pty_transcript,
    shell_pty_write, shell_reset,
};
pub use crate::runtime_services::storage::{
    reclaim_storage, reclaim_storage_for_pid, recover_node_storage, set_storage_quota,
    set_storage_quota_for_pid, storage_overview,
};

#[cfg(not(target_arch = "wasm32"))]
pub use apps::portal_grant_picked_host_path;
pub use apps::{
    permissions_commit_approval, permissions_list_for_actor, permissions_list_for_actor_by_pid,
    permissions_prepare_host_mutation, permissions_prepare_request, permissions_query,
    permissions_revoke_self, permissions_set_by_host, permissions_set_by_host_for_pid,
    portal_grant_picked_space_handle, portal_grant_picked_space_save_file,
    portal_list_space_picker_entries, portal_register_external_mount,
    portal_unregister_external_mount, proc_check_http_target, proc_close_instance, proc_kill,
    proc_kill_by_pid, proc_report_surface_crashed, proc_session_snapshot_json, proc_spawn_instance,
    proc_spawn_service_unit, proc_spawn_workbench, srv_set_contract_binding_by_host,
    sys_commit_open, sys_resolve_open,
};
pub use blind::{
    DEDICATED_BLIND_NODES_LOCAL_KV_KEY, DEDICATED_BLIND_NODES_SPACE_DIR,
    DEDICATED_BLIND_NODES_SPACE_PATH, DedicatedBlindNodesDoc, MAX_DEDICATED_BLIND_NODES,
    blind_add_dedicated_node, blind_create_access_token, blind_custodian_status,
    blind_list_access_tokens, blind_list_dedicated_nodes, blind_remove_dedicated_node,
    blind_revoke_access_token, blind_update_access_token_quota, validate_blind_quota_mb,
    validate_blind_token_label, validate_dedicated_blind_uri,
};
pub(in crate::runtime_services) use blind::{
    build_blind_custodian_status_from_fabric, list_blind_access_token_summaries,
    summarize_dedicated_node_entries,
};
pub use fs_ops::{
    fs_abort_write, fs_append_log, fs_begin_write, fs_close, fs_commit_write, fs_create_log,
    fs_file_history, fs_handle_meta, fs_merge_write, fs_mkdir, fs_mutate_log, fs_open, fs_read,
    fs_read_log, fs_read_range, fs_read_tips, fs_read_version, fs_readdir, fs_remove, fs_rename,
    fs_stat, fs_unwatch, fs_watch, fs_write, fs_write_cas, fs_write_chunk, fs_write_with_policy,
    host_asset_get_meta, host_asset_read_range, host_space_fs_append_log, host_space_fs_create_log,
    host_space_fs_mkdir, host_space_fs_mutate_log, host_space_fs_read, host_space_fs_read_log,
    host_space_fs_readdir, host_space_fs_remove, host_space_fs_stat, host_space_fs_write,
};
pub use identity::{
    approve_pairing, create_node_identity, create_pairing_offer, create_recovery_assist_bundle,
    dismiss_pairing, enrollee_pairing_status, export_recovery_card, export_recovery_card_file,
    inspect_recovery_card, join_pairing, list_devices, list_pairings, recover_node_identity,
    reject_pairing, request_management_handover, reset_enrollee_pairing, retire_device,
};
pub(crate) use lifecycle::open_node_with_binding;
pub use lifecycle::{
    close_node, latest_cursor, list_domain_sync_progress, node_status, open_node, subscribe_events,
    trigger_sync, unlock_node,
};
pub use push::{
    MAX_MUTED_DOMAINS, PUSH_PREFERENCES_LOCAL_KV_KEY, PUSH_PREFERENCES_SPACE_DIR,
    PUSH_PREFERENCES_SPACE_PATH, ParsedPushAgentUri, PushPreferencesDoc,
    collect_push_preview_ring_entries, parse_push_agent_uri, push_agent_public_status,
    push_clear_custom_agent, push_get_client_status, push_issue_invite_uri, push_set_custom_agent,
    push_set_muted_domain, push_set_preferences, push_trigger_sync,
    push_update_device_subscription, validate_push_agent_rule_str, validate_push_vapid_subject,
};
pub use space_fs::{FsHandleMeta, parse_http_byte_range};
pub use spaces::{
    abort_create_space, begin_create_space, cancel_pending_invitation, claim_invitation,
    commit_create_space, list_pending_invitations, list_spaces, read_sys_asset, remove_space,
    touch_space_hot, touch_space_hot_for_pid,
};
pub(in crate::runtime_services) use spaces::{build_space_info, is_space_visible};

#[derive(Clone)]
pub(super) struct StagedSpaceEntry {
    pub domain: AccessDomainId,
    pub space: SpaceId,
    pub root_object: ObjectId,
    pub backend: Arc<SpaceFsBackend>,
}

#[derive(Default)]
pub(crate) struct StagedSpaceRegistry {
    entries: Mutex<BTreeMap<String, StagedSpaceEntry>>,
}

impl StagedSpaceRegistry {
    pub(super) fn insert(
        &self,
        staging_id: String,
        entry: StagedSpaceEntry,
    ) -> Result<(), ClientError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| ClientError::internal("staged space registry poisoned"))?;
        guard.insert(staging_id, entry);
        Ok(())
    }

    pub(super) fn get(&self, staging_id: &str) -> Result<Option<StagedSpaceEntry>, ClientError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| ClientError::internal("staged space registry poisoned"))?;
        Ok(guard.get(staging_id).cloned())
    }

    pub(super) fn remove(&self, staging_id: &str) -> Result<Option<StagedSpaceEntry>, ClientError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| ClientError::internal("staged space registry poisoned"))?;
        Ok(guard.remove(staging_id))
    }

    pub(in crate::runtime_services) fn contains_domain(&self, domain: AccessDomainId) -> bool {
        self.entries
            .lock()
            .map(|guard| guard.values().any(|e| e.domain == domain))
            .unwrap_or(false)
    }

    pub(super) fn drain_all(&self) -> Vec<StagedSpaceEntry> {
        self.entries
            .lock()
            .map(|mut guard| {
                let drained = guard.values().cloned().collect();
                guard.clear();
                drained
            })
            .unwrap_or_default()
    }
}

type BoundFabricPair = (AccountBinding, Arc<dyn FabricFacade>);
type NodeStreamingTuple = (
    Arc<dyn FabricFacade>,
    Arc<ProcessManager>,
    Arc<StreamingSessionRegistry>,
);

struct NodeEntry {
    fabric: Arc<dyn FabricFacade>,
    shutdown: Mutex<Option<ShutdownHook>>,
    reconcile_network: Option<NetworkReconcileHook>,
    push_runtime: Option<Arc<dyn PushRuntimePort>>,
    fs_apps: Arc<ProcessManager>,
    service_bus: Arc<ServiceBusState>,
    streaming: Arc<StreamingSessionRegistry>,
    fs_watches: Arc<FsWatchRegistry>,
    #[cfg(not(target_arch = "wasm32"))]
    shell_state: Arc<ShellRuntimeState>,
    staged_spaces: Arc<StagedSpaceRegistry>,
    account_binding: Option<AccountBinding>,
    recorded_subject: Mutex<Option<DeviceRef>>,
    event_cursor: Arc<AtomicU64>,
    watch_batches_tx: tokio::sync::broadcast::Sender<WatchBatch>,
    pairing_poll_gen: Arc<AtomicU64>,
    pairing_poll_cancel: Arc<tokio::sync::Notify>,
    close_tx: tokio::sync::watch::Sender<bool>,
}

const ENROLLEE_PAIRING_FAST_POLL_MS: u64 = 1_000;
const ENROLLEE_PAIRING_SLOW_POLL_MS: u64 = 3_000;
const ENROLLEE_PAIRING_FAST_ATTEMPTS: usize = 30;
// Bounded strictly below L3 `MAX_SEEN_POLL_NONCES` (256) over the 10-minute pairing offer TTL
// (30 * 1s + 190 * 3s = 600s = 220 polls).
const ENROLLEE_PAIRING_MAX_POLL_ATTEMPTS: usize = 220;

static NODES: OnceLock<Mutex<BTreeMap<u64, NodeEntry>>> = OnceLock::new();
static NEXT_NODE_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
static TOKIO_RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
fn tokio_rt() -> Result<&'static tokio::runtime::Runtime, ClientError> {
    match TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build space-os tokio runtime: {err}"))
    }) {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(ClientError::internal(msg.clone())),
    }
}

fn nodes_map() -> &'static Mutex<BTreeMap<u64, NodeEntry>> {
    NODES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn run_on_runtime<T: Send + 'static>(
    fut: impl Future<Output = Result<T, ClientError>> + Send + 'static,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + Send>> {
    Box::pin(async move {
        tokio_rt()?
            .spawn(fut)
            .await
            .map_err(|err| ClientError::internal(format!("runtime task join error: {err}")))?
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn run_on_runtime<'a, T: 'a>(
    fut: impl Future<Output = Result<T, ClientError>> + 'a,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ClientError>> + 'a>> {
    Box::pin(fut)
}

pub(in crate::runtime_services) fn get_node(
    node_id: u64,
) -> Result<Arc<dyn FabricFacade>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.fabric))
}

pub(in crate::runtime_services) fn get_node_push_runtime(
    node_id: u64,
) -> Result<Option<Arc<dyn PushRuntimePort>>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(entry.push_runtime.as_ref().map(Arc::clone))
}

pub(in crate::runtime_services) fn get_node_staged_spaces(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<StagedSpaceRegistry>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((Arc::clone(&entry.fabric), Arc::clone(&entry.staged_spaces)))
}

pub(crate) fn get_node_binding(node_id: u64) -> Result<Option<AccountBinding>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(entry.account_binding.clone())
}

pub(crate) fn get_node_fabric(node_id: u64) -> Result<Option<Arc<dyn FabricFacade>>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.get(&node_id).map(|entry| Arc::clone(&entry.fabric)))
}

pub(crate) fn find_open_node_for_binding(
    binding: &AccountBinding,
) -> Result<Option<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard.iter().find_map(|(id, entry)| {
        entry
            .account_binding
            .as_ref()
            .is_some_and(|b| b.root_key == binding.root_key && b.account_id == binding.account_id)
            .then_some(*id)
    }))
}

pub(crate) fn open_nodes_for_binding(binding: &AccountBinding) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| {
                    b.root_key == binding.root_key && b.account_id == binding.account_id
                })
                .then_some(*id)
        })
        .collect())
}

pub(crate) fn open_nodes_for_root(root_key: &str) -> Result<Vec<u64>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .account_binding
                .as_ref()
                .is_some_and(|b| b.root_key == root_key)
                .then_some(*id)
        })
        .collect())
}

pub(crate) async fn reconcile_network_for_root(
    root_key: &str,
    prefs: &NetworkPreferences,
) -> Result<(), ClientError> {
    let (hooks, fallback_fabrics, pms) = {
        let guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        let mut h: Vec<NetworkReconcileHook> = Vec::new();
        let mut f: Vec<Arc<dyn FabricFacade>> = Vec::new();
        let mut p: Vec<Arc<ProcessManager>> = Vec::new();
        for entry in guard.values() {
            let matches = entry
                .account_binding
                .as_ref()
                .is_some_and(|b| b.root_key == root_key);
            if matches {
                if let Some(hook) = entry.reconcile_network.as_ref() {
                    h.push(Arc::clone(hook));
                } else {
                    f.push(Arc::clone(&entry.fabric));
                }
                p.push(Arc::clone(&entry.fs_apps));
            }
        }
        (h, f, p)
    };
    for hook in hooks {
        if hook(prefs.clone()).await.is_err() {
            // Live relay reconcile is best-effort (e.g. DirectOnly nodes ignore relay updates).
        }
    }
    let custodian_policy = build_blind_custodian_policy(prefs);
    for fabric in fallback_fabrics {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort fallback custodian policy update when driver has no reconcile hook"
        )]
        let _ = fabric.apply_blind_custodian_policy(custodian_policy).await;
        if let Ok(mut routing) = fabric.blind_client_routing_policy().await {
            routing.dedicated_only = prefs.blind_dedicated_only;
            routing.auto_blind_file_max_mb = prefs.auto_blind_file_max_mb;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort fallback routing policy update when driver has no reconcile hook"
            )]
            let _ = fabric.apply_blind_client_routing_policy(routing).await;
        }
    }
    for pm in pms {
        pm.notify_sys_topic(SysWatchTopic::Node);
        pm.notify_sys_topic(SysWatchTopic::Spaces);
    }
    Ok(())
}

pub(crate) fn notify_node_sys_topic(node_id: u64, topic: SysWatchTopic) {
    let Ok(guard) = nodes_map().lock() else {
        return;
    };
    if let Some(entry) = guard.get(&node_id) {
        entry.fs_apps.notify_sys_topic(topic);
    }
}

pub(crate) fn notify_root_sys_topic(root_key: &str, topic: SysWatchTopic) {
    let Ok(guard) = nodes_map().lock() else {
        return;
    };
    for entry in guard.values() {
        if entry
            .account_binding
            .as_ref()
            .is_some_and(|b| b.root_key == root_key)
        {
            entry.fs_apps.notify_sys_topic(topic);
        }
    }
}

pub(crate) fn other_bound_fabrics(
    binding: &AccountBinding,
) -> Result<Vec<BoundFabricPair>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    Ok(guard
        .values()
        .filter_map(|entry| {
            entry
                .account_binding
                .as_ref()
                .filter(|b| b.root_key == binding.root_key && b.account_id != binding.account_id)
                .map(|b| (b.clone(), Arc::clone(&entry.fabric)))
        })
        .collect())
}

fn has_recorded_subject(node_id: u64, subject: DeviceRef) -> Result<bool, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let Some(entry) = guard.get(&node_id) else {
        return Ok(false);
    };
    let recorded = entry
        .recorded_subject
        .lock()
        .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
    Ok(*recorded == Some(subject))
}

pub(crate) fn mark_recorded_subject(node_id: u64, subject: DeviceRef) -> Result<(), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    if let Some(entry) = guard.get(&node_id) {
        let mut recorded = entry
            .recorded_subject
            .lock()
            .map_err(|_| ClientError::internal("recorded subject lock poisoned"))?;
        *recorded = Some(subject);
    }
    Ok(())
}

pub(crate) fn get_node_fs(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<ProcessManager>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((Arc::clone(&entry.fabric), Arc::clone(&entry.fs_apps)))
}

pub(crate) fn get_node_service_bus(node_id: u64) -> Result<Arc<ServiceBusState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.service_bus))
}

pub(crate) fn get_node_streaming(node_id: u64) -> Result<NodeStreamingTuple, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.fs_apps),
        Arc::clone(&entry.streaming),
    ))
}

pub(crate) fn get_node_fs_watches(node_id: u64) -> Result<Arc<FsWatchRegistry>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.fs_watches))
}

type NodeEventParts = (
    Arc<ProcessManager>,
    Arc<FsWatchRegistry>,
    Arc<AtomicU64>,
    tokio::sync::broadcast::Receiver<WatchBatch>,
    tokio::sync::watch::Receiver<bool>,
);

fn get_node_event_parts(node_id: u64) -> Result<NodeEventParts, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fs_apps),
        Arc::clone(&entry.fs_watches),
        Arc::clone(&entry.event_cursor),
        entry.watch_batches_tx.subscribe(),
        entry.close_tx.subscribe(),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn get_node_shell_state(node_id: u64) -> Result<Arc<ShellRuntimeState>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.shell_state))
}

fn rand_32() -> Result<[u8; 32], ClientError> {
    let mut out = [0_u8; 32];
    getrandom::fill(&mut out).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(out)
}

fn parse_id_hex<T, E>(
    raw: &str,
    label: &str,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> Result<T, ClientError> {
    parse(raw)
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}
