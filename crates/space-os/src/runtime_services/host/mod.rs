mod apps;
mod identity;
mod lifecycle;
mod mappers;
mod spaces;
mod vfs_ops;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};

use peer_fabric::{DeviceRef, FabricFacade};

use crate::runtime_services::accounts::AccountBinding;
use crate::runtime_services::driver::{NetworkReconcileHook, ShutdownHook};
use crate::runtime_services::error::ClientError;
use crate::runtime_services::model::NetworkPreferences;
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::service_bus::ServiceBusState;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime_services::shell::ShellRuntimeState;
use crate::runtime_services::space_meta::SpaceIconCache;
use crate::runtime_services::streaming::StreamingSessionRegistry;
use crate::runtime_services::vfs_watch::VfsWatchRegistry;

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
    reclaim_storage, recover_node_storage, set_storage_quota, storage_overview,
};

#[cfg(not(target_arch = "wasm32"))]
pub use apps::portal_grant_picked_host_path;
pub use apps::{
    permissions_commit_approval, permissions_list_for_actor, permissions_prepare_request,
    permissions_query, permissions_revoke_self, permissions_set_by_host,
    portal_grant_picked_space_handle, portal_grant_picked_space_save_file,
    portal_list_space_picker_entries, proc_check_http_target, proc_close_instance, proc_kill,
    proc_report_surface_crashed, proc_session_snapshot_json, proc_spawn_instance,
    proc_spawn_service_unit, proc_spawn_workbench, srv_set_contract_binding_by_host,
    sys_commit_open, sys_resolve_open,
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
pub use space_vfs::{VfsHandleMeta, parse_http_byte_range};
pub(in crate::runtime_services) use spaces::build_space_info;
pub use spaces::{
    cancel_pending_invitation, claim_invitation, clear_space_icon, create_space,
    get_self_avatar_bytes, list_pending_invitations, list_spaces, read_sys_asset, remove_space,
    set_space_icon,
};
pub use vfs_ops::{
    host_asset_get_meta, host_asset_read_range, vfs_abort_write, vfs_append_log, vfs_begin_write,
    vfs_close, vfs_commit_write, vfs_create_log, vfs_file_history, vfs_handle_meta,
    vfs_list_mounts, vfs_merge_write, vfs_mkdir, vfs_mutate_log, vfs_open, vfs_read, vfs_read_log,
    vfs_read_range, vfs_read_tips, vfs_read_version, vfs_readdir, vfs_remove, vfs_rename, vfs_stat,
    vfs_unwatch, vfs_watch, vfs_write, vfs_write_cas, vfs_write_chunk, vfs_write_with_policy,
};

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
    vfs_apps: Arc<ProcessManager>,
    service_bus: Arc<ServiceBusState>,
    streaming: Arc<StreamingSessionRegistry>,
    vfs_watches: Arc<VfsWatchRegistry>,
    #[cfg(not(target_arch = "wasm32"))]
    shell_state: Arc<ShellRuntimeState>,
    space_icon_cache: Arc<SpaceIconCache>,
    account_binding: Option<AccountBinding>,
    recorded_subject: Mutex<Option<DeviceRef>>,
    event_cursor: Arc<AtomicU64>,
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

pub(in crate::runtime_services) fn get_node_with_icon_cache(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<SpaceIconCache>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.space_icon_cache),
    ))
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
    let hooks: Vec<NetworkReconcileHook> = {
        let guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        guard
            .values()
            .filter_map(|entry| {
                let matches = entry
                    .account_binding
                    .as_ref()
                    .is_some_and(|b| b.root_key == root_key);
                if matches {
                    entry.reconcile_network.as_ref().map(Arc::clone)
                } else {
                    None
                }
            })
            .collect()
    };
    for hook in hooks {
        if hook(prefs.clone()).await.is_err() {
            // Live relay reconcile is best-effort (e.g. DirectOnly nodes ignore relay updates).
        }
    }
    Ok(())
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

pub(crate) fn get_node_vfs(
    node_id: u64,
) -> Result<(Arc<dyn FabricFacade>, Arc<ProcessManager>), ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok((Arc::clone(&entry.fabric), Arc::clone(&entry.vfs_apps)))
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
        Arc::clone(&entry.vfs_apps),
        Arc::clone(&entry.streaming),
    ))
}

pub(crate) fn get_node_vfs_watches(node_id: u64) -> Result<Arc<VfsWatchRegistry>, ClientError> {
    let guard = nodes_map()
        .lock()
        .map_err(|_| ClientError::internal("node registry poisoned"))?;
    let entry = guard
        .get(&node_id)
        .ok_or_else(|| ClientError::not_found(format!("unknown node_id {node_id}")))?;
    Ok(Arc::clone(&entry.vfs_watches))
}

type NodeEventParts = (
    Arc<dyn FabricFacade>,
    Arc<ProcessManager>,
    Arc<ServiceBusState>,
    Arc<VfsWatchRegistry>,
    Arc<AtomicU64>,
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
        Arc::clone(&entry.fabric),
        Arc::clone(&entry.vfs_apps),
        Arc::clone(&entry.service_bus),
        Arc::clone(&entry.vfs_watches),
        Arc::clone(&entry.event_cursor),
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
