use serde::Serialize;
use space_vfs::VfsPath;

use super::helpers::map_vfs_error;
use super::service_bus::ServiceBusState;
use super::state::get_node_vfs;
use crate::error::{ClientError, ClientErrorCode};

pub(super) const MAX_REALTIME_DELTA_BYTES: usize = 1024 * 1024;
pub(super) const MAX_REALTIME_PRESENCE_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RealtimeSubscribeResult {
    pub(super) path: String,
    pub(super) domain_hex: String,
    pub(super) resource_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RealtimeUnsubscribeResult {
    pub(super) unsubscribed: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RealtimeBroadcastResult {
    pub(super) sent_peers: u64,
}

pub(super) async fn subscribe(
    node_id: u64,
    pid: u64,
    service_bus: &ServiceBusState,
    connection_id: &str,
    path: String,
) -> Result<RealtimeSubscribeResult, ClientError> {
    let (_, _, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_realtime(pid)
        .map_err(|e| map_vfs_error("realtime subscribe", e))?;
    let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("realtime path", e))?;
    let binding = proc_ref
        .resolve_realtime_binding(&vfs_path, false)
        .await
        .map_err(|e| map_vfs_error("resolve realtime resource", e))?;
    let target = binding.target;

    let normalized = vfs_path.as_str().to_owned();
    service_bus.subscribe_realtime(connection_id, pid, normalized.clone(), binding, &pm)?;
    Ok(RealtimeSubscribeResult {
        path: normalized,
        domain_hex: hex::encode(target.domain.as_bytes()),
        resource_hex: hex::encode(target.resource.as_bytes()),
    })
}

pub(super) async fn unsubscribe(
    node_id: u64,
    pid: u64,
    service_bus: &ServiceBusState,
    connection_id: &str,
    path: Option<String>,
) -> Result<RealtimeUnsubscribeResult, ClientError> {
    let (_, _, pm) = get_node_vfs(node_id)?;
    let _proc_ref = pm
        .ensure_realtime(pid)
        .map_err(|e| map_vfs_error("realtime unsubscribe", e))?;
    let norm_path = match path {
        Some(raw) => Some(
            VfsPath::parse(&raw)
                .map_err(|e| map_vfs_error("realtime path", e))?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };
    let unsubscribed = service_bus.unsubscribe_realtime(connection_id, norm_path.as_deref())?;
    Ok(RealtimeUnsubscribeResult { unsubscribed })
}

pub(super) async fn send_delta(
    node_id: u64,
    pid: u64,
    path: String,
    update: Vec<u8>,
) -> Result<RealtimeBroadcastResult, ClientError> {
    if update.is_empty() {
        return Err(ClientError::invalid_input(
            "realtime delta binary payload must not be empty",
        ));
    }
    if update.len() > MAX_REALTIME_DELTA_BYTES {
        return Err(ClientError::new(
            ClientErrorCode::InvalidInput,
            "realtime delta exceeds maximum allowed size",
        ));
    }
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_realtime(pid)
        .map_err(|e| map_vfs_error("realtime sendDelta", e))?;
    let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("realtime path", e))?;
    let target = proc_ref
        .resolve_realtime_resource(&vfs_path, true)
        .await
        .map_err(|e| map_vfs_error("resolve writable realtime resource", e))?;
    let sent_peers = handle
        .broadcast_crdt_delta(target, update)
        .await
        .map_err(|e| ClientError::from_runtime("broadcast realtime delta", &e))?;
    Ok(RealtimeBroadcastResult {
        sent_peers: sent_peers as u64,
    })
}

pub(super) async fn send_presence(
    node_id: u64,
    pid: u64,
    path: String,
    cursor: u64,
    selection_end: u64,
    status: String,
) -> Result<RealtimeBroadcastResult, ClientError> {
    if status.len() > MAX_REALTIME_PRESENCE_BYTES {
        return Err(ClientError::new(
            ClientErrorCode::InvalidInput,
            "realtime presence payload exceeds maximum allowed size",
        ));
    }
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_realtime(pid)
        .map_err(|e| map_vfs_error("realtime sendPresence", e))?;
    let vfs_path = VfsPath::parse(&path).map_err(|e| map_vfs_error("realtime path", e))?;
    let target = proc_ref
        .resolve_realtime_resource(&vfs_path, false)
        .await
        .map_err(|e| map_vfs_error("resolve realtime resource", e))?;
    let sent_peers = handle
        .broadcast_crdt_presence(target, cursor, selection_end, status)
        .await
        .map_err(|e| ClientError::from_runtime("broadcast realtime presence", &e))?;
    Ok(RealtimeBroadcastResult {
        sent_peers: sent_peers as u64,
    })
}
