use peer_runtime::{BlindDeliveryMode, BlindPublishResult};
use protocol_types::UserId;
use protocol_types::blind_mailbox::BlindNamespaceV1;

use super::helpers::{map_vfs_error, parse_hex_32};
use super::state::get_node_vfs;
use crate::error::ClientError;

pub(super) async fn send(
    node_id: u64,
    pid: u64,
    recipient_user_hexes: Vec<String>,
    channel: String,
    payload: Vec<u8>,
) -> Result<u64, ClientError> {
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_member_channel(pid)
        .map_err(|e| map_vfs_error("member channel", e))?;
    let parent_domain = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("member channel space", e))?
        .default_domain();
    let app_id = proc_ref.app_id.clone();

    let mut recipients = Vec::with_capacity(recipient_user_hexes.len());
    for raw in recipient_user_hexes {
        let bytes = parse_hex_32(&raw, "recipient user")?;
        recipients.push(UserId::from_bytes(bytes));
    }

    let sent = handle
        .send_member_channel_message(parent_domain, recipients, app_id, channel, payload)
        .await
        .map_err(|e| ClientError::from_runtime("send member channel message", &e))?;
    Ok(sent as u64)
}

pub(super) async fn publish(
    node_id: u64,
    pid: u64,
    recipient_user_hexes: Vec<String>,
    topic: String,
    mode: Option<String>,
    payload: Vec<u8>,
) -> Result<BlindPublishResult, ClientError> {
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_member_channel(pid)
        .map_err(|e| map_vfs_error("member channel", e))?;
    let parent_domain = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("member channel space", e))?
        .default_domain();
    let namespace = BlindNamespaceV1::App(proc_ref.app_id.clone());

    let delivery_mode = match mode.as_deref() {
        None | Some("ephemeral") => BlindDeliveryMode::Ephemeral,
        Some("reliable") => BlindDeliveryMode::Reliable,
        Some(other) => {
            return Err(ClientError::invalid_input(format!(
                "unsupported delivery mode '{other}'"
            )));
        }
    };

    let mut recipients = Vec::with_capacity(recipient_user_hexes.len());
    for raw in recipient_user_hexes {
        let bytes = parse_hex_32(&raw, "recipient user")?;
        recipients.push(UserId::from_bytes(bytes));
    }

    handle
        .publish_blind_message(
            parent_domain,
            recipients,
            namespace,
            topic,
            payload,
            delivery_mode,
        )
        .await
        .map_err(|e| ClientError::from_runtime("publish blind message", &e))
}
