use serde::Serialize;
use serde_json::Value;
use space_apps::{CAP_EVENT_BUS, UnitActivation, UnitKind, UnitTriggerMatch, validate_event_topic};

use super::helpers::{map_vfs_error, now_epoch_ms};
use super::service_bus::{ServiceBusState, ServiceConnectionRecord};
use super::state::get_node_vfs;
use crate::error::{ClientError, ClientErrorCode};
use crate::model::ServiceEvent;

pub(super) const MAX_EVENT_BUS_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EventBusTopicsResult {
    pub(super) topics: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TriggeredUnitOutcome {
    pub(super) app_id: String,
    pub(super) source_space_hex: Option<String>,
    pub(super) unit_id: String,
    pub(super) activated: bool,
    pub(super) pid: Option<u64>,
    pub(super) spawned: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EventBusPublishResult {
    pub(super) topic: String,
    pub(super) delivered_connections: usize,
    pub(super) triggered_units: Vec<TriggeredUnitOutcome>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EventBusListTriggersResult {
    pub(super) triggers: Vec<UnitTriggerMatch>,
}

pub(super) async fn subscribe(
    node_id: u64,
    pid: u64,
    service_bus: &ServiceBusState,
    connection_id: &str,
    topics: Vec<String>,
) -> Result<EventBusTopicsResult, ClientError> {
    let (_, _, pm) = get_node_vfs(node_id)?;
    let _proc_ref = pm
        .ensure_event_bus(pid)
        .map_err(|e| map_vfs_error("event-bus subscribe", e))?;
    if topics.is_empty() {
        return Err(ClientError::invalid_input("at least one topic is required"));
    }
    let mut normalized = Vec::with_capacity(topics.len());
    for raw in topics {
        let trimmed = raw.trim().to_owned();
        validate_event_topic(&trimmed, true).map_err(|e| map_vfs_error("event-bus topic", e))?;
        normalized.push(trimmed);
    }
    let active = service_bus.subscribe_event_bus(connection_id, &normalized)?;
    Ok(EventBusTopicsResult { topics: active })
}

pub(super) async fn unsubscribe(
    node_id: u64,
    pid: u64,
    service_bus: &ServiceBusState,
    connection_id: &str,
    topics: Option<Vec<String>>,
) -> Result<EventBusTopicsResult, ClientError> {
    let (_, _, pm) = get_node_vfs(node_id)?;
    let _proc_ref = pm
        .ensure_event_bus(pid)
        .map_err(|e| map_vfs_error("event-bus unsubscribe", e))?;
    let active = service_bus.unsubscribe_event_bus(connection_id, topics.as_deref())?;
    Ok(EventBusTopicsResult { topics: active })
}

pub(super) struct EventBusPublishInput {
    pub(super) topic: String,
    pub(super) payload_json: Option<String>,
    pub(super) binary_payload: Option<Vec<u8>>,
    pub(super) deliver_to_self: bool,
}

pub(super) async fn publish(
    node_id: u64,
    service_bus: &ServiceBusState,
    record: &ServiceConnectionRecord,
    input: EventBusPublishInput,
) -> Result<EventBusPublishResult, ClientError> {
    let EventBusPublishInput {
        topic,
        payload_json,
        binary_payload,
        deliver_to_self,
    } = input;
    let trimmed_topic = topic.trim().to_owned();
    validate_event_topic(&trimmed_topic, false).map_err(|e| map_vfs_error("event-bus topic", e))?;
    if trimmed_topic.starts_with("sys.") {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "topics starting with 'sys.' are reserved for kernel events",
        ));
    }
    if let Some(ref bin) = binary_payload
        && bin.len() > MAX_EVENT_BUS_PAYLOAD_BYTES
    {
        return Err(ClientError::invalid_input(
            "event-bus binary payload exceeds 256 KiB limit",
        ));
    }
    let parsed_payload = match payload_json {
        Some(raw) if !raw.trim().is_empty() => {
            if raw.len() > MAX_EVENT_BUS_PAYLOAD_BYTES {
                return Err(ClientError::invalid_input(
                    "event-bus JSON payload exceeds 256 KiB limit",
                ));
            }
            serde_json::from_str::<Value>(&raw).map_err(|e| {
                ClientError::invalid_input(format!("invalid event-bus payloadJson: {e}"))
            })?
        }
        _ => Value::Null,
    };

    let (_, _, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_event_bus(record.pid)
        .map_err(|e| map_vfs_error("event-bus publish", e))?;

    let event_json = serde_json::json!({
        "topic": trimmed_topic,
        "senderAppId": proc_ref.app_id,
        "senderPid": proc_ref.pid,
        "spaceHex": hex::encode(record.space.as_bytes()),
        "publishedAtMs": now_epoch_ms(),
        "payload": parsed_payload,
    })
    .to_string();

    let exclude = (!deliver_to_self).then_some(record.connection_id.as_str());
    let targets =
        service_bus.matching_event_bus_targets(record.space, &trimmed_topic, exclude, &pm);
    let delivered_connections = targets.len();
    for target in targets {
        service_bus.emit_local_event(ServiceEvent {
            pid: target.pid,
            connection_id: target.connection_id,
            service_id: CAP_EVENT_BUS.to_owned(),
            event_json: event_json.clone(),
            binary_payload: binary_payload.clone(),
        });
    }

    let matches = pm
        .resolve_matching_topic_triggers(record.space, &trimmed_topic)
        .await
        .map_err(|e| map_vfs_error("resolve event-bus unit triggers", e))?;

    let mut triggered_units = Vec::with_capacity(matches.len());
    for m in matches {
        if !matches!(m.unit_kind, UnitKind::Service | UnitKind::Oneshot)
            || m.activation != UnitActivation::OnDemand
        {
            continue;
        }
        match pm
            .ensure_service_unit_running(
                record.space,
                m.source_space_hex.as_deref(),
                &m.app_id,
                &m.unit_id,
            )
            .await
        {
            Ok((unit_pid, spawned)) => {
                triggered_units.push(TriggeredUnitOutcome {
                    app_id: m.app_id,
                    source_space_hex: m.source_space_hex,
                    unit_id: m.unit_id,
                    activated: true,
                    pid: Some(unit_pid),
                    spawned,
                });
            }
            Err(_) => {
                triggered_units.push(TriggeredUnitOutcome {
                    app_id: m.app_id,
                    source_space_hex: m.source_space_hex,
                    unit_id: m.unit_id,
                    activated: false,
                    pid: None,
                    spawned: false,
                });
            }
        }
    }

    Ok(EventBusPublishResult {
        topic: trimmed_topic,
        delivered_connections,
        triggered_units,
    })
}

pub(super) async fn list_triggers(
    node_id: u64,
    pid: u64,
    topic: Option<String>,
) -> Result<EventBusListTriggersResult, ClientError> {
    let (_, _, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_event_bus(pid)
        .map_err(|e| map_vfs_error("event-bus listTriggers", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("event-bus space", e))?;
    let triggers = match topic.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => pm
            .resolve_matching_topic_triggers(space, t)
            .await
            .map_err(|e| map_vfs_error("event-bus resolve triggers", e))?,
        None => pm
            .list_space_unit_triggers(space)
            .await
            .map_err(|e| map_vfs_error("event-bus list triggers", e))?,
    };
    Ok(EventBusListTriggersResult { triggers })
}
