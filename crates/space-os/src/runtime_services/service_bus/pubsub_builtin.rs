use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, EphemeralChannel, EphemeralMessage, EphemeralPayload, EphemeralPublishRequest,
    EphemeralTarget, FabricDataPlane, ObjectId, TopicScope,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use space_fs::FsPath;

use super::wire::ServiceConnectionRecord;
use super::{EphemeralSubscription, MAX_SUBS_PER_CONN, ServiceBusState, ServiceConnectionState};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::{NonEmptyStr, decode_params, ok_typed};
use crate::runtime_services::model::ServiceCallResponse;
use crate::runtime_services::process::ProcessManager;

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WirePubsubMode {
    #[default]
    Read,
    Write,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubSubscribeParams {
    path: NonEmptyStr,
    channel: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubUnsubscribeParams {
    sub_id: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubPublishParams {
    path: NonEmptyStr,
    channel: NonEmptyStr,
    #[serde(default)]
    mode: WirePubsubMode,
    #[serde(default)]
    payload_json: Option<String>,
    #[serde(default)]
    payload: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubscribedWire {
    sub_id: String,
    path: String,
    channel: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsubscribedWire {
    unsubscribed: bool,
}

#[derive(Serialize)]
struct PublishedWire {
    published: bool,
}

pub(super) async fn handle_pubsub_call(
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    service_bus: &Arc<ServiceBusState>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "subscribe" => {
            let p: PubsubSubscribeParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub(conn.pid)
                .map_err(|e| ClientError::from_fs("pubsub.subscribe", &e))?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let fs_path = FsPath::parse(p.path.as_str())
                .map_err(|e| ClientError::from_fs("pubsub.subscribe path", &e))?;
            let anchor = proc_ref
                .resolve_path_anchor(&fs_path, false, false)
                .await
                .map_err(|e| ClientError::from_fs("pubsub.subscribe anchor", &e))?;
            let domain = anchor.domain();
            let object_ids: Vec<ObjectId> = anchor.object_ids().to_vec();
            if object_ids.is_empty() {
                return Err(ClientError::not_found("pubsub path target does not exist"));
            }

            // Pre-check connection existence and capacity BEFORE subscribing on fabric.
            {
                let guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                let entry = guard.get(&conn.connection_id).ok_or_else(|| {
                    ClientError::not_found(format!(
                        "unknown service connection '{}'",
                        conn.connection_id
                    ))
                })?;
                let ServiceConnectionState::Pubsub { ephemeral: list } = &entry.state else {
                    return Err(ClientError::internal(
                        "non-pubsub connection dispatched to pubsub",
                    ));
                };
                if list.len() >= MAX_SUBS_PER_CONN {
                    return Err(ClientError::new(
                        ClientErrorCode::Conflict,
                        "too many ephemeral subscriptions on connection",
                    ));
                }
            }

            // Subscribe on every sibling object at `path` (rolling back cleanly on any failure).
            let mut acquired: Vec<(AccessDomainId, ObjectId)> =
                Vec::with_capacity(object_ids.len());
            for &oid in &object_ids {
                if let Err(err) = fabric
                    .subscribe_ephemeral(domain, TopicScope::Object(oid))
                    .await
                {
                    for (old_d, old_oid) in acquired {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback acquired object sub-topic refcount on partial failure"
                        )]
                        let _ = fabric
                            .unsubscribe_ephemeral(old_d, TopicScope::Object(old_oid))
                            .await;
                    }
                    return Err(ClientError::from_fabric("pubsub.subscribe", &err));
                }
                acquired.push((domain, oid));
            }

            let sub_id = service_bus.alloc_ephemeral_id(fabric, "psub");
            let response_path = anchor.fs_path.as_str().to_owned();
            let channel_name = channel.as_str().to_owned();
            let commit_res: Result<(), ClientError> = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                if !proc_ref.is_anchor_valid(&anchor) {
                    Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pubsub path mount was revoked during subscribe",
                    ))
                } else if let Some(entry) = guard.get_mut(&conn.connection_id) {
                    if let ServiceConnectionState::Pubsub { ephemeral: list } = &mut entry.state {
                        if list.len() >= MAX_SUBS_PER_CONN {
                            Err(ClientError::new(
                                ClientErrorCode::Conflict,
                                "too many ephemeral subscriptions on connection",
                            ))
                        } else {
                            list.push(EphemeralSubscription {
                                sub_id: sub_id.clone(),
                                channel,
                                anchor,
                            });
                            Ok(())
                        }
                    } else {
                        Err(ClientError::internal(
                            "non-pubsub connection dispatched to pubsub",
                        ))
                    }
                } else {
                    Err(ClientError::not_found(format!(
                        "unknown service connection '{}'",
                        conn.connection_id
                    )))
                }
            };
            if let Err(err) = commit_res {
                for (old_d, old_oid) in acquired {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "rollback fabric refcount when local subscription commit fails"
                    )]
                    let _ = fabric
                        .unsubscribe_ephemeral(old_d, TopicScope::Object(old_oid))
                        .await;
                }
                return Err(err);
            }

            ok_typed(&SubscribedWire {
                sub_id,
                path: response_path,
                channel: channel_name,
            })
        }
        "unsubscribe" => {
            let p: PubsubUnsubscribeParams = decode_params(params_json)?;
            let target_id = p.sub_id.as_str();
            let (unsubscribed, dropped_objects) = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                if let Some(entry) = guard.get_mut(&conn.connection_id)
                    && let ServiceConnectionState::Pubsub { ephemeral: list } = &mut entry.state
                {
                    let mut dropped = Vec::new();
                    let before = list.len();
                    list.retain(|s| {
                        let drop_it = s.sub_id == target_id;
                        if drop_it {
                            let dom = s.anchor.domain();
                            for &oid in s.anchor.object_ids() {
                                dropped.push((dom, oid));
                            }
                        }
                        !drop_it
                    });
                    (list.len() < before, dropped)
                } else {
                    (false, Vec::new())
                }
            };
            for (d, oid) in dropped_objects {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort refcount release for unsubscribed object topic"
                )]
                let _ = fabric
                    .unsubscribe_ephemeral(d, TopicScope::Object(oid))
                    .await;
            }
            ok_typed(&UnsubscribedWire { unsubscribed })
        }
        "publish" => {
            let p: PubsubPublishParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub(conn.pid)
                .map_err(|e| ClientError::from_fs("pubsub.publish", &e))?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let fs_path = FsPath::parse(p.path.as_str())
                .map_err(|e| ClientError::from_fs("pubsub.publish path", &e))?;
            let require_write = matches!(p.mode, WirePubsubMode::Write);
            let anchor = proc_ref
                .resolve_path_anchor(&fs_path, require_write, false)
                .await
                .map_err(|e| ClientError::from_fs("pubsub.publish anchor", &e))?;
            let domain = anchor.domain();
            let object = anchor
                .primary_object()
                .ok_or_else(|| ClientError::not_found("pubsub path target does not exist"))?;

            if require_write {
                let local_user = fabric
                    .local_user()
                    .await
                    .map_err(|e| ClientError::from_fabric("pubsub.publish local_user", &e))?;
                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("pubsub.publish write authz", &e))?;
                if !can_edit {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "object write policy forbids write-mode pubsub publish",
                    ));
                }
            }

            let target = match p.mode {
                WirePubsubMode::Read => EphemeralTarget::Presence {
                    object: Some(object),
                },
                WirePubsubMode::Write => EphemeralTarget::EditDelta { object },
            };
            let raw_payload = match binary_payload {
                Some(bytes) => bytes,
                None => match p.payload_json {
                    Some(s) => s.into_bytes(),
                    None => p
                        .payload
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default()
                        .into_bytes(),
                },
            };
            let payload = EphemeralPayload::new(raw_payload)
                .map_err(|_| ClientError::invalid_input("ephemeral payload exceeds size limit"))?;
            if !proc_ref.is_anchor_valid(&anchor) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "pubsub path mount was revoked before publish",
                ));
            }
            fabric
                .publish_ephemeral(EphemeralPublishRequest {
                    domain,
                    channel: channel.clone(),
                    target,
                    payload: payload.clone(),
                })
                .await
                .map_err(|e| ClientError::from_fabric("pubsub.publish", &e))?;
            if let Ok(author) = fabric.local_device_ref().await {
                let loopback = EphemeralMessage {
                    domain,
                    channel,
                    target,
                    author,
                    payload,
                };
                service_bus.dispatch_local_ephemeral_loopback(&loopback, &conn.connection_id, pm);
            }
            ok_typed(&PublishedWire { published: true })
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.pubsub@1 method '{other}'"
        ))),
    }
}
