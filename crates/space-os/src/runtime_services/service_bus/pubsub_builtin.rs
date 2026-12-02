use std::collections::BTreeSet;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, EphemeralChannel, EphemeralClass, EphemeralPayload,
    EphemeralPublishRequest, EphemeralTarget, FabricDataPlane, TopicScope, WritePolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use space_vfs::VfsPath;

use super::wire::ServiceConnectionRecord;
use super::{
    EphemeralSubScope, EphemeralSubscription, MAX_SUBS_PER_CONN, ServiceBusState,
    ServiceConnectionState, WatchSubscription,
};
use crate::projectors::extract_object_genesis;
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::{
    DomainHex, EmptyParams, NonEmptyStr, SpaceHex, de_null_default, de_opt_hex, de_opt_non_empty,
    decode_params, ok_typed,
};
use crate::runtime_services::manifest::{SRV_PUBSUB, validate_event_topic};
use crate::runtime_services::model::{ServiceCallResponse, ServiceEvent};
use crate::runtime_services::process::{AppProcess, ProcessManager};

#[derive(Clone, Copy, Default, Deserialize)]
enum WireEphemeralClass {
    #[default]
    #[serde(alias = "presence")]
    Presence,
    #[serde(alias = "edit_delta")]
    EditDelta,
}

impl From<WireEphemeralClass> for EphemeralClass {
    fn from(v: WireEphemeralClass) -> Self {
        match v {
            WireEphemeralClass::Presence => Self::Presence,
            WireEphemeralClass::EditDelta => Self::EditDelta,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubWatchParams {
    #[serde(default)]
    include_parent: Option<bool>,
    #[serde(default, deserialize_with = "de_null_default")]
    domains: Vec<DomainHex>,
    #[serde(default, deserialize_with = "de_null_default")]
    topics: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubSubscribeParams {
    channel: NonEmptyStr,
    #[serde(default)]
    path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubUnsubscribeParams {
    #[serde(default)]
    channel: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PubsubPublishParams {
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    topic: Option<String>,
    #[serde(default)]
    channel: Option<NonEmptyStr>,
    #[serde(default, deserialize_with = "de_null_default")]
    class: WireEphemeralClass,
    #[serde(default)]
    path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
    #[serde(default)]
    payload_json: Option<String>,
    #[serde(default)]
    payload: Option<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WatchResultWire {
    include_parent: bool,
    domains: Vec<DomainHex>,
    topics: Vec<String>,
}

#[derive(Serialize)]
struct UnwatchedWire {
    unwatched: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubscribedWire {
    domain_hex: DomainHex,
    channel: String,
    path: Option<String>,
}

#[derive(Serialize)]
struct RemovedCountWire {
    removed: usize,
}

#[derive(Serialize)]
struct DeliveredCountWire {
    delivered: usize,
}

#[derive(Serialize)]
struct PublishedWire {
    published: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TopicEventWire<'a> {
    kind: &'static str,
    topic: &'a str,
    sender_app_id: &'a str,
    sender_pid: u64,
    space_hex: SpaceHex,
    published_at_ms: u64,
    payload: Value,
}

async fn validate_authorized_domain(
    fabric: &dyn FabricDataPlane,
    proc_ref: &AppProcess,
    target: Option<DomainHex>,
    require_writable: bool,
) -> Result<AccessDomainId, ClientError> {
    let domain = target
        .map(DomainHex::into_inner)
        .unwrap_or_else(|| proc_ref.personal_space.default_domain());
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("pubsub domain_info", &e))?
        .ok_or_else(|| ClientError::not_found("unknown domain"))?;
    if info.local_role.is_none() {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "local user is not an active member of this domain",
        ));
    }
    if !proc_ref.has_domain_mount(domain, require_writable) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "domain is not mounted with required access in this process",
        ));
    }
    if require_writable
        && (info.parent_access_blocked || !info.local_role.is_some_and(|r| r.can_edit()))
    {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "domain is read-only",
        ));
    }
    Ok(domain)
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
        "watch" => {
            let p: PubsubWatchParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_watch(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.watch", &e))?;
            let has_any_mounted = proc_ref.has_any_mounted_domain();
            let include_parent = match p.include_parent {
                Some(true) => {
                    if !has_any_mounted {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "process has no mounted space domains to watch",
                        ));
                    }
                    true
                }
                Some(false) => false,
                None => p.domains.is_empty() && has_any_mounted,
            };
            let mut domains = BTreeSet::new();
            for dh in p.domains {
                let authorized =
                    validate_authorized_domain(fabric, &proc_ref, Some(dh), false).await?;
                domains.insert(authorized);
            }
            let mut topics = BTreeSet::new();
            for t in p.topics {
                validate_event_topic(&t, true)
                    .map_err(|e| ClientError::from_vfs("pubsub.watch topic", &e))?;
                topics.insert(t);
            }
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let entry = guard.get_mut(&conn.connection_id).ok_or_else(|| {
                ClientError::not_found(format!(
                    "unknown service connection '{}'",
                    conn.connection_id
                ))
            })?;
            let ServiceConnectionState::Pubsub { watch, .. } = &mut entry.state else {
                return Err(ClientError::internal(
                    "non-pubsub connection dispatched to pubsub",
                ));
            };
            let sub = watch.get_or_insert_with(WatchSubscription::default);
            sub.include_parent = include_parent;
            for d in domains {
                if sub.domains.len() < MAX_SUBS_PER_CONN {
                    sub.domains.insert(d);
                }
            }
            for t in topics {
                if sub.topics.len() < MAX_SUBS_PER_CONN {
                    sub.topics.insert(t);
                }
            }
            ok_typed(&WatchResultWire {
                include_parent: sub.include_parent,
                domains: sub.domains.iter().copied().map(DomainHex).collect(),
                topics: sub.topics.iter().cloned().collect(),
            })
        }
        "unwatch" => {
            let _: EmptyParams = decode_params(params_json)?;
            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if let Some(entry) = guard.get_mut(&conn.connection_id)
                && let ServiceConnectionState::Pubsub { watch, .. } = &mut entry.state
            {
                *watch = None;
            }
            ok_typed(&UnwatchedWire { unwatched: true })
        }
        "subscribe" => {
            let p: PubsubSubscribeParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.subscribe", &e))?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let (domain, scope, response_path) = match p.path {
                Some(raw) => {
                    let vfs_path = VfsPath::parse(&raw)
                        .map_err(|e| ClientError::from_vfs("pubsub.subscribe path", &e))?;
                    let binding = proc_ref
                        .resolve_ephemeral_binding(&vfs_path, false)
                        .await
                        .map_err(|e| ClientError::from_vfs("pubsub.subscribe bind", &e))?;
                    let domain = binding.domain;
                    let canonical = vfs_path.as_str().to_owned();
                    (
                        domain,
                        EphemeralSubScope::ObjectBound {
                            path: vfs_path,
                            binding,
                        },
                        Some(canonical),
                    )
                }
                None => {
                    let d =
                        validate_authorized_domain(fabric, &proc_ref, p.domain_hex, false).await?;
                    (d, EphemeralSubScope::DomainWide, None)
                }
            };
            let maybe_object = match &scope {
                EphemeralSubScope::ObjectBound { binding, .. } => Some(binding.object),
                EphemeralSubScope::DomainWide => None,
            };
            // Pre-check connection existence and capacity BEFORE subscribing on fabric so errors
            // never mutate local subscription state or leak fabric object sub-topic refcounts.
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
                let ServiceConnectionState::Pubsub {
                    ephemeral: list, ..
                } = &entry.state
                else {
                    return Err(ClientError::internal(
                        "non-pubsub connection dispatched to pubsub",
                    ));
                };
                let already_present = list.iter().any(|s| {
                    let same_scope = match (&s.scope, &scope) {
                        (EphemeralSubScope::DomainWide, EphemeralSubScope::DomainWide) => true,
                        (
                            EphemeralSubScope::ObjectBound { path: a, .. },
                            EphemeralSubScope::ObjectBound { path: b, .. },
                        ) => a == b,
                        _ => false,
                    };
                    s.domain == domain && s.channel == channel && same_scope
                });
                if !already_present && list.len() >= MAX_SUBS_PER_CONN {
                    return Err(ClientError::new(
                        ClientErrorCode::Conflict,
                        "too many ephemeral subscriptions on connection",
                    ));
                }
            }
            if let Some(oid) = maybe_object {
                fabric
                    .subscribe_ephemeral(domain, TopicScope::Object(oid))
                    .await
                    .map_err(|e| ClientError::from_fabric("pubsub.subscribe", &e))?;
            }
            let commit_result: Result<Vec<(AccessDomainId, peer_fabric::ObjectId)>, ClientError> = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                if let Some(entry) = guard.get_mut(&conn.connection_id) {
                    if let ServiceConnectionState::Pubsub {
                        ephemeral: list, ..
                    } = &mut entry.state
                    {
                        let mut replaced = Vec::new();
                        let will_drop = list
                            .iter()
                            .filter(|s| {
                                let same_scope = match (&s.scope, &scope) {
                                    (
                                        EphemeralSubScope::DomainWide,
                                        EphemeralSubScope::DomainWide,
                                    ) => true,
                                    (
                                        EphemeralSubScope::ObjectBound { path: a, .. },
                                        EphemeralSubScope::ObjectBound { path: b, .. },
                                    ) => a == b,
                                    _ => false,
                                };
                                s.domain == domain && s.channel == channel && same_scope
                            })
                            .count();
                        if list.len().saturating_sub(will_drop) >= MAX_SUBS_PER_CONN {
                            Err(ClientError::new(
                                ClientErrorCode::Conflict,
                                "too many ephemeral subscriptions on connection",
                            ))
                        } else {
                            list.retain(|s| {
                                let same_scope = match (&s.scope, &scope) {
                                    (
                                        EphemeralSubScope::DomainWide,
                                        EphemeralSubScope::DomainWide,
                                    ) => true,
                                    (
                                        EphemeralSubScope::ObjectBound { path: a, .. },
                                        EphemeralSubScope::ObjectBound { path: b, .. },
                                    ) => a == b,
                                    _ => false,
                                };
                                let drop_existing =
                                    s.domain == domain && s.channel == channel && same_scope;
                                if drop_existing
                                    && let EphemeralSubScope::ObjectBound { binding, .. } = &s.scope
                                {
                                    replaced.push((s.domain, binding.object));
                                }
                                !drop_existing
                            });
                            list.push(EphemeralSubscription {
                                domain,
                                channel: channel.clone(),
                                scope,
                            });
                            Ok(replaced)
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
            let replaced_objects = match commit_result {
                Ok(replaced) => replaced,
                Err(err) => {
                    if let Some(oid) = maybe_object {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback fabric refcount when local subscription commit fails"
                        )]
                        let _ = fabric
                            .unsubscribe_ephemeral(domain, TopicScope::Object(oid))
                            .await;
                    }
                    return Err(err);
                }
            };
            let channel_name = channel.as_str().to_owned();
            for (old_dom, old_oid) in replaced_objects {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort refcount release for displaced ephemeral subscription"
                )]
                let _ = fabric
                    .unsubscribe_ephemeral(old_dom, TopicScope::Object(old_oid))
                    .await;
            }
            ok_typed(&SubscribedWire {
                domain_hex: DomainHex(domain),
                channel: channel_name,
                path: response_path,
            })
        }
        "unsubscribe" => {
            let p: PubsubUnsubscribeParams = decode_params(params_json)?;
            let domain = p.domain_hex.map(DomainHex::into_inner);
            let (removed, removed_objects) = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                if let Some(entry) = guard.get_mut(&conn.connection_id)
                    && let ServiceConnectionState::Pubsub {
                        ephemeral: list, ..
                    } = &mut entry.state
                {
                    let before = list.len();
                    let mut dropped_objs = Vec::new();
                    list.retain(|s| {
                        let chan_match =
                            p.channel.as_deref().is_none_or(|c| s.channel.as_str() == c);
                        let dom_match = domain.is_none_or(|d| s.domain == d);
                        let drop_it = chan_match && dom_match;
                        if drop_it && let EphemeralSubScope::ObjectBound { binding, .. } = &s.scope
                        {
                            dropped_objs.push((s.domain, binding.object));
                        }
                        !drop_it
                    });
                    (before.saturating_sub(list.len()), dropped_objs)
                } else {
                    (0, Vec::new())
                }
            };
            for (d, oid) in removed_objects {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort refcount release for unsubscribed object topic"
                )]
                let _ = fabric
                    .unsubscribe_ephemeral(d, TopicScope::Object(oid))
                    .await;
            }
            ok_typed(&RemovedCountWire { removed })
        }
        "publish" => {
            let p: PubsubPublishParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_pubsub_ephemeral(conn.pid)
                .map_err(|e| ClientError::from_vfs("pubsub.publish", &e))?;
            if let Some(topic) = p.topic {
                validate_event_topic(&topic, false)
                    .map_err(|e| ClientError::from_vfs("pubsub.publish topic", &e))?;
                let payload_val = p.payload.unwrap_or(Value::Null);
                let ts = now_epoch_ms();
                let targets = service_bus.matching_topic_targets(
                    conn.space,
                    &topic,
                    Some(&conn.connection_id),
                    pm,
                );
                let event_json = serde_json::to_string(&TopicEventWire {
                    kind: "topic",
                    topic: &topic,
                    sender_app_id: &conn.app_id,
                    sender_pid: conn.pid,
                    space_hex: SpaceHex(conn.space),
                    published_at_ms: ts,
                    payload: payload_val,
                })
                .map_err(|e| ClientError::internal(format!("encode topic event: {e}")))?;
                let delivered = targets.len();
                for target in targets {
                    service_bus.emit_local_event(ServiceEvent {
                        pid: target.pid,
                        connection_id: target.connection_id,
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json: event_json.clone(),
                        binary_payload: binary_payload.clone(),
                    });
                }
                return ok_typed(&DeliveredCountWire { delivered });
            }

            let raw_channel = p
                .channel
                .ok_or_else(|| ClientError::invalid_input("channel or topic is required"))?;
            let channel = EphemeralChannel::new(raw_channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid ephemeral channel name"))?;
            let class: EphemeralClass = p.class.into();
            let (domain, target) = match &p.path {
                Some(raw_path) => {
                    let vfs_path = VfsPath::parse(raw_path)
                        .map_err(|e| ClientError::from_vfs("pubsub.publish path", &e))?;
                    let req_write = matches!(class, EphemeralClass::EditDelta);
                    let b = proc_ref
                        .resolve_ephemeral_binding(&vfs_path, req_write)
                        .await
                        .map_err(|e| ClientError::from_vfs("pubsub.publish bind", &e))?;
                    if req_write {
                        let info = fabric
                            .domain_info(b.domain)
                            .await
                            .map_err(|e| ClientError::from_fabric("pubsub domain_info", &e))?
                            .ok_or_else(|| ClientError::not_found("unknown domain"))?;
                        let Some(role) = info.local_role else {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "local user is not an active member of this domain",
                            ));
                        };
                        if info.parent_access_blocked || !role.can_edit() {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "domain is read-only",
                            ));
                        }
                        let recs = fabric
                            .list_object_records(b.domain, b.object)
                            .await
                            .map_err(|e| ClientError::from_fabric("pubsub object records", &e))?;
                        if let Some(genesis) = extract_object_genesis(&recs) {
                            let base_policy = match genesis.write_policy {
                                WritePolicy::Direct(base)
                                | WritePolicy::SubkeyAuthorOnly { base } => base,
                            };
                            let allowed = match base_policy {
                                BaseWritePolicy::ManagersOnly | BaseWritePolicy::Group(_) => {
                                    role.is_manager_or_owner()
                                }
                                BaseWritePolicy::AuthorOnly => {
                                    let local_user = fabric
                                        .local_user()
                                        .await
                                        .map_err(|e| ClientError::from_fabric("local_user", &e))?;
                                    local_user == genesis.creator_user
                                }
                                BaseWritePolicy::DomainEditors => role.can_edit(),
                            };
                            if !allowed {
                                return Err(ClientError::new(
                                    ClientErrorCode::PermissionDenied,
                                    "object write policy forbids EditDelta publish",
                                ));
                            }
                        }
                    }
                    let target = match class {
                        EphemeralClass::Presence => EphemeralTarget::Presence {
                            object: Some(b.object),
                        },
                        EphemeralClass::EditDelta => {
                            EphemeralTarget::EditDelta { object: b.object }
                        }
                    };
                    (b.domain, target)
                }
                None => {
                    if matches!(class, EphemeralClass::EditDelta) {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "EditDelta publish requires an explicit mounted object path",
                        ));
                    }
                    let d =
                        validate_authorized_domain(fabric, &proc_ref, p.domain_hex, false).await?;
                    (d, EphemeralTarget::Presence { object: None })
                }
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
            fabric
                .publish_ephemeral(EphemeralPublishRequest {
                    domain,
                    channel,
                    target,
                    payload,
                })
                .await
                .map_err(|e| ClientError::from_fabric("pubsub.publish", &e))?;
            ok_typed(&PublishedWire { published: true })
        }
        other => Err(ClientError::not_found(format!(
            "unknown sys.pubsub@1 method '{other}'"
        ))),
    }
}
