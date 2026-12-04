use std::sync::Arc;
use std::sync::atomic::Ordering;

use peer_fabric::FabricDataPlane;
use serde_json::{Map, Value};

use super::domains_builtin::handle_domains_call;
use super::notifications_builtin::handle_notifications_hint_call;
use super::pubsub_builtin::handle_pubsub_call;
use super::stream_builtin::handle_stream_call;
use super::wire::{
    AsyncCallStartedWire, MountedCallHandleWire, ReplyHandleWire, ServiceBusEventWire,
    ServiceEndpoint, ServiceKind, check_payload_limits, encode_event_wire, parse_params_object,
};
use super::{
    InflightUserlandCall, MAX_CALL_DEPTH, MAX_INFLIGHT_CALLS_PER_CONN, MAX_PENDING_BYTES_PER_CONN,
    MAX_PENDING_FRAMES_PER_CONN, SRV_READY_TIMEOUT_MS, ServiceBusState, ServiceConnectionState,
};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::host::{
    get_node_fs, get_node_fs_watches, get_node_service_bus, get_node_streaming, run_on_runtime,
};
use crate::runtime_services::kernel_services::{self, ok_typed};
use crate::runtime_services::manifest::{
    ContractId, ContractPattern, GrantedCapability, KernelContract, SrvGrant,
};
use crate::runtime_services::model::{
    InboundHandleScopeKind, PermissionStateKind, PermissionTargetInput, ServiceCallResponse,
    ServiceConnectionInfo, ServiceEvent, ServiceFrameInput, ServiceHandleAttachmentInput,
    ServiceInstanceInfo, ServiceProviderCandidateInfo, ServiceTargetInput,
};
use crate::runtime_services::process::ProcessManager;

fn revoke_call_scoped_handles(pm: &ProcessManager, provider_pid: u64, call_handles: &[String]) {
    if !call_handles.is_empty() {
        let _ = pm.unmount_transferred_handles(provider_pid, call_handles);
    }
}

impl ServiceBusState {
    #[allow(
        clippy::too_many_arguments,
        reason = "userland call dispatch checks depth/backpressure, mounts attenuated handles, and emits stamped frame"
    )]
    pub(crate) async fn start_userland_call(
        &self,
        fabric: &dyn FabricDataPlane,
        pm: &Arc<ProcessManager>,
        pid: u64,
        connection_id: &str,
        method: &str,
        params_json: &str,
        params: &Map<String, Value>,
        binary_payload: Option<Vec<u8>>,
        handles: Vec<ServiceHandleAttachmentInput>,
    ) -> Result<ServiceCallResponse, ClientError> {
        let trimmed_method = method.trim();
        if trimmed_method.is_empty() || trimmed_method.len() > 128 {
            return Err(ClientError::invalid_input("invalid service method name"));
        }
        let frame_bytes = check_payload_limits(params_json.len(), binary_payload.as_deref())?;

        // Snapshot target provider, kernel-stamped caller identity, and enforce depth/backpressure.
        let (provider_pid, contract, caller_identity, call_depth) = {
            let guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let max_incoming_depth = guard
                .values()
                .filter_map(|e| match &e.state {
                    ServiceConnectionState::Userland(u) if u.provider_pid == pid => {
                        u.inflight_calls.values().map(|c| c.depth).max()
                    }
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            let next_depth = max_incoming_depth.saturating_add(1);
            if next_depth > MAX_CALL_DEPTH {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    format!("maximum service call recursion depth ({MAX_CALL_DEPTH}) exceeded"),
                ));
            }
            let entry = guard.get(connection_id).ok_or_else(|| {
                ClientError::not_found(format!("unknown service connection '{connection_id}'"))
            })?;
            let ServiceConnectionState::Userland(u) = &entry.state else {
                return Err(ClientError::invalid_input(
                    "connection is not a userland service endpoint",
                ));
            };
            if u.caller_pid != pid {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "only the connection caller may invoke service methods",
                ));
            }
            if u.inflight_calls.len() >= MAX_INFLIGHT_CALLS_PER_CONN {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many concurrent in-flight calls on connection",
                ));
            }
            if u.pending_frames_to_provider >= MAX_PENDING_FRAMES_PER_CONN
                || u.pending_bytes_to_provider.saturating_add(frame_bytes)
                    > MAX_PENDING_BYTES_PER_CONN
            {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "service provider backpressure queue limit exceeded",
                ));
            }
            (
                u.provider_pid,
                u.contract.clone(),
                u.caller_identity.clone(),
                next_depth,
            )
        };

        // Mount attenuated inbound `/open/<handle>` entries onto the provider's Namespace.
        let mut call_handle_ids: Vec<String> = Vec::new();
        let mut conn_handle_ids: Vec<String> = Vec::new();
        let mut mounted_wire = Vec::with_capacity(handles.len());
        let mut all_mounted_ids: Vec<String> = Vec::new();
        for h in handles {
            match pm
                .mount_transient_transferred_handle(pid, provider_pid, &h.path, h.writable)
                .await
            {
                Ok(mounted) => {
                    all_mounted_ids.push(mounted.handle_id.clone());
                    match h.scope {
                        InboundHandleScopeKind::Call => {
                            call_handle_ids.push(mounted.handle_id.clone());
                        }
                        InboundHandleScopeKind::Connection => {
                            conn_handle_ids.push(mounted.handle_id.clone());
                        }
                    }
                    mounted_wire.push(MountedCallHandleWire {
                        handle_id: mounted.handle_id,
                        path: mounted.path,
                        display_name: mounted.display_name,
                        kind: mounted.kind,
                        writable: mounted.writable,
                        scope: h.scope.into(),
                    });
                }
                Err(err) => {
                    revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                    return Err(ClientError::from_fs("srv.call mount handle", &err));
                }
            }
        }

        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let call_id = format!("call-{seq}-{}", hex::encode(raw));

        // Register in-flight call atomically; rollback handles if connection vanished mid-mount.
        {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let Some(entry) = guard.get_mut(connection_id) else {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::not_found(format!(
                    "service connection '{connection_id}' closed"
                )));
            };
            let ServiceConnectionState::Userland(u) = &mut entry.state else {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::invalid_input("invalid service connection"));
            };
            if u.inflight_calls.len() >= MAX_INFLIGHT_CALLS_PER_CONN {
                revoke_call_scoped_handles(pm, provider_pid, &all_mounted_ids);
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many concurrent in-flight calls on connection",
                ));
            }
            u.connection_handles.extend(conn_handle_ids);
            u.inflight_calls.insert(
                call_id.clone(),
                InflightUserlandCall {
                    call_id: call_id.clone(),
                    depth: call_depth,
                    call_handles: call_handle_ids,
                },
            );
            u.pending_frames_to_provider = u.pending_frames_to_provider.saturating_add(1);
            u.pending_bytes_to_provider = u.pending_bytes_to_provider.saturating_add(frame_bytes);
        }

        // Emit frame with strictly kernel-stamped `caller` identity (never from user params).
        let event_json = encode_event_wire(&ServiceBusEventWire::SrvCall {
            call_id: &call_id,
            method: trimmed_method,
            params,
            caller: &caller_identity,
            handles: &mounted_wire,
            call_depth,
        });
        self.emit_local_event(ServiceEvent {
            pid: provider_pid,
            connection_id: connection_id.to_owned(),
            service_id: contract,
            event_json,
            binary_payload,
        });

        ok_typed(&AsyncCallStartedWire {
            call_id,
            is_async: true,
        })
    }

    pub(crate) async fn send_userland_frame(
        &self,
        pm: &Arc<ProcessManager>,
        pid: u64,
        connection_id: &str,
        frame: ServiceFrameInput,
    ) -> Result<(), ClientError> {
        match frame {
            ServiceFrameInput::CallChunk {
                call_id,
                data_json,
                binary_payload,
            } => {
                let frame_bytes = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid chunk JSON: {e}"))
                    })?
                };
                let (caller_pid, contract) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callChunk",
                        ));
                    }
                    if !u.inflight_calls.contains_key(&call_id) {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    }
                    if u.pending_frames_to_caller >= MAX_PENDING_FRAMES_PER_CONN
                        || u.pending_bytes_to_caller.saturating_add(frame_bytes)
                            > MAX_PENDING_BYTES_PER_CONN
                    {
                        return Err(ClientError::new(
                            ClientErrorCode::ResourceExhausted,
                            "service caller backpressure queue limit exceeded",
                        ));
                    }
                    u.pending_frames_to_caller = u.pending_frames_to_caller.saturating_add(1);
                    u.pending_bytes_to_caller =
                        u.pending_bytes_to_caller.saturating_add(frame_bytes);
                    (u.caller_pid, u.contract.clone())
                };
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvChunk {
                        call_id: &call_id,
                        data: &data_val,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::CallReply {
                call_id,
                data_json,
                binary_payload,
                handles,
            } => {
                let _ = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid reply JSON: {e}"))
                    })?
                };
                // Validate provider ownership and target caller BEFORE mounting reply handles.
                let (caller_pid, contract) = {
                    let guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callReply",
                        ));
                    }
                    if !u.inflight_calls.contains_key(&call_id) {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    }
                    (u.caller_pid, u.contract.clone())
                };

                // Outbound reply handles become standard receiver-owned `/open/<handle>` grants.
                let mut reply_handles_wire = Vec::with_capacity(handles.len());
                for h in handles {
                    let mounted = pm
                        .grant_receiver_owned_handle(pid, caller_pid, &h.path, h.writable)
                        .await
                        .map_err(|e| ClientError::from_fs("srv.callReply handle", &e))?;
                    reply_handles_wire.push(ReplyHandleWire {
                        handle_id: mounted.handle_id,
                        path: mounted.path,
                        display_name: mounted.display_name,
                        kind: mounted.kind,
                        writable: mounted.writable,
                    });
                }

                // Atomically complete the call and unmount all Call-scoped inbound handles.
                let call_handles = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let Some(entry) = guard.get_mut(connection_id) else {
                        return Err(ClientError::not_found(format!(
                            "service connection '{connection_id}' closed"
                        )));
                    };
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Err(ClientError::not_found(format!(
                            "call '{call_id}' already finished or cancelled"
                        )));
                    };
                    call.call_handles
                };
                revoke_call_scoped_handles(pm, pid, &call_handles);

                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvReply {
                        call_id: &call_id,
                        data: &data_val,
                        handles: &reply_handles_wire,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::CallError {
                call_id,
                error_code,
                message,
            } => {
                let (caller_pid, contract, call_handles) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may send callError",
                        ));
                    }
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Err(ClientError::not_found(format!(
                            "unknown or finished call '{call_id}'"
                        )));
                    };
                    (u.caller_pid, u.contract.clone(), call.call_handles)
                };
                revoke_call_scoped_handles(pm, pid, &call_handles);
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvError {
                        call_id: &call_id,
                        error_code,
                        message: &message,
                    }),
                    binary_payload: None,
                });
                Ok(())
            }
            ServiceFrameInput::CallCancel { call_id } => {
                let (provider_pid, contract, call_handles) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.caller_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the caller may cancel an in-flight call",
                        ));
                    }
                    let Some(call) = u.inflight_calls.remove(&call_id) else {
                        return Ok(());
                    };
                    (u.provider_pid, u.contract.clone(), call.call_handles)
                };
                revoke_call_scoped_handles(pm, provider_pid, &call_handles);
                self.emit_local_event(ServiceEvent {
                    pid: provider_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvCancel {
                        call_id: &call_id,
                        reason: "caller_cancelled",
                    }),
                    binary_payload: None,
                });
                Ok(())
            }
            ServiceFrameInput::Emit {
                event_name,
                data_json,
                binary_payload,
            } => {
                let name = event_name.trim();
                if name.is_empty() || name.len() > 128 {
                    return Err(ClientError::invalid_input("invalid service event name"));
                }
                let frame_bytes = check_payload_limits(data_json.len(), binary_payload.as_deref())?;
                let data_val: Value = if data_json.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&data_json).map_err(|e| {
                        ClientError::invalid_input(format!("invalid emit JSON: {e}"))
                    })?
                };
                let (caller_pid, contract) = {
                    let mut guard = self
                        .connections
                        .lock()
                        .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                    let entry = guard.get_mut(connection_id).ok_or_else(|| {
                        ClientError::not_found(format!(
                            "unknown service connection '{connection_id}'"
                        ))
                    })?;
                    let ServiceConnectionState::Userland(u) = &mut entry.state else {
                        return Err(ClientError::invalid_input("not a userland connection"));
                    };
                    if u.provider_pid != pid {
                        return Err(ClientError::new(
                            ClientErrorCode::PermissionDenied,
                            "only the service provider may emit connection events",
                        ));
                    }
                    if u.pending_frames_to_caller >= MAX_PENDING_FRAMES_PER_CONN
                        || u.pending_bytes_to_caller.saturating_add(frame_bytes)
                            > MAX_PENDING_BYTES_PER_CONN
                    {
                        return Err(ClientError::new(
                            ClientErrorCode::ResourceExhausted,
                            "service caller backpressure queue limit exceeded",
                        ));
                    }
                    u.pending_frames_to_caller = u.pending_frames_to_caller.saturating_add(1);
                    u.pending_bytes_to_caller =
                        u.pending_bytes_to_caller.saturating_add(frame_bytes);
                    (u.caller_pid, u.contract.clone())
                };
                self.emit_local_event(ServiceEvent {
                    pid: caller_pid,
                    connection_id: connection_id.to_owned(),
                    service_id: contract,
                    event_json: encode_event_wire(&ServiceBusEventWire::SrvEmit {
                        event: name,
                        data: &data_val,
                    }),
                    binary_payload,
                });
                Ok(())
            }
            ServiceFrameInput::Ack {
                frame_count,
                byte_count,
            } => {
                let mut guard = self
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                let Some(entry) = guard.get_mut(connection_id) else {
                    return Ok(());
                };
                let ServiceConnectionState::Userland(u) = &mut entry.state else {
                    return Ok(());
                };
                if u.caller_pid == pid {
                    u.pending_frames_to_caller = u
                        .pending_frames_to_caller
                        .saturating_sub(frame_count as usize);
                    u.pending_bytes_to_caller = u
                        .pending_bytes_to_caller
                        .saturating_sub(byte_count as usize);
                } else if u.provider_pid == pid {
                    u.pending_frames_to_provider = u
                        .pending_frames_to_provider
                        .saturating_sub(frame_count as usize);
                    u.pending_bytes_to_provider = u
                        .pending_bytes_to_provider
                        .saturating_sub(byte_count as usize);
                } else {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "service connection belongs to another process",
                    ));
                }
                Ok(())
            }
        }
    }
}

pub async fn srv_list_instances(
    node_id: u64,
    pid: u64,
    contract: String,
) -> Result<Vec<ServiceInstanceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.list_instances(&pm, pid, &contract).await
    })
    .await
}

pub async fn srv_list_contract_providers(
    node_id: u64,
    pid: u64,
    contract: String,
) -> Result<Vec<ServiceProviderCandidateInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let cid = ContractId::parse_userland(&contract)
            .map_err(|e| ClientError::from_fs("srv.listContractProviders contract", &e))?;
        let caller = pm
            .process(pid)
            .map_err(|e| ClientError::from_fs("srv.listContractProviders process", &e))?;
        if !caller.has_pkg_read() {
            let cap_key =
                GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(cid.clone())))
                    .to_key();
            let perm = pm
                .permissions_query(pid, &PermissionTargetInput::Capability { key: cap_key })
                .await
                .map_err(|e| ClientError::from_fs("srv.listContractProviders permission", &e))?;
            if perm.state == PermissionStateKind::Denied {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    format!(
                        "process lacks permission to list providers for '{}'",
                        cid.as_str()
                    ),
                ));
            }
        }
        pm.list_contract_provider_candidates(caller.personal_space, cid.as_str())
            .await
            .map_err(|e| ClientError::from_fs("srv.listContractProviders", &e))
    })
    .await
}

pub async fn srv_connect_target(
    node_id: u64,
    pid: u64,
    target: ServiceTargetInput,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus
            .connect_target(
                fabric.as_ref(),
                &pm,
                pid,
                target,
                version_range,
                SRV_READY_TIMEOUT_MS,
            )
            .await
    })
    .await
}

pub async fn srv_connect(
    node_id: u64,
    pid: u64,
    service_id: String,
    version_range: Option<String>,
) -> Result<ServiceConnectionInfo, ClientError> {
    srv_connect_target(
        node_id,
        pid,
        ServiceTargetInput::Contract {
            contract: service_id,
            space_hex: None,
        },
        version_range,
    )
    .await
}

pub async fn srv_ready(node_id: u64, pid: u64, contracts: Vec<String>) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.mark_ready(&pm, pid, contracts)
    })
    .await
}

pub async fn srv_unready(
    node_id: u64,
    pid: u64,
    contracts: Vec<String>,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.mark_unready(&pm, pid, contracts)
    })
    .await
}

pub async fn srv_report_provider_launch_error(
    node_id: u64,
    request_id: String,
    error_code: ClientErrorCode,
    message: String,
) -> Result<bool, ClientError> {
    run_on_runtime(async move {
        let service_bus = get_node_service_bus(node_id)?;
        service_bus.report_provider_launch_error(&request_id, error_code, message)
    })
    .await
}

pub async fn srv_disconnect(
    node_id: u64,
    pid: u64,
    connection_id: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let (_, dropped) = service_bus.disconnect_with_pm(Some(&pm), pid, &connection_id)?;
        super::state::release_bus_resources(fabric.as_ref(), dropped).await;
        Ok(())
    })
    .await
}

pub async fn srv_send_frame(
    node_id: u64,
    pid: u64,
    connection_id: String,
    frame: ServiceFrameInput,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        service_bus
            .send_userland_frame(&pm, pid, &connection_id, frame)
            .await
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "service bus call carries caller identity, method payload, optional binary frame, handle attachments, and host-verified approval token"
)]
pub async fn srv_call_with_handles(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
    handles: Vec<ServiceHandleAttachmentInput>,
    host_approval_id: Option<String>,
) -> Result<ServiceCallResponse, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm, streaming) = get_node_streaming(node_id)?;
        let service_bus = get_node_service_bus(node_id)?;
        let conn = service_bus.get_for_pid(pid, &connection_id)?;
        let approval_ref = host_approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match conn.endpoint {
            ServiceEndpoint::Userland => {
                let params = parse_params_object(&params_json)?;
                service_bus
                    .start_userland_call(
                        fabric.as_ref(),
                        &pm,
                        pid,
                        &connection_id,
                        &method,
                        &params_json,
                        &params,
                        binary_payload,
                        handles,
                    )
                    .await
            }
            ServiceEndpoint::Kernel(kind) => match kind {
                ServiceKind::Domains => {
                    let resp = handle_domains_call(
                        fabric.as_ref(),
                        &pm,
                        &service_bus,
                        &streaming,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await;
                    if method == "unmountChild"
                        && resp.is_ok()
                        && let Ok(fs_watches) = get_node_fs_watches(node_id)
                    {
                        fs_watches.prune_for_pid(pid, &pm);
                    }
                    resp
                }
                ServiceKind::DomainsGovernance => {
                    kernel_services::handle_domains_governance_call(
                        &fabric,
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                        approval_ref,
                    )
                    .await
                }
                ServiceKind::Pubsub => {
                    handle_pubsub_call(
                        fabric.as_ref(),
                        &pm,
                        &service_bus,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::Stream => {
                    handle_stream_call(
                        fabric.as_ref(),
                        &pm,
                        &service_bus,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::NotificationsHint => {
                    handle_notifications_hint_call(
                        fabric.as_ref(),
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::Pkg => {
                    kernel_services::handle_pkg_call(
                        node_id,
                        fabric.as_ref(),
                        &pm,
                        &streaming,
                        &conn,
                        &method,
                        &params_json,
                        approval_ref,
                    )
                    .await
                }
                ServiceKind::HostAssets => {
                    kernel_services::handle_host_assets_call(
                        fabric.as_ref(),
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::Media => {
                    kernel_services::handle_media_call(
                        &pm,
                        &conn,
                        &method,
                        &params_json,
                        binary_payload,
                    )
                    .await
                }
                ServiceKind::Wm => {
                    kernel_services::handle_wm_call(
                        node_id,
                        fabric.as_ref(),
                        &pm,
                        &streaming,
                        &conn,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::PortalSecuritySpace => {
                    kernel_services::handle_portal_security_call(
                        &pm,
                        &conn,
                        KernelContract::PortalSecuritySpace,
                        &method,
                        &params_json,
                    )
                    .await
                }
                ServiceKind::PortalSecurityAccount => {
                    kernel_services::handle_portal_security_call(
                        &pm,
                        &conn,
                        KernelContract::PortalSecurityAccount,
                        &method,
                        &params_json,
                    )
                    .await
                }
            },
        }
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "service bus call carries caller identity, method payload, optional binary frame, and host-verified approval token"
)]
pub async fn srv_call(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
    host_approval_id: Option<String>,
) -> Result<ServiceCallResponse, ClientError> {
    srv_call_with_handles(
        node_id,
        pid,
        connection_id,
        method,
        params_json,
        binary_payload,
        Vec::new(),
        host_approval_id,
    )
    .await
}
