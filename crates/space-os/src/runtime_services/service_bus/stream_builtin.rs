use std::sync::Arc;

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use peer_fabric::{
    DirectStreamFilter, DirectStreamHandle, DirectStreamMode, DirectStreamSpec, EndpointId,
    EphemeralChannel, FabricDataPlane, MAX_DIRECT_STREAM_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};
use space_vfs::VfsPath;
use tokio::sync::Semaphore;

use super::wire::{ServiceBusEventWire, ServiceConnectionRecord, encode_event_wire};
use super::{
    ActiveDirectStream, ActiveStreamListener, INITIAL_STREAM_CREDITS, MAX_STREAM_CREDITS,
    MAX_STREAM_LISTENERS_PER_CONN, MAX_STREAMS_PER_CONN, ServiceBusState, ServiceConnectionState,
};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::{NonEmptyStr, decode_params, ok_typed};
use crate::runtime_services::manifest::SRV_STREAM;
use crate::runtime_services::model::{ServiceCallResponse, ServiceEvent};
use crate::runtime_services::process::{ProcessManager, VfsPathAnchor};

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireStreamMode {
    #[default]
    Read,
    Write,
}

impl From<WireStreamMode> for DirectStreamMode {
    fn from(v: WireStreamMode) -> Self {
        match v {
            WireStreamMode::Read => Self::Read,
            WireStreamMode::Write => Self::Write,
        }
    }
}

const fn stream_mode_str(mode: DirectStreamMode) -> &'static str {
    match mode {
        DirectStreamMode::Read => "read",
        DirectStreamMode::Write => "write",
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamListenParams {
    path: NonEmptyStr,
    channel: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamOpenParams {
    peer_endpoint_hex: NonEmptyStr,
    path: NonEmptyStr,
    channel: NonEmptyStr,
    #[serde(default)]
    mode: WireStreamMode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamSendParams {
    stream_id: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamAckParams {
    stream_id: NonEmptyStr,
    frames: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamCloseParams {
    #[serde(default)]
    stream_id: Option<String>,
    #[serde(default)]
    listener_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamListenResultWire {
    listener_id: String,
    path: String,
    channel: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamOpenResultWire {
    stream_id: String,
    path: String,
    channel: String,
    mode: &'static str,
    peer_user_hex: String,
    peer_device_hex: String,
    peer_endpoint_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamSendResultWire {
    sent: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamAckResultWire {
    credited: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamCloseResultWire {
    closed: bool,
}

fn parse_endpoint_hex(raw: &str) -> Result<EndpointId, ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input("invalid peerEndpointHex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input("peerEndpointHex must be 32 bytes"))?;
    Ok(EndpointId::from_bytes(arr))
}

struct StreamReaderContext {
    service_bus: Arc<ServiceBusState>,
    pm: Arc<ProcessManager>,
    pid: u64,
    connection_id: String,
    stream_id: String,
    anchor: VfsPathAnchor,
    handle: Arc<DirectStreamHandle>,
    credits: Arc<Semaphore>,
}

fn spawn_stream_reader(ctx: StreamReaderContext) -> AbortOnDropHandle<()> {
    let StreamReaderContext {
        service_bus,
        pm,
        pid,
        connection_id,
        stream_id,
        anchor,
        handle,
        credits,
    } = ctx;
    AbortOnDropHandle::new(spawn(async move {
        let close_reason = loop {
            let permit = tokio::select! {
                biased;
                () = handle.cancelled() => {
                    handle.close().await;
                    break "revoked";
                }
                res = credits.acquire() => match res {
                    Ok(p) => p,
                    Err(_) => break "closed",
                }
            };
            // Forget permit once consumed by a delivered frame; app restores credits via `ack`.
            permit.forget();

            match handle.recv().await {
                Ok(Some(bytes)) => {
                    let still_valid = pm
                        .process(pid)
                        .ok()
                        .is_some_and(|p| p.is_anchor_valid(&anchor));
                    if !still_valid {
                        handle.close().await;
                        break "revoked";
                    }
                    service_bus.emit_local_event(ServiceEvent {
                        pid,
                        connection_id: connection_id.clone(),
                        service_id: SRV_STREAM.to_owned(),
                        event_json: encode_event_wire(&ServiceBusEventWire::StreamData {
                            stream_id: &stream_id,
                        }),
                        binary_payload: Some(bytes.to_vec()),
                    });
                }
                Ok(None) => {
                    break if handle.is_cancelled() {
                        "revoked"
                    } else {
                        "eof"
                    };
                }
                Err(_) => {
                    break "transport_error";
                }
            }
        };
        // Remove finished stream entry from connection state if still present.
        if let Ok(mut guard) = service_bus.connections.lock()
            && let Some(entry) = guard.get_mut(&connection_id)
            && let ServiceConnectionState::Stream(st) = &mut entry.state
        {
            let _ = st.streams.remove(&stream_id);
        }
        service_bus.emit_local_event(ServiceEvent {
            pid,
            connection_id,
            service_id: SRV_STREAM.to_owned(),
            event_json: encode_event_wire(&ServiceBusEventWire::StreamClosed {
                stream_id: &stream_id,
                reason: close_reason,
            }),
            binary_payload: None,
        });
    }))
}

pub(super) async fn handle_stream_call(
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    service_bus: &Arc<ServiceBusState>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "listen" => {
            let p: StreamListenParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_stream(conn.pid)
                .map_err(|e| ClientError::from_vfs("stream.listen", &e))?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid stream channel name"))?;
            let vfs_path = VfsPath::parse(p.path.as_str())
                .map_err(|e| ClientError::from_vfs("stream.listen path", &e))?;
            let anchor = proc_ref
                .resolve_path_anchor(&vfs_path, false, false)
                .await
                .map_err(|e| ClientError::from_vfs("stream.listen anchor", &e))?;
            let domain = anchor.domain();
            let object = anchor
                .primary_object()
                .ok_or_else(|| ClientError::not_found("stream path target does not exist"))?;

            // Pre-check listener capacity before registering on fabric.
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
                let ServiceConnectionState::Stream(st) = &entry.state else {
                    return Err(ClientError::internal(
                        "non-stream connection dispatched to stream",
                    ));
                };
                if st.listeners.len() >= MAX_STREAM_LISTENERS_PER_CONN {
                    return Err(ClientError::new(
                        ClientErrorCode::ResourceExhausted,
                        "too many active stream listeners on connection",
                    ));
                }
            }

            let mut listener = fabric
                .listen_direct_streams(DirectStreamFilter {
                    domain,
                    object: Some(object),
                    channel: channel.clone(),
                })
                .map_err(|e| ClientError::from_fabric("stream.listen", &e))?;
            let unregister = listener.unregister_handle();

            let listener_id = service_bus.alloc_ephemeral_id(fabric, "lst");
            let path_str = anchor.vfs_path.as_str().to_owned();
            let channel_str = channel.as_str().to_owned();

            let sb_accept = Arc::clone(service_bus);
            let pm_accept = Arc::clone(pm);
            let conn_id_accept = conn.connection_id.clone();
            let listener_id_accept = listener_id.clone();
            let anchor_accept = anchor.clone();
            let channel_accept = channel_str.clone();
            let pid = conn.pid;

            let accept_task = AbortOnDropHandle::new(spawn(async move {
                while let Some(incoming) = listener.accept().await {
                    let still_valid = pm_accept
                        .process(pid)
                        .ok()
                        .is_some_and(|p| p.is_anchor_valid(&anchor_accept));
                    if !still_valid {
                        incoming.close().await;
                        break;
                    }
                    let handle = Arc::new(incoming);
                    let mode = handle.mode();
                    let peer_user_hex = hex::encode(handle.peer_device().user.as_bytes());
                    let peer_device_hex = hex::encode(handle.peer_device().device.as_bytes());
                    let peer_endpoint_hex = hex::encode(handle.peer_endpoint().as_bytes());
                    let stream_id = format!("str-in-{}", sb_accept.next_handle_seq());
                    let credits = Arc::new(Semaphore::new(INITIAL_STREAM_CREDITS));

                    enum AcceptInsert {
                        Inserted,
                        Full,
                        Disconnected,
                    }
                    let insert_outcome = {
                        match sb_accept.connections.lock() {
                            Err(_) => AcceptInsert::Disconnected,
                            Ok(mut guard) => match guard.get_mut(&conn_id_accept) {
                                None => AcceptInsert::Disconnected,
                                Some(entry) => match &mut entry.state {
                                    ServiceConnectionState::Stream(st) => {
                                        if st.streams.len() >= MAX_STREAMS_PER_CONN {
                                            AcceptInsert::Full
                                        } else {
                                            let reader_task =
                                                spawn_stream_reader(StreamReaderContext {
                                                    service_bus: Arc::clone(&sb_accept),
                                                    pm: Arc::clone(&pm_accept),
                                                    pid,
                                                    connection_id: conn_id_accept.clone(),
                                                    stream_id: stream_id.clone(),
                                                    anchor: anchor_accept.clone(),
                                                    handle: Arc::clone(&handle),
                                                    credits: Arc::clone(&credits),
                                                });
                                            st.streams.insert(
                                                stream_id.clone(),
                                                ActiveDirectStream {
                                                    anchor: anchor_accept.clone(),
                                                    handle: Arc::clone(&handle),
                                                    credits,
                                                    _task: reader_task,
                                                },
                                            );
                                            AcceptInsert::Inserted
                                        }
                                    }
                                    _ => AcceptInsert::Disconnected,
                                },
                            },
                        }
                    };
                    match insert_outcome {
                        AcceptInsert::Inserted => {}
                        AcceptInsert::Full => {
                            handle.close().await;
                            continue;
                        }
                        AcceptInsert::Disconnected => {
                            handle.close().await;
                            break;
                        }
                    }

                    sb_accept.emit_local_event(ServiceEvent {
                        pid,
                        connection_id: conn_id_accept.clone(),
                        service_id: SRV_STREAM.to_owned(),
                        event_json: encode_event_wire(&ServiceBusEventWire::StreamIncoming {
                            listener_id: &listener_id_accept,
                            stream_id: &stream_id,
                            path: anchor_accept.vfs_path.as_str(),
                            channel: &channel_accept,
                            mode: stream_mode_str(mode),
                            peer_user_hex,
                            peer_device_hex,
                            peer_endpoint_hex,
                        }),
                        binary_payload: None,
                    });
                }
            }));

            let mut guard = service_bus
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if !proc_ref.is_anchor_valid(&anchor) {
                unregister.unregister();
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "stream path mount was revoked during listen",
                ));
            }
            let entry = guard.get_mut(&conn.connection_id).ok_or_else(|| {
                unregister.unregister();
                ClientError::not_found(format!(
                    "unknown service connection '{}'",
                    conn.connection_id
                ))
            })?;
            let ServiceConnectionState::Stream(st) = &mut entry.state else {
                unregister.unregister();
                return Err(ClientError::internal(
                    "non-stream connection dispatched to stream",
                ));
            };
            if st.listeners.len() >= MAX_STREAM_LISTENERS_PER_CONN {
                unregister.unregister();
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many active stream listeners on connection",
                ));
            }
            st.listeners.insert(
                listener_id.clone(),
                ActiveStreamListener {
                    anchor,
                    _unregister: unregister,
                    _task: accept_task,
                },
            );

            ok_typed(&StreamListenResultWire {
                listener_id,
                path: path_str,
                channel: channel_str,
            })
        }
        "open" => {
            let p: StreamOpenParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_stream(conn.pid)
                .map_err(|e| ClientError::from_vfs("stream.open", &e))?;
            let peer = parse_endpoint_hex(p.peer_endpoint_hex.as_str())?;
            let channel = EphemeralChannel::new(p.channel.into_inner())
                .map_err(|_| ClientError::invalid_input("invalid stream channel name"))?;
            let vfs_path = VfsPath::parse(p.path.as_str())
                .map_err(|e| ClientError::from_vfs("stream.open path", &e))?;
            let mode: DirectStreamMode = p.mode.into();
            let require_writable = mode == DirectStreamMode::Write;
            let anchor = proc_ref
                .resolve_path_anchor(&vfs_path, require_writable, false)
                .await
                .map_err(|e| ClientError::from_vfs("stream.open anchor", &e))?;
            let domain = anchor.domain();
            let object = anchor
                .primary_object()
                .ok_or_else(|| ClientError::not_found("stream path target does not exist"))?;

            if require_writable {
                let local_user = fabric
                    .local_user()
                    .await
                    .map_err(|e| ClientError::from_fabric("stream.open local_user", &e))?;
                let can_edit = fabric
                    .can_user_edit_object(domain, object, local_user)
                    .await
                    .map_err(|e| ClientError::from_fabric("stream.open write authz", &e))?;
                if !can_edit {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "object write policy forbids Write direct stream",
                    ));
                }
            }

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
                let ServiceConnectionState::Stream(st) = &entry.state else {
                    return Err(ClientError::internal(
                        "non-stream connection dispatched to stream",
                    ));
                };
                if st.streams.len() >= MAX_STREAMS_PER_CONN {
                    return Err(ClientError::new(
                        ClientErrorCode::ResourceExhausted,
                        "too many open direct streams on connection",
                    ));
                }
            }

            let raw_handle = fabric
                .open_direct_stream(DirectStreamSpec {
                    peer,
                    domain,
                    object: Some(object),
                    channel: channel.clone(),
                    mode,
                })
                .await
                .map_err(|e| ClientError::from_fabric("stream.open", &e))?;
            let handle = Arc::new(raw_handle);
            let stream_id = service_bus.alloc_ephemeral_id(fabric, "str");
            let peer_user_hex = hex::encode(handle.peer_device().user.as_bytes());
            let peer_device_hex = hex::encode(handle.peer_device().device.as_bytes());
            let peer_endpoint_hex = hex::encode(handle.peer_endpoint().as_bytes());
            let path_str = anchor.vfs_path.as_str().to_owned();
            let channel_str = channel.as_str().to_owned();
            let credits = Arc::new(Semaphore::new(INITIAL_STREAM_CREDITS));

            let insert_res: Result<(), ClientError> = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                if !proc_ref.is_anchor_valid(&anchor) {
                    Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "stream path mount was revoked during open",
                    ))
                } else if let Some(entry) = guard.get_mut(&conn.connection_id) {
                    if let ServiceConnectionState::Stream(st) = &mut entry.state {
                        if st.streams.len() >= MAX_STREAMS_PER_CONN {
                            Err(ClientError::new(
                                ClientErrorCode::ResourceExhausted,
                                "too many open direct streams on connection",
                            ))
                        } else {
                            let reader_task = spawn_stream_reader(StreamReaderContext {
                                service_bus: Arc::clone(service_bus),
                                pm: Arc::clone(pm),
                                pid: conn.pid,
                                connection_id: conn.connection_id.clone(),
                                stream_id: stream_id.clone(),
                                anchor: anchor.clone(),
                                handle: Arc::clone(&handle),
                                credits: Arc::clone(&credits),
                            });
                            st.streams.insert(
                                stream_id.clone(),
                                ActiveDirectStream {
                                    anchor,
                                    handle: Arc::clone(&handle),
                                    credits,
                                    _task: reader_task,
                                },
                            );
                            Ok(())
                        }
                    } else {
                        Err(ClientError::internal(
                            "non-stream connection dispatched to stream",
                        ))
                    }
                } else {
                    Err(ClientError::not_found(format!(
                        "unknown service connection '{}'",
                        conn.connection_id
                    )))
                }
            };
            if let Err(err) = insert_res {
                handle.close().await;
                return Err(err);
            }

            ok_typed(&StreamOpenResultWire {
                stream_id,
                path: path_str,
                channel: channel_str,
                mode: stream_mode_str(mode),
                peer_user_hex,
                peer_device_hex,
                peer_endpoint_hex,
            })
        }
        "send" => {
            let p: StreamSendParams = decode_params(params_json)?;
            let proc_ref = pm
                .ensure_stream(conn.pid)
                .map_err(|e| ClientError::from_vfs("stream.send", &e))?;
            let payload = binary_payload.unwrap_or_default();
            if payload.len() > MAX_DIRECT_STREAM_FRAME_BYTES {
                return Err(ClientError::invalid_input(format!(
                    "stream frame exceeds {MAX_DIRECT_STREAM_FRAME_BYTES} byte limit"
                )));
            }
            let (handle, anchor) = {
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
                let ServiceConnectionState::Stream(st) = &entry.state else {
                    return Err(ClientError::internal(
                        "non-stream connection dispatched to stream",
                    ));
                };
                let active = st
                    .streams
                    .get(p.stream_id.as_str())
                    .ok_or_else(|| ClientError::not_found("unknown direct stream id"))?;
                (Arc::clone(&active.handle), active.anchor.clone())
            };
            if !proc_ref.is_anchor_valid(&anchor) {
                handle.close().await;
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "stream path mount was revoked",
                ));
            }
            handle
                .send(Bytes::from(payload))
                .await
                .map_err(|e| ClientError::from_fabric("stream.send", &e))?;
            ok_typed(&StreamSendResultWire { sent: true })
        }
        "ack" => {
            let p: StreamAckParams = decode_params(params_json)?;
            let _ = pm
                .ensure_stream(conn.pid)
                .map_err(|e| ClientError::from_vfs("stream.ack", &e))?;
            // Perform headroom check + permit addition atomically under the service bus lock so
            // concurrent `stream.ack` calls cannot inflate credits beyond `MAX_STREAM_CREDITS`.
            let credited = {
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
                let ServiceConnectionState::Stream(st) = &entry.state else {
                    return Err(ClientError::internal(
                        "non-stream connection dispatched to stream",
                    ));
                };
                let active = st
                    .streams
                    .get(p.stream_id.as_str())
                    .ok_or_else(|| ClientError::not_found("unknown direct stream id"))?;
                let current = active.credits.available_permits();
                let headroom = MAX_STREAM_CREDITS.saturating_sub(current);
                let add = usize::try_from(p.frames).unwrap_or(headroom).min(headroom);
                if add > 0 {
                    active.credits.add_permits(add);
                }
                u32::try_from(add).unwrap_or(u32::MAX)
            };
            ok_typed(&StreamAckResultWire { credited })
        }
        "close" => {
            let p: StreamCloseParams = decode_params(params_json)?;
            if p.stream_id.is_none() && p.listener_id.is_none() {
                return Err(ClientError::invalid_input(
                    "streamId or listenerId is required",
                ));
            }
            let (removed_stream, removed_listener) = {
                let mut guard = service_bus
                    .connections
                    .lock()
                    .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                let Some(entry) = guard.get_mut(&conn.connection_id) else {
                    return ok_typed(&StreamCloseResultWire { closed: false });
                };
                let ServiceConnectionState::Stream(st) = &mut entry.state else {
                    return Err(ClientError::internal(
                        "non-stream connection dispatched to stream",
                    ));
                };
                let rs = p.stream_id.as_deref().and_then(|id| st.streams.remove(id));
                let rl = p
                    .listener_id
                    .as_deref()
                    .and_then(|id| st.listeners.remove(id));
                (rs, rl)
            };
            let closed = removed_stream.is_some() || removed_listener.is_some();
            if let Some(active) = removed_stream {
                active.handle.close().await;
            }
            drop(removed_listener);
            ok_typed(&StreamCloseResultWire { closed })
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.stream@1 method '{other}'"
        ))),
    }
}
