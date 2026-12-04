//! Thin HTTP/1.1 + WebSocket C/S host transport over `space_os::runtime_services`.
//!
//! Shares the exact same `dispatch_host_command` and `subscribe_events` kernel boundary as the
//! desktop/mobile Tauri host and Web WASM worker, and serves the unified `apps/host/dist` bundle.

use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use space_os::runtime_services::error::ClientErrorCode;
use space_os::runtime_services::host;
use space_os::runtime_services::host_dispatch::{
    HostAdminOp, HostCommand, RemoteCommandPolicy, dispatch_typed_host_command,
};
use space_os::runtime_services::model::WatchBatch;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use url::Url;

use crate::auth::{
    AuthRateLimiter, AuthVerifier, CSRF_HEADER_NAME, SESSION_COOKIE_NAME, SessionStore,
    extract_session_cookie, is_secure_request, verify_same_origin,
};

mod embedded_web {
    include!(concat!(env!("OUT_DIR"), "/embedded_web_dist.rs"));
}

pub fn has_embedded_web_assets() -> bool {
    !embedded_web::EMBEDDED_WEB_ASSETS.is_empty()
}

fn lookup_embedded_asset(path: &str) -> Option<&'static [u8]> {
    embedded_web::EMBEDDED_WEB_ASSETS
        .binary_search_by_key(&path, |&(k, _)| k)
        .ok()
        .map(|idx| embedded_web::EMBEDDED_WEB_ASSETS[idx].1)
}

pub const SPACEKERNEL_FRAME_MIME: &str = "application/x-spacekernel-frame";
const MAX_LOGIN_BODY_BYTES: usize = 4 * 1024;
const MAX_INVOKE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_FRAME_HEADER_BYTES: usize = 4 * 1024 * 1024;
const WS_EVENT_CHANNEL_CAPACITY: usize = 256;
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

const HOST_SHELL_CSP: &str = "default-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'; frame-src 'none'; worker-src 'self' blob:; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:; style-src 'self' 'unsafe-inline' blob:; img-src 'self' data: blob:; font-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' ws: wss: https: http://127.0.0.1:* http://localhost:* data: blob:";
const REMOTE_MODE_META_TAG: &str = "<meta name=\"space-host-mode\" content=\"remote\" />";

pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub data_dir: String,
    pub key_file: Option<String>,
    pub bind_addr: Option<String>,
    pub no_relay: bool,
    pub trust_proxy: bool,
    pub web_dir: Option<PathBuf>,
    pub secret: String,
}

pub struct ServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        if self.shutdown_tx.send(true).is_err() {
            // All receivers already dropped.
        }
        drop(self.accept_task.await);
    }
}

struct ServerState {
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    trust_proxy: bool,
    web_dir: Option<PathBuf>,
    verifier: AuthVerifier,
    rate_limiter: Mutex<AuthRateLimiter>,
    sessions: Mutex<SessionStore>,
    shutdown_rx: watch::Receiver<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginPayload {
    secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InvokeHeader {
    command: String,
    #[serde(default)]
    params: Value,
}

pub async fn start_server(cfg: ServerConfig) -> Result<ServerHandle, String> {
    let verifier = AuthVerifier::from_secret(&cfg.secret)?;
    let sessions = SessionStore::new()?;
    let web_dir = match cfg.web_dir {
        Some(dir) => {
            let display = dir.display().to_string();
            let canonical = tokio::task::spawn_blocking(move || std::fs::canonicalize(&dir))
                .await
                .map_err(|e| format!("canonicalize task failed for '{display}': {e}"))?
                .map_err(|e| format!("invalid web dir '{display}': {e}"))?;
            Some(canonical)
        }
        None => None,
    };

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| format!("bind HTTP server on {}: {e}", cfg.listen_addr))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("resolve HTTP listener addr: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let state = Arc::new(ServerState {
        data_dir: cfg.data_dir,
        key_file: cfg.key_file,
        bind_addr: cfg.bind_addr,
        no_relay: cfg.no_relay,
        trust_proxy: cfg.trust_proxy,
        web_dir,
        verifier,
        rate_limiter: Mutex::new(AuthRateLimiter::default()),
        sessions: Mutex::new(sessions),
        shutdown_rx: shutdown_rx.clone(),
    });

    let accept_task = tokio::spawn(async move {
        let mut stop_rx = shutdown_rx;
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        break;
                    };
                    let conn_state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let peer_ip = peer_addr.ip();
                        let svc = service_fn(move |req| {
                            let s = Arc::clone(&conn_state);
                            async move { Ok::<_, std::convert::Infallible>(handle_request(s, peer_ip, req).await) }
                        });
                        let conn = http1::Builder::new()
                            .serve_connection(io, svc)
                            .with_upgrades();
                        if conn.await.is_err() {
                            // Peer closed or aborted connection cleanly.
                        }
                    });
                }
            }
        }
    });

    Ok(ServerHandle {
        local_addr,
        shutdown_tx,
        accept_task,
    })
}

async fn handle_request(
    state: Arc<ServerState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();

    match (method, path.as_str()) {
        (Method::GET, "/_host/auth/status") => handle_auth_status(&state, req.headers()),
        (Method::POST, "/_host/auth/login") => handle_auth_login(&state, peer_ip, req).await,
        (Method::POST, "/_host/auth/logout") => handle_auth_logout(&state, req.headers()),
        (Method::POST, "/_host/invoke") => handle_invoke(&state, req).await,
        (Method::GET, "/_host/events") => handle_events_ws(state, req),
        (Method::GET | Method::HEAD, _) => handle_static(&state, req.method(), &path).await,
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "ok": false, "code": "InvalidInput", "message": "method not allowed" }),
        ),
    }
}

fn handle_auth_status(state: &ServerState, headers: &HeaderMap) -> Response<Full<Bytes>> {
    let now = Instant::now();
    let authed_csrf = extract_session_cookie(headers).and_then(|sid| {
        let mut guard = state.sessions.lock().ok()?;
        guard.validate(&sid, now)
    });
    match authed_csrf {
        Some(csrf) => json_response(
            StatusCode::OK,
            &json!({
                "authenticated": true,
                "csrfToken": csrf,
                "rootDir": state.data_dir,
            }),
        ),
        None => json_response(StatusCode::OK, &json!({ "authenticated": false })),
    }
}

async fn handle_auth_login(
    state: &ServerState,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if !verify_same_origin(req.headers(), false) {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "cross-origin login rejected" }),
        );
    }

    let now = Instant::now();
    let check_res = {
        let Ok(mut limiter) = state.rate_limiter.lock() else {
            return internal_json_error("rate limiter unavailable");
        };
        limiter.check(peer_ip, now)
    };
    if let Err(retry_after) = check_res {
        return rate_limited_response(retry_after);
    }

    let secure = is_secure_request(req.headers(), state.trust_proxy);
    let body = match read_bounded_body(req.into_body(), MAX_LOGIN_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &json!({ "ok": false, "code": "InvalidInput", "message": "login payload too large" }),
            );
        }
        Err(BodyReadError::Read(msg)) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "code": "InvalidInput", "message": msg }),
            );
        }
    };

    let Ok(payload) = serde_json::from_slice::<LoginPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "code": "InvalidInput", "message": "invalid login JSON" }),
        );
    };

    let now_verify = Instant::now();
    if !state.verifier.verify(payload.secret.trim()) {
        let lockout = {
            let Ok(mut limiter) = state.rate_limiter.lock() else {
                return internal_json_error("rate limiter unavailable");
            };
            limiter.record_failure(peer_ip, now_verify)
        };
        if let Some(retry_after) = lockout {
            return rate_limited_response(retry_after);
        }
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "code": "Unauthorized", "message": "invalid access secret" }),
        );
    }

    if let Ok(mut limiter) = state.rate_limiter.lock() {
        limiter.record_success(peer_ip);
    }

    let created = {
        let Ok(mut sessions) = state.sessions.lock() else {
            return internal_json_error("session store unavailable");
        };
        sessions.create(now_verify)
    };
    let (sid, csrf) = match created {
        Ok(pair) => pair,
        Err(msg) => return internal_json_error(&msg),
    };

    let mut resp = json_response(
        StatusCode::OK,
        &json!({
            "authenticated": true,
            "csrfToken": csrf,
            "rootDir": state.data_dir,
        }),
    );
    let cookie = build_session_cookie(&sid, secure);
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

fn handle_auth_logout(state: &ServerState, headers: &HeaderMap) -> Response<Full<Bytes>> {
    if !verify_same_origin(headers, false) {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "cross-origin logout rejected" }),
        );
    }
    let Some(sid) = extract_session_cookie(headers) else {
        return json_response(StatusCode::OK, &json!({ "ok": true }));
    };
    let csrf = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = Instant::now();
    let valid = {
        let Ok(mut sessions) = state.sessions.lock() else {
            return internal_json_error("session store unavailable");
        };
        if sessions.validate_with_csrf(&sid, csrf, now) {
            sessions.revoke(&sid);
            true
        } else {
            false
        }
    };
    if !valid {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "invalid session or CSRF token" }),
        );
    }

    let mut resp = json_response(StatusCode::OK, &json!({ "ok": true }));
    let secure = is_secure_request(headers, state.trust_proxy);
    let clear_cookie = if secure {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    };
    if let Ok(val) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn handle_invoke(state: &ServerState, req: Request<Incoming>) -> Response<Full<Bytes>> {
    if !verify_same_origin(req.headers(), false) {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "cross-origin invoke rejected" }),
        );
    }

    let Some(sid) = extract_session_cookie(req.headers()) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "code": "Unauthorized", "message": "authentication required" }),
        );
    };
    let csrf = req
        .headers()
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = Instant::now();
    let (session_exists, csrf_valid) = {
        let Ok(mut sessions) = state.sessions.lock() else {
            return internal_json_error("session store unavailable");
        };
        if sessions.validate_with_csrf(&sid, csrf, now) {
            (true, true)
        } else {
            (sessions.validate(&sid, now).is_some(), false)
        }
    };
    if !session_exists {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "code": "Unauthorized", "message": "session expired" }),
        );
    }
    if !csrf_valid {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "missing or invalid CSRF token" }),
        );
    }

    let body = match read_bounded_body(req.into_body(), MAX_INVOKE_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &json!({ "ok": false, "code": "InvalidInput", "message": "invoke payload exceeds 64 MiB limit" }),
            );
        }
        Err(BodyReadError::Read(msg)) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "code": "InvalidInput", "message": msg }),
            );
        }
    };

    let (header, binary) = match decode_invoke_frame(&body) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "code": "InvalidInput", "message": msg }),
            );
        }
    };

    let (cmd, sanitized_params) =
        match sanitize_remote_command(state, &header.command, header.params) {
            Ok(parsed) => parsed,
            Err((code, msg)) => {
                return frame_response(&json!({ "ok": false, "code": code, "message": msg }), None);
            }
        };
    match dispatch_typed_host_command(cmd, sanitized_params, binary).await {
        Ok(resp) => frame_response(
            &json!({ "ok": true, "result": resp.result }),
            resp.binary.as_deref(),
        ),
        Err(err) => frame_response(
            &json!({ "ok": false, "code": err.code, "message": err.message }),
            None,
        ),
    }
}

fn sanitize_remote_command(
    state: &ServerState,
    command: &str,
    params: Value,
) -> Result<(HostCommand, Value), (ClientErrorCode, String)> {
    let Some(cmd) = HostCommand::parse(command) else {
        return Err((
            ClientErrorCode::PermissionDenied,
            format!("command '{command}' is not permitted over remote host transport"),
        ));
    };
    match cmd.remote_policy() {
        RemoteCommandPolicy::Denied => Err((
            ClientErrorCode::PermissionDenied,
            format!("command '{command}' is disabled over remote host transport"),
        )),
        RemoteCommandPolicy::PinWorkspaceAndNodeConfig => {
            let mut obj = match params {
                Value::Object(m) => m,
                Value::Null if cmd == HostCommand::Admin(HostAdminOp::OpenAccountsWorkspace) => {
                    Map::new()
                }
                _ => {
                    return Err((
                        ClientErrorCode::InvalidInput,
                        "params must be a JSON object".to_owned(),
                    ));
                }
            };
            obj.insert("rootDir".to_owned(), Value::String(state.data_dir.clone()));
            match &state.key_file {
                Some(kf) => {
                    obj.insert("keyFile".to_owned(), Value::String(kf.clone()));
                }
                None => {
                    obj.remove("keyFile");
                }
            }
            match &state.bind_addr {
                Some(ba) => {
                    obj.insert("bindAddr".to_owned(), Value::String(ba.clone()));
                }
                None => {
                    obj.remove("bindAddr");
                }
            }
            obj.insert("noRelay".to_owned(), Value::Bool(state.no_relay));
            Ok((cmd, Value::Object(obj)))
        }
        RemoteCommandPolicy::PinWorkspaceRoot => {
            let mut obj = match params {
                Value::Object(m) => m,
                _ => {
                    return Err((
                        ClientErrorCode::InvalidInput,
                        "params must be a JSON object".to_owned(),
                    ));
                }
            };
            obj.insert("rootDir".to_owned(), Value::String(state.data_dir.clone()));
            Ok((cmd, Value::Object(obj)))
        }
        RemoteCommandPolicy::Allowed => Ok((cmd, params)),
    }
}

fn handle_events_ws(state: Arc<ServerState>, mut req: Request<Incoming>) -> Response<Full<Bytes>> {
    if !verify_same_origin(req.headers(), true) {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "code": "Forbidden", "message": "WebSocket Origin mismatch" }),
        );
    }

    let Some(sid) = extract_session_cookie(req.headers()) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "code": "Unauthorized", "message": "authentication required" }),
        );
    };
    let now = Instant::now();
    let authed = state
        .sessions
        .lock()
        .ok()
        .is_some_and(|mut s| s.validate(&sid, now).is_some());
    if !authed {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "code": "Unauthorized", "message": "session expired" }),
        );
    }

    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "code": "InvalidInput", "message": "missing Sec-WebSocket-Key" }),
        );
    };

    let (node_id, cursor) = match parse_events_query(req.uri().query()) {
        Ok(pair) => pair,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "code": "InvalidInput", "message": msg }),
            );
        }
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let mut shutdown_rx = state.shutdown_rx.clone();

    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(&mut req).await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            io,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;

        let (tx, mut rx) = mpsc::channel::<String>(WS_EVENT_CHANNEL_CAPACITY);
        let active = Arc::new(AtomicBool::new(true));
        let lagged = Arc::new(AtomicBool::new(false));
        let lagged_cursor = Arc::new(AtomicU64::new(cursor));
        let lagged_notify = Arc::new(Notify::new());
        let cb_active = Arc::clone(&active);
        let cb_lagged = Arc::clone(&lagged);
        let cb_lagged_cursor = Arc::clone(&lagged_cursor);
        let cb_lagged_notify = Arc::clone(&lagged_notify);
        let sub_res = host::subscribe_events(node_id, cursor, move |batch| {
            if !cb_active.load(Ordering::Acquire) {
                return false;
            }
            let batch_cursor = batch.next_cursor;
            let Ok(text) = serde_json::to_string(&batch) else {
                return true;
            };
            match tx.try_send(text) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Never silently drop a WatchBatch: latch resync state and wake the writer
                    // loop so the client receives a `lagged: true` batch and resynchronizes.
                    cb_lagged_cursor.fetch_max(batch_cursor, Ordering::AcqRel);
                    cb_lagged.store(true, Ordering::Release);
                    cb_lagged_notify.notify_one();
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        });

        if let Err(err) = sub_res {
            let err_text = json!({
                "type": "error",
                "code": err.code,
                "message": err.message,
            })
            .to_string();
            drop(ws.send(WsMessage::Text(err_text.into())).await);
            drop(ws.close(None).await);
            return;
        }

        let mut ping_ticker = tokio::time::interval(WS_PING_INTERVAL);
        ping_ticker.tick().await;

        loop {
            if lagged.swap(false, Ordering::AcqRel) {
                while rx.try_recv().is_ok() {}
                let resync = WatchBatch {
                    events: Vec::new(),
                    service_events: Vec::new(),
                    service_directives: Vec::new(),
                    fs_watch_events: Vec::new(),
                    next_cursor: lagged_cursor.load(Ordering::Acquire),
                    lagged: true,
                    fault: None,
                };
                if let Ok(text) = serde_json::to_string(&resync)
                    && ws.send(WsMessage::Text(text.into())).await.is_err()
                {
                    break;
                }
                continue;
            }
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = lagged_notify.notified() => {
                    // Handled at the top of the loop to drain stale frames and emit lagged resync.
                }
                maybe_msg = rx.recv() => {
                    let Some(text) = maybe_msg else {
                        break;
                    };
                    if ws.send(WsMessage::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(WsMessage::Ping(payload))) => {
                            if ws.send(WsMessage::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(WsMessage::Pong(_) | WsMessage::Text(_) | WsMessage::Binary(_))) => {}
                        Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(WsMessage::Frame(_))) => {}
                    }
                }
                _ = ping_ticker.tick() => {
                    if ws.send(WsMessage::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
            }
        }

        active.store(false, Ordering::Release);
        drop(ws.close(None).await);
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| internal_json_error("websocket upgrade failed"))
}

fn parse_events_query(query: Option<&str>) -> Result<(u64, u64), String> {
    let raw = query.ok_or_else(|| "missing nodeId query parameter".to_owned())?;
    let parsed = Url::parse(&format!("http://localhost/_host/events?{raw}"))
        .map_err(|_| "malformed query string".to_owned())?;
    let mut node_id: Option<u64> = None;
    let mut cursor: u64 = 0;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "nodeId" => {
                node_id = Some(
                    v.parse::<u64>()
                        .map_err(|_| "invalid nodeId parameter".to_owned())?,
                );
            }
            "cursor" => {
                cursor = v
                    .parse::<u64>()
                    .map_err(|_| "invalid cursor parameter".to_owned())?;
            }
            _ => {}
        }
    }
    let id = node_id.ok_or_else(|| "nodeId query parameter is required".to_owned())?;
    Ok((id, cursor))
}

async fn handle_static(
    state: &ServerState,
    method: &Method,
    req_path: &str,
) -> Response<Full<Bytes>> {
    // Never expose the offline WASM Service Worker over the remote C/S server.
    if req_path == "/sw.js" {
        return text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "Not found",
        );
    }

    let rel = req_path.trim_start_matches('/');

    // Prefer explicit `--web-dir` / disk override when provided; otherwise serve the embedded
    // single-binary Web shell assets directly from memory.
    if let Some(web_dir) = state.web_dir.as_deref() {
        return serve_static_from_disk(web_dir.to_path_buf(), method, req_path, rel.to_owned())
            .await;
    }

    if !embedded_web::EMBEDDED_WEB_ASSETS.is_empty() {
        return serve_static_from_embedded(method, req_path, rel);
    }

    missing_web_dir_response()
}

fn serve_static_from_embedded(method: &Method, req_path: &str, rel: &str) -> Response<Full<Bytes>> {
    let lookup_path = if rel.is_empty() {
        "/index.html".to_owned()
    } else {
        format!("/{rel}")
    };
    let (resolved_path, raw_bytes) = if let Some(bytes) = lookup_embedded_asset(&lookup_path) {
        (lookup_path, bytes)
    } else if !rel.contains('.') {
        if let Some(bytes) = lookup_embedded_asset("/index.html") {
            ("/index.html".to_owned(), bytes)
        } else {
            return text_response(
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                "Not found",
            );
        }
    } else {
        return text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "Not found",
        );
    };

    build_static_response(method, req_path, Path::new(&resolved_path), raw_bytes)
}

enum StaticDiskResult {
    Found { path: PathBuf, bytes: Vec<u8> },
    NotFound,
    ReadError,
}

async fn serve_static_from_disk(
    web_dir: PathBuf,
    method: &Method,
    req_path: &str,
    rel: String,
) -> Response<Full<Bytes>> {
    let loaded = tokio::task::spawn_blocking(move || {
        let resolved = if rel.is_empty() {
            Some(web_dir.join("index.html"))
        } else {
            resolve_safe_static_path(&web_dir, &rel)
        };

        let target = match resolved {
            Some(p) if p.is_file() => p,
            _ => {
                // SPA fallback only for non-asset navigation routes (no file extension).
                if !rel.contains('.') {
                    let fallback = web_dir.join("index.html");
                    if fallback.is_file() {
                        fallback
                    } else {
                        return StaticDiskResult::NotFound;
                    }
                } else {
                    return StaticDiskResult::NotFound;
                }
            }
        };

        match std::fs::read(&target) {
            Ok(bytes) => StaticDiskResult::Found {
                path: target,
                bytes,
            },
            Err(_) => StaticDiskResult::ReadError,
        }
    })
    .await;

    match loaded {
        Ok(StaticDiskResult::Found { path, bytes }) => {
            build_static_response(method, req_path, &path, &bytes)
        }
        Ok(StaticDiskResult::NotFound) => text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "Not found",
        ),
        Ok(StaticDiskResult::ReadError) | Err(_) => text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            "Failed to read asset",
        ),
    }
}

fn build_static_response(
    method: &Method,
    req_path: &str,
    target: &Path,
    raw_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let is_html = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("html"));
    let body_bytes = if is_html {
        inject_remote_mode_meta(raw_bytes)
    } else {
        Bytes::copy_from_slice(raw_bytes)
    };

    let content_type = content_type_for_path(target);
    let cache_control = if is_html || req_path == "/" || req_path == "/manifest.webmanifest" {
        "no-cache"
    } else if req_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let payload = if *method == Method::HEAD {
        Bytes::new()
    } else {
        body_bytes
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache_control)
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer");
    if is_html {
        builder = builder
            .header("content-security-policy", HOST_SHELL_CSP)
            .header(
                "permissions-policy",
                "geolocation=(), camera=(), usb=(), payment=(), interest-cohort=(), microphone=(self)",
            );
    }

    builder
        .body(Full::new(payload))
        .unwrap_or_else(|_| internal_json_error("build static response failed"))
}

fn resolve_safe_static_path(web_dir: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    let mut candidate = web_dir.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => candidate.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let canonical = std::fs::canonicalize(&candidate).ok()?;
    if canonical.starts_with(web_dir) {
        Some(canonical)
    } else {
        None
    }
}

fn inject_remote_mode_meta(html_bytes: &[u8]) -> Bytes {
    let Ok(html) = std::str::from_utf8(html_bytes) else {
        return Bytes::copy_from_slice(html_bytes);
    };
    if html.contains("name=\"space-host-mode\"") {
        return Bytes::copy_from_slice(html_bytes);
    }
    if let Some(pos) = html.to_ascii_lowercase().find("</head>") {
        let mut out = String::with_capacity(html.len() + REMOTE_MODE_META_TAG.len() + 2);
        out.push_str(&html[..pos]);
        out.push_str(REMOTE_MODE_META_TAG);
        out.push('\n');
        out.push_str(&html[pos..]);
        Bytes::from(out)
    } else {
        let mut out = String::with_capacity(html.len() + REMOTE_MODE_META_TAG.len() + 1);
        out.push_str(REMOTE_MODE_META_TAG);
        out.push('\n');
        out.push_str(html);
        Bytes::from(out)
    }
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn missing_web_dir_response() -> Response<Full<Bytes>> {
    let html = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Headless Server</title></head><body style=\"font-family:system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1.25rem;line-height:1.6\"><h1>Headless Server Running</h1><p>The backend node is active, but no built Web shell bundle was found. Build <code>apps/host/dist</code> (<code>mise run build-web</code>) or pass <code>--web-dir &lt;PATH&gt;</code>.</p></body></html>";
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from_static(html.as_bytes())))
        .unwrap_or_else(|_| internal_json_error("build fallback response failed"))
}

fn build_session_cookie(sid: &str, secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/")
    }
}

fn rate_limited_response(retry_after: Duration) -> Response<Full<Bytes>> {
    let secs = retry_after.as_secs().max(1);
    let mut resp = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({
            "ok": false,
            "code": "RateLimited",
            "retryAfterSecs": secs,
            "message": format!("too many failed attempts; retry in {secs}s"),
        }),
    );
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: &str,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn internal_json_error(msg: &str) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({ "ok": false, "code": "Internal", "message": msg }),
    )
}

fn frame_response(header_json: &Value, binary: Option<&[u8]>) -> Response<Full<Bytes>> {
    let header_bytes = serde_json::to_vec(header_json).unwrap_or_else(|_| b"{}".to_vec());
    let Ok(header_len) = u32::try_from(header_bytes.len()) else {
        return internal_json_error("response header too large");
    };
    let bin_len = binary.map_or(0, <[u8]>::len);
    let mut out = BytesMut::with_capacity(4 + header_bytes.len() + bin_len);
    out.put_u32(header_len);
    out.put_slice(&header_bytes);
    if let Some(b) = binary {
        out.put_slice(b);
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(out.freeze()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn decode_invoke_frame(body: &[u8]) -> Result<(InvokeHeader, Option<Vec<u8>>), String> {
    if body.len() < 4 {
        return Err("truncated invoke frame".to_owned());
    }
    let header_len = usize::try_from(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
        .map_err(|_| "frame header length overflow".to_owned())?;
    if header_len == 0 || header_len > MAX_FRAME_HEADER_BYTES {
        return Err("invalid invoke frame header length".to_owned());
    }
    let header_end = 4usize
        .checked_add(header_len)
        .ok_or_else(|| "invoke frame header overflow".to_owned())?;
    if header_end > body.len() {
        return Err("invoke frame header extends past body".to_owned());
    }
    let header: InvokeHeader = serde_json::from_slice(&body[4..header_end])
        .map_err(|e| format!("invalid invoke header JSON: {e}"))?;
    let binary = if header_end < body.len() {
        Some(body[header_end..].to_vec())
    } else {
        None
    };
    Ok((header, binary))
}

enum BodyReadError {
    TooLarge,
    Read(String),
}

async fn read_bounded_body(mut body: Incoming, limit: usize) -> Result<Bytes, BodyReadError> {
    let mut out = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| BodyReadError::Read(format!("read body: {e}")))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(BodyReadError::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use http::{HeaderMap, Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;

    use super::*;

    fn encode_invoke_frame(header: &Value, binary: Option<&[u8]>) -> Bytes {
        let header_bytes = serde_json::to_vec(header).expect("encode header");
        let len = u32::try_from(header_bytes.len()).expect("len u32");
        let mut buf =
            BytesMut::with_capacity(4 + header_bytes.len() + binary.map_or(0, <[u8]>::len));
        buf.put_u32(len);
        buf.put_slice(&header_bytes);
        if let Some(b) = binary {
            buf.put_slice(b);
        }
        buf.freeze()
    }

    async fn send_http(
        addr: SocketAddr,
        req: Request<Full<Bytes>>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.expect("send request");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        (status, headers, bytes)
    }

    #[tokio::test]
    async fn server_enforces_auth_rate_limit_csrf_and_root_dir_confinement() {
        node_bootstrap::ensure_platform_driver_registered();

        let base = std::env::temp_dir().join(format!(
            "sk-headless-server-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let data_dir = base.join("data");
        let web_dir = base.join("web");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&web_dir).expect("mkdir web");
        std::fs::write(
            web_dir.join("index.html"),
            "<!doctype html><html><head><title>Test</title></head><body>ok</body></html>",
        )
        .expect("write index");
        std::fs::write(web_dir.join("sw.js"), "/* sw */").expect("write sw");

        let secret = "test-secret-0123456789abcdef";
        let key_file = data_dir.join("master.key").to_string_lossy().into_owned();
        let handle = start_server(ServerConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            data_dir: data_dir.to_string_lossy().into_owned(),
            key_file: Some(key_file),
            bind_addr: None,
            no_relay: true,
            trust_proxy: false,
            web_dir: Some(web_dir.clone()),
            secret: secret.to_owned(),
        })
        .await
        .expect("start server");
        let addr = handle.local_addr();
        let host_header = format!("127.0.0.1:{}", addr.port());

        // 1. Static HTML injects remote mode meta tag and enforces CSP; /sw.js is blocked.
        let (st, hdrs, body) = send_http(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::HOST, &host_header)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs.get("content-security-policy").is_some());
        let html = std::str::from_utf8(&body).expect("utf8 html");
        assert!(html.contains(REMOTE_MODE_META_TAG));

        let (sw_st, _, _) = send_http(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri("/sw.js")
                .header(header::HOST, &host_header)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(sw_st, StatusCode::NOT_FOUND);

        // 2. Unauthenticated invoke is rejected with 401.
        let invoke_body = encode_invoke_frame(
            &json!({ "command": "read_sys_asset", "params": { "path": "/sys/sdk/spacekernel.js" } }),
            None,
        );
        let (unauth_st, _, _) = send_http(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri("/_host/invoke")
                .header(header::HOST, &host_header)
                .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
                .body(Full::new(invoke_body.clone()))
                .expect("req"),
        )
        .await;
        assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

        // 3. Valid login sets HttpOnly SameSite=Strict cookie + csrfToken.
        let login_ok_body = Bytes::from(json!({ "secret": secret }).to_string());
        let (login_st, login_hdrs, login_resp) = send_http(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri("/_host/auth/login")
                .header(header::HOST, &host_header)
                .header(header::ORIGIN, format!("http://{host_header}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(login_ok_body))
                .expect("req"),
        )
        .await;
        assert_eq!(login_st, StatusCode::OK);
        let set_cookie = login_hdrs
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("set-cookie");
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();
        let login_json: Value = serde_json::from_slice(&login_resp).expect("login json");
        let csrf = login_json["csrfToken"].as_str().expect("csrf").to_owned();

        // 4. Invoke without CSRF header is rejected with 403.
        let (no_csrf_st, _, _) = send_http(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri("/_host/invoke")
                .header(header::HOST, &host_header)
                .header(header::COOKIE, &cookie_pair)
                .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
                .body(Full::new(invoke_body.clone()))
                .expect("req"),
        )
        .await;
        assert_eq!(no_csrf_st, StatusCode::FORBIDDEN);

        // 5. Explicit typed remote allowlist denies local-OS-path, lifecycle, and unknown commands.
        for (cmd, params) in [
            ("open_node", json!({ "dataDir": "/tmp/escape" })),
            ("close_node", json!({ "nodeId": 1 })),
            ("close_accounts_workspace", json!({ "rootDir": "/tmp" })),
            (
                "export_space_content",
                json!({ "nodeId": 1, "spaceHex": "00".repeat(32), "destDir": "/etc/cron.d" }),
            ),
            (
                "export_recovery_card_file",
                json!({ "targetPath": "/tmp/pwn", "disallowedDataDir": "/nonexistent" }),
            ),
            ("future_unrecognized_admin_cmd", json!({})),
        ] {
            let blocked_body =
                encode_invoke_frame(&json!({ "command": cmd, "params": params }), None);
            let (deny_st, _, deny_bytes) = send_http(
                addr,
                Request::builder()
                    .method(Method::POST)
                    .uri("/_host/invoke")
                    .header(header::HOST, &host_header)
                    .header(header::ORIGIN, format!("http://{host_header}"))
                    .header(header::COOKIE, &cookie_pair)
                    .header(CSRF_HEADER_NAME, &csrf)
                    .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
                    .body(Full::new(blocked_body))
                    .expect("req"),
            )
            .await;
            assert_eq!(deny_st, StatusCode::OK, "cmd={cmd}");
            let header_len = usize::try_from(u32::from_be_bytes([
                deny_bytes[0],
                deny_bytes[1],
                deny_bytes[2],
                deny_bytes[3],
            ]))
            .expect("len");
            let deny_json: Value =
                serde_json::from_slice(&deny_bytes[4..4 + header_len]).expect("json");
            assert_eq!(deny_json["ok"], Value::Bool(false), "cmd={cmd}");
            assert_eq!(
                deny_json["code"],
                Value::String("PermissionDenied".to_owned()),
                "cmd={cmd} must fail closed with PermissionDenied"
            );
        }

        // 6. `open_accounts_workspace` with spoofed rootDir is pinned to server's data_dir.
        let ws_body = encode_invoke_frame(
            &json!({
                "command": "open_accounts_workspace",
                "params": { "rootDir": "/etc/spoofed-path" }
            }),
            None,
        );
        let (ws_st, _, ws_bytes) = send_http(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri("/_host/invoke")
                .header(header::HOST, &host_header)
                .header(header::ORIGIN, format!("http://{host_header}"))
                .header(header::COOKIE, &cookie_pair)
                .header(CSRF_HEADER_NAME, &csrf)
                .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
                .body(Full::new(ws_body))
                .expect("req"),
        )
        .await;
        assert_eq!(ws_st, StatusCode::OK);
        let ws_hlen = usize::try_from(u32::from_be_bytes([
            ws_bytes[0],
            ws_bytes[1],
            ws_bytes[2],
            ws_bytes[3],
        ]))
        .expect("len");
        let ws_json: Value = serde_json::from_slice(&ws_bytes[4..4 + ws_hlen]).expect("json");
        assert_eq!(ws_json["ok"], Value::Bool(true), "ws_json={ws_json}");
        assert_eq!(
            ws_json["result"]["rootDir"].as_str(),
            Some(data_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            ws_json["result"]["accounts"][0]["nodeState"]["kind"].as_str(),
            Some("open"),
            "active account node must open cleanly with operator key_file: {ws_json}"
        );

        // 7. Five consecutive wrong secrets trigger 429 Too Many Requests with Retry-After.
        for attempt in 0..5 {
            let bad_body = Bytes::from(json!({ "secret": "wrong-secret-attempt" }).to_string());
            let (st_bad, hdrs_bad, _) = send_http(
                addr,
                Request::builder()
                    .method(Method::POST)
                    .uri("/_host/auth/login")
                    .header(header::HOST, &host_header)
                    .header(header::ORIGIN, format!("http://{host_header}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(bad_body))
                    .expect("req"),
            )
            .await;
            if attempt < 4 {
                assert_eq!(st_bad, StatusCode::UNAUTHORIZED);
            } else {
                assert_eq!(st_bad, StatusCode::TOO_MANY_REQUESTS);
                assert!(hdrs_bad.get(header::RETRY_AFTER).is_some());
            }
        }

        // Clean shutdown.
        let _ = space_os::runtime_services::accounts::close_accounts_workspace(
            data_dir.to_string_lossy().into_owned(),
        )
        .await;
        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn static_path_resolver_blocks_traversal() {
        let base =
            std::env::temp_dir().join(format!("sk-headless-path-test-{}", std::process::id()));
        let web = base.join("web");
        std::fs::create_dir_all(&web).expect("mkdir");
        std::fs::write(base.join("secret.txt"), "topsecret").expect("write");
        let web_canon = std::fs::canonicalize(&web).expect("canon");

        assert!(resolve_safe_static_path(&web_canon, "../secret.txt").is_none());
        assert!(resolve_safe_static_path(&web_canon, "/etc/passwd").is_none());
        assert!(resolve_safe_static_path(&web_canon, "foo\0bar").is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}
