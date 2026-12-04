use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::{Value, json};
use space_os::runtime_services::error::{ClientError, ClientErrorCode};
use space_os::runtime_services::host::{self, parse_http_byte_range};
use space_os::runtime_services::host_dispatch::dispatch_host_command;
use space_os::runtime_services::model::{
    AppBundleFileInfo, FsMountInfo, LaunchedProcessInfo, OpenTargetInfo,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use url::Url;

use crate::http_proxy::{
    ProxyError, ProxyRequestSpec, TargetAuthorizer, execute_streaming_http_proxy,
};

pub const SPACEKERNEL_FRAME_MIME: &str = "application/x-spacekernel-frame";
pub const NATIVE_WORKER_SCRIPT_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'none'; child-src 'none'; connect-src 'none';";
const BOOT_ENTRY_PREFIX: &str = "/_spacekernel_boot_";
const WORKER_BOOT_PREFIX: &str = "/_spacekernel/worker-boot/";
const WORKER_PRELUDE_PREFIX: &str = "/_spacekernel/worker-prelude/";
const WORKER_ENTRY_PREFIX: &str = "/_spacekernel/worker-entry/";
const HOST_ASSET_ROUTE_PREFIX: &str = "/_spacekernel/host-asset/";
const FS_MEDIA_ROUTE_PREFIX: &str = "/_spacekernel/fs-media/";
const MAX_RPC_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
const RANGE_STREAM_CHUNK_BYTES: u64 = 1024 * 1024;
const MAX_PENDING_SRV_EVENTS: usize = 4096;

#[derive(Debug)]
struct StreamBodyError(String);

impl std::fmt::Display for StreamBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StreamBodyError {}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, StreamBodyError>;

#[derive(Clone, Debug)]
pub struct UiRpcOutput {
    pub value: Value,
    pub binary_key: Option<String>,
    pub binary: Option<Vec<u8>>,
}

impl UiRpcOutput {
    pub fn json(value: Value) -> Self {
        Self {
            value,
            binary_key: None,
            binary: None,
        }
    }

    pub fn with_binary(value: Value, binary_key: String, binary: Vec<u8>) -> Self {
        Self {
            value,
            binary_key: Some(binary_key),
            binary: Some(binary),
        }
    }
}

pub type UiRpcFuture = Pin<Box<dyn Future<Output = Result<UiRpcOutput, ClientError>> + Send>>;
pub type UiRpcCallback =
    Arc<dyn Fn(u64, String, Value, Option<String>, Option<Vec<u8>>) -> UiRpcFuture + Send + Sync>;

#[derive(Default)]
struct AllowedLoopbackPortsInner {
    active: HashSet<u16>,
    retired: HashSet<u16>,
}

/// Global allowlist of active per-PID loopback ports for WebView navigation & subframe gating.
/// Uses a single lock so `active` and `retired` remain atomically synchronized across threads.
#[derive(Default)]
pub struct AllowedLoopbackPorts {
    inner: RwLock<AllowedLoopbackPortsInner>,
}

impl AllowedLoopbackPorts {
    pub fn register(&self, port: u16) -> bool {
        let Ok(mut guard) = self.inner.write() else {
            return false;
        };
        if guard.active.contains(&port) || guard.retired.contains(&port) {
            return false;
        }
        guard.active.insert(port);
        guard.retired.insert(port);
        true
    }

    pub fn unregister(&self, port: u16) {
        // Teardown best-effort: always remove active port even if a prior thread poisoned the lock.
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.active.remove(&port);
    }

    pub fn is_active(&self, port: u16) -> bool {
        let Ok(guard) = self.inner.read() else {
            return false;
        };
        guard.active.contains(&port)
    }

    /// Returns true if `port` is currently active OR was ever registered (retired) in this
    /// host session. Fails closed (`true`) if the lock is poisoned so the HTTP proxy always
    /// rejects loopback ports when registry state is uncertain.
    pub fn is_known_or_retired(&self, port: u16) -> bool {
        let Ok(guard) = self.inner.read() else {
            return true;
        };
        guard.active.contains(&port) || guard.retired.contains(&port)
    }

    pub fn is_allowed_navigation_url(&self, url: &Url) -> bool {
        match url.scheme() {
            "tauri" => url.host_str() == Some("localhost"),
            "http" => match url.host_str() {
                Some("tauri.localhost") => true,
                Some("127.0.0.1") | Some("localhost") | Some("[::1]") => {
                    if let Some(port) = url.port() {
                        if cfg!(debug_assertions) && port == 1420 {
                            return true;
                        }
                        self.is_active(port)
                    } else {
                        false
                    }
                }
                _ => false,
            },
            "https" => url.host_str() == Some("tauri.localhost"),
            "about" => url.as_str() == "about:blank",
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchedProcessSummary {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: String,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub personal_space_hex: String,
    pub name: BTreeMap<String, String>,
    pub icon_data_url: Option<String>,
    pub ui_kit: bool,
    pub launch_type: String,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub mounts: Vec<FsMountInfo>,
    pub capabilities: Vec<String>,
    pub http_hosts: Vec<String>,
}

impl From<&LaunchedProcessInfo> for LaunchedProcessSummary {
    fn from(p: &LaunchedProcessInfo) -> Self {
        Self {
            pid: p.pid,
            ppid: p.ppid,
            kind: match p.kind {
                space_os::runtime_services::model::ProcessKindInfo::Gui => "gui".to_owned(),
                space_os::runtime_services::model::ProcessKindInfo::Service => "service".to_owned(),
            },
            app_id: p.app_id.clone(),
            source_space_hex: p.source_space_hex.clone(),
            personal_space_hex: p.personal_space_hex.clone(),
            name: p.name.clone(),
            icon_data_url: p.icon_data_url.clone(),
            ui_kit: p.ui_kit,
            launch_type: match p.launch_type {
                space_os::runtime_services::model::LaunchTypeKind::Singleton => {
                    "singleton".to_owned()
                }
                space_os::runtime_services::model::LaunchTypeKind::Specified => {
                    "specified".to_owned()
                }
                space_os::runtime_services::model::LaunchTypeKind::Multiton => {
                    "multiton".to_owned()
                }
            },
            tree_hash_hex: p.tree_hash_hex.clone(),
            entry_path: p.entry_path.clone(),
            mounts: p.mounts.clone(),
            capabilities: p.capabilities.clone(),
            http_hosts: p.http_hosts.clone(),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum BootPhase {
    AwaitingEntry,
    AwaitingSdk,
    Ready,
}

#[derive(Clone)]
pub struct OriginDesignState {
    pub tokens: BTreeMap<String, String>,
    pub is_dark: bool,
    pub env: Value,
}

pub struct LocalOriginConfig {
    pub node_id: u64,
    pub process: LaunchedProcessInfo,
    pub launch_target: Option<OpenTargetInfo>,
    pub frame_ancestors: String,
    pub sdk_js_bytes: Vec<u8>,
    pub ui_kit_css_bytes: Option<Vec<u8>>,
    pub worker_prelude_js: Option<Vec<u8>>,
    pub design: OriginDesignState,
    pub ui_rpc: UiRpcCallback,
    pub http_auth: TargetAuthorizer,
}

#[derive(Clone, Debug)]
enum OriginWsEvent {
    Text(String),
    Binary(Bytes),
}

#[derive(Default)]
struct OrderedSrvHub {
    subscribers: Vec<mpsc::UnboundedSender<OriginWsEvent>>,
    pending_before_connect: VecDeque<OriginWsEvent>,
}

impl OrderedSrvHub {
    fn push(&mut self, event: OriginWsEvent) {
        self.subscribers.retain(|tx| !tx.is_closed());
        if self.subscribers.is_empty() {
            if self.pending_before_connect.len() >= MAX_PENDING_SRV_EVENTS {
                drop(self.pending_before_connect.pop_front());
            }
            self.pending_before_connect.push_back(event);
            return;
        }
        self.subscribers.retain(|tx| tx.send(event.clone()).is_ok());
    }

    fn subscribe(&mut self) -> mpsc::UnboundedReceiver<OriginWsEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        while let Some(buffered) = self.pending_before_connect.pop_front() {
            if tx.send(buffered).is_err() {
                break;
            }
        }
        self.subscribers.push(tx);
        rx
    }
}

struct ServerInner {
    node_id: u64,
    pid: u64,
    port: u16,
    is_worker: bool,
    ports: Arc<AllowedLoopbackPorts>,
    summary: LaunchedProcessSummary,
    launch_target: Option<OpenTargetInfo>,
    entry_rel: String,
    entry_html: String,
    ui_kit: bool,
    capabilities: RwLock<Vec<String>>,
    mounts: RwLock<Vec<FsMountInfo>>,
    files_by_rel_path: HashMap<String, AppBundleFileInfo>,
    sdk_js_bytes: Vec<u8>,
    ui_kit_css_bytes: Option<Vec<u8>>,
    worker_prelude_js: Option<Vec<u8>>,
    worker_attach_nonce: Option<String>,
    frame_ancestors: String,
    boot_secret: String,
    sdk_boot_secret: String,
    rpc_token: String,
    media_token: String,
    csp_header: HeaderValue,
    boot_phase: Mutex<BootPhase>,
    design: RwLock<OriginDesignState>,
    events_tx: broadcast::Sender<OriginWsEvent>,
    srv_hub: Mutex<OrderedSrvHub>,
    pkg_manage_connections: Mutex<HashSet<String>>,
    ui_rpc: UiRpcCallback,
    http_auth: TargetAuthorizer,
    http_cancel_tx: Mutex<watch::Sender<bool>>,
    shutdown_rx: watch::Receiver<bool>,
}

pub struct LocalOriginServerHandle {
    pub pid: u64,
    pub port: u16,
    pub origin: String,
    pub launch_url: String,
    pub is_worker: bool,
    pub worker_prelude_url: Option<String>,
    pub worker_entry_url: Option<String>,
    pub worker_attach_nonce: Option<String>,
    pub summary: LaunchedProcessSummary,
    inner: Arc<ServerInner>,
    ports: Arc<AllowedLoopbackPorts>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

const SAFE_DISPLAY_ENV_KEYS: &[&str] = &[
    "locale",
    "isDark",
    "pointer",
    "compactHost",
    "uiScale",
    "uiScaleMode",
    "uiScalePct",
    "viewportWidth",
    "viewportHeight",
];

const SPACE_ENV_KEYS: &[&str] = &[
    "activeSpace",
    "spaceHex",
    "spaceName",
    "spaceRole",
    "canWriteSpace",
    "isPersonalSpace",
];

pub(crate) fn parse_fs_mounts(val: &Value) -> Option<Vec<FsMountInfo>> {
    let arr = val.as_array()?;
    let mut out = Vec::new();
    for item in arr {
        let mount_point = item
            .get("mountPoint")
            .or_else(|| item.get("mount_point"))
            .and_then(Value::as_str)?
            .to_owned();
        let readonly = item
            .get("readonly")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let source = item
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        out.push(FsMountInfo {
            mount_point,
            readonly,
            source,
        });
    }
    Some(out)
}

pub(crate) fn filter_env_for_process(
    raw_env: &Value,
    caps: &[String],
    mounts: &[FsMountInfo],
    personal_space_hex: &str,
) -> (Value, bool) {
    let mut out = serde_json::Map::new();
    let src = raw_env.as_object();
    let has_cap = |cap: &str| caps.iter().any(|c| c == cap);

    if let Some(map) = src {
        for key in SAFE_DISPLAY_ENV_KEYS {
            if let Some(v) = map.get(*key) {
                out.insert((*key).to_owned(), v.clone());
            }
        }
    }

    let can_read_spaces = has_cap("srv:connect:kernel.spaces.read@1")
        || has_cap("srv:connect:kernel.domains.all.read@1");
    if can_read_spaces {
        if let Some(map) = src {
            for key in SPACE_ENV_KEYS {
                if let Some(v) = map.get(*key) {
                    out.insert((*key).to_owned(), v.clone());
                }
            }
        }
    } else {
        out.insert("activeSpace".to_owned(), Value::Null);
    }

    let can_read_identity = can_read_spaces
        || has_cap("srv:connect:kernel.domains.read@1")
        || has_cap("srv:connect:kernel.domains.governance@1")
        || has_cap("srv:connect:kernel.host.node@1");
    if can_read_identity && let Some(v) = src.and_then(|m| m.get("userHex")) {
        out.insert("userHex".to_owned(), v.clone());
    }

    let has_space_mount = mounts
        .iter()
        .any(|m| m.mount_point == "/spaces" || m.mount_point.starts_with("/spaces/"));
    let include_personal_space_hex =
        (can_read_spaces || has_space_mount) && !personal_space_hex.is_empty();
    if include_personal_space_hex {
        out.insert(
            "personalSpaceHex".to_owned(),
            Value::String(personal_space_hex.to_owned()),
        );
    }

    let can_read_prefs = has_cap("srv:connect:kernel.host.prefs.read@1")
        || has_cap("srv:connect:kernel.host.prefs.write@1");
    if can_read_prefs && let Some(v) = src.and_then(|m| m.get("surfacePrefs")) {
        out.insert("surfacePrefs".to_owned(), v.clone());
    }

    let can_read_assets = has_cap("srv:connect:kernel.host.assets.read@1")
        || has_cap("srv:connect:kernel.host.assets.write@1");
    if can_read_assets {
        if let Some(v) = src.and_then(|m| m.get("hostAssets")) {
            out.insert("hostAssets".to_owned(), v.clone());
        } else {
            out.insert("hostAssets".to_owned(), json!({}));
        }
    } else {
        out.insert("hostAssets".to_owned(), json!({}));
    }

    let can_read_storage = has_cap("srv:connect:kernel.host.storage@1")
        || has_cap("srv:connect:kernel.host.prefs.read@1");
    if can_read_storage && let Some(v) = src.and_then(|m| m.get("storagePersistence")) {
        out.insert("storagePersistence".to_owned(), v.clone());
    }

    (Value::Object(out), include_personal_space_hex)
}

impl LocalOriginServerHandle {
    pub fn capabilities(&self) -> Vec<String> {
        self.inner
            .capabilities
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn update_permissions(&self, mounts: Vec<FsMountInfo>, capabilities: Vec<String>) {
        if let Ok(mut guard) = self.inner.mounts.write() {
            *guard = mounts;
        }
        if let Ok(mut guard) = self.inner.capabilities.write() {
            *guard = capabilities;
        }
    }

    pub fn update_mounts(&self, mounts: Vec<FsMountInfo>) {
        if let Ok(mut guard) = self.inner.mounts.write() {
            *guard = mounts;
        }
    }

    pub fn update_design(&self, design: OriginDesignState) {
        let caps = self
            .inner
            .capabilities
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mounts = self
            .inner
            .mounts
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let (filtered_env, _) = filter_env_for_process(
            &design.env,
            &caps,
            &mounts,
            &self.inner.summary.personal_space_hex,
        );
        {
            let Ok(mut guard) = self.inner.design.write() else {
                return;
            };
            *guard = design.clone();
        }
        if self.is_worker {
            return;
        }
        self.push_event(
            "host-update",
            json!({
                "meta": {
                    "tokens": design.tokens,
                    "env": filtered_env,
                },
            }),
        );
    }

    pub fn push_event(&self, event_name: &str, extra: Value) {
        let mut obj = match extra {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        obj.insert("event".to_owned(), Value::String(event_name.to_owned()));
        if let Ok(encoded) = serde_json::to_string(&Value::Object(obj)) {
            drop(self.inner.events_tx.send(OriginWsEvent::Text(encoded)));
        }
    }

    pub fn push_binary_event(
        &self,
        event_name: &str,
        extra: Value,
        binary_key: &str,
        payload: &[u8],
    ) {
        let mut obj = match extra {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        obj.insert("event".to_owned(), Value::String(event_name.to_owned()));
        obj.insert("binaryKey".to_owned(), Value::String(binary_key.to_owned()));
        if let Ok(frame) = encode_spacekernel_frame(&Value::Object(obj), payload) {
            drop(
                self.inner
                    .events_tx
                    .send(OriginWsEvent::Binary(Bytes::from(frame))),
            );
        }
    }

    /// Pushes an ordered `/srv` text event on a dedicated per-subscriber mpsc queue
    /// separate from the lossy `fs-watch` broadcast ring so `/srv` streams never drop frames.
    pub fn push_srv_event(&self, extra: Value) {
        let mut obj = match extra {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        obj.insert("event".to_owned(), Value::String("srv-event".to_owned()));
        if let Ok(encoded) = serde_json::to_string(&Value::Object(obj)) {
            let mut hub = self.inner.srv_hub.lock().unwrap_or_else(|e| e.into_inner());
            hub.push(OriginWsEvent::Text(encoded));
        }
    }

    /// Pushes an ordered `/srv` binary event frame on the dedicated per-subscriber mpsc queue.
    pub fn push_srv_binary_event(&self, extra: Value, binary_key: &str, payload: &[u8]) {
        let mut obj = match extra {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        obj.insert("event".to_owned(), Value::String("srv-event".to_owned()));
        obj.insert("binaryKey".to_owned(), Value::String(binary_key.to_owned()));
        if let Ok(frame) = encode_spacekernel_frame(&Value::Object(obj), payload) {
            let mut hub = self.inner.srv_hub.lock().unwrap_or_else(|e| e.into_inner());
            hub.push(OriginWsEvent::Binary(Bytes::from(frame)));
        }
    }

    /// Immediately aborts all active outbound HTTP/SSE streams for this PID and rotates
    /// the watch channel so subsequent authorized requests can proceed cleanly.
    pub fn abort_active_http_streams(&self) {
        // Teardown/revocation best-effort: always abort active streams even if lock was poisoned.
        let mut guard = self
            .inner
            .http_cancel_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.send_replace(true);
        let (next_tx, _) = watch::channel(false);
        *guard = next_tx;
    }

    pub fn shutdown(self) {
        self.shutdown_tx.send_replace(true);
        self.abort_active_http_streams();
        self.task.abort();
        self.ports.unregister(self.port);
    }
}

fn mint_random_256bit_hex() -> Result<String, ClientError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| ClientError::internal(format!("CSPRNG failure: {e}")))?;
    Ok(hex::encode(buf))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn normalize_rel(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('/');
    trimmed.strip_prefix("app/").unwrap_or(trimmed).to_owned()
}

fn dir_of(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(idx) => &rel[..idx],
        None => "",
    }
}

fn is_safe_css_token_key(key: &str) -> bool {
    key.starts_with("--ui-")
        && key.len() > 5
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_safe_css_value(val: &str) -> bool {
    !val.is_empty()
        && !val
            .bytes()
            .any(|b| matches!(b, b';' | b'{' | b'}' | b'<' | b'>'))
}

fn render_design_tokens_css(tokens: &BTreeMap<String, String>, is_dark: bool) -> String {
    let mut out = String::from(":root {\n");
    out.push_str(if is_dark {
        "  color-scheme: dark;\n"
    } else {
        "  color-scheme: light;\n"
    });
    out.push_str("  font-size: calc(16px * var(--ui-scale, 1));\n");
    for (k, v) in tokens {
        if is_safe_css_token_key(k) && is_safe_css_value(v) {
            out.push_str("  ");
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push_str(";\n");
        }
    }
    out.push('}');
    out
}

fn find_head_close_after_open(html: &str, open_start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    for (offset, &ch) in bytes.iter().enumerate().skip(open_start + 1) {
        if let Some(q) = quote {
            if ch == b'>' || ch == b'<' {
                return None;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            quote = Some(ch);
        } else if ch == b'<' {
            return None;
        } else if ch == b'>' {
            return Some(offset);
        }
    }
    None
}

fn find_open_head_tag_end(raw_html: &str) -> Option<usize> {
    let lower = raw_html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rel_lt = lower[pos..].find('<')?;
        let idx = pos + rel_lt;
        if lower[idx..].starts_with("<!--") {
            let close_rel = lower[idx + 4..].find("-->")?;
            pos = idx + 4 + close_rel + 3;
            continue;
        }
        if lower[idx..].starts_with("<head") {
            let after_idx = idx + "<head".len();
            let is_tag_boundary = bytes
                .get(after_idx)
                .is_some_and(|b| matches!(b, b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c'));
            if is_tag_boundary
                && let Some(end) = find_head_close_after_open(raw_html, idx)
                && raw_html.as_bytes().get(end.saturating_sub(1)) != Some(&b'/')
            {
                return Some(end);
            }
        }
        pos = idx + 1;
    }
    None
}

fn inject_minimal_origin_head(
    raw_html: &str,
    sdk_boot_secret: &str,
    include_ui_kit: bool,
) -> String {
    let mut tags = String::new();
    if include_ui_kit {
        tags.push_str(r#"<link rel="stylesheet" href="/_spacekernel/ui.css">"#);
    }
    tags.push_str(
        r#"<link id="spacekernel-tokens-link" rel="stylesheet" href="/_spacekernel/tokens.css">"#,
    );
    tags.push_str(&format!(
        r#"<script src="/s/{sdk_boot_secret}/spacekernel.js"></script>"#
    ));

    if let Some(end) = find_open_head_tag_end(raw_html) {
        let mut out = String::with_capacity(raw_html.len() + tags.len());
        out.push_str(&raw_html[..=end]);
        out.push_str(&tags);
        out.push_str(&raw_html[end + 1..]);
        return out;
    }
    format!("<!doctype html><html><head>{tags}</head><body>{raw_html}</body></html>")
}

pub fn encode_spacekernel_frame(header: &Value, payload: &[u8]) -> Result<Vec<u8>, ClientError> {
    let header_bytes =
        serde_json::to_vec(header).map_err(|e| ClientError::internal(e.to_string()))?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| ClientError::invalid_input("RPC frame header exceeds 4 GiB"))?;
    let mut out = Vec::with_capacity(4 + header_bytes.len() + payload.len());
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_spacekernel_frame(bytes: &[u8]) -> Result<(Value, Vec<u8>), ClientError> {
    if bytes.len() < 4 {
        return Err(ClientError::invalid_input(
            "truncated spacekernel binary frame",
        ));
    }
    let meta_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if 4usize.saturating_add(meta_len) > bytes.len() {
        return Err(ClientError::invalid_input(
            "invalid spacekernel binary frame length",
        ));
    }
    let header: Value = serde_json::from_slice(&bytes[4..4 + meta_len])
        .map_err(|e| ClientError::invalid_input(format!("invalid binary frame header: {e}")))?;
    if !header.is_object() {
        return Err(ClientError::invalid_input(
            "binary frame header must be JSON object",
        ));
    }
    Ok((header, bytes[4 + meta_len..].to_vec()))
}

pub async fn start_local_origin_server(
    ports: Arc<AllowedLoopbackPorts>,
    config: LocalOriginConfig,
) -> Result<LocalOriginServerHandle, ClientError> {
    let mut chosen: Option<(TcpListener, u16)> = None;
    for _ in 0..24 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| ClientError::internal(format!("bind LocalOriginServer: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| ClientError::internal(format!("local_addr: {e}")))?
            .port();
        if ports.register(port) {
            chosen = Some((listener, port));
            break;
        }
    }
    let (listener, port) = chosen.ok_or_else(|| {
        ClientError::internal("failed to allocate exclusive loopback port for LocalOriginServer")
    })?;

    let boot_secret = mint_random_256bit_hex()?;
    let sdk_boot_secret = mint_random_256bit_hex()?;
    let rpc_token = mint_random_256bit_hex()?;
    let media_token = mint_random_256bit_hex()?;
    let summary = LaunchedProcessSummary::from(&config.process);

    let mut files_by_rel_path = HashMap::new();
    let entry_rel = normalize_rel(&config.process.entry_path);
    let entry_dir = dir_of(&entry_rel).to_owned();
    for f in config.process.app_files {
        let clean = normalize_rel(&f.path);
        if clean.is_empty() {
            continue;
        }
        if !entry_dir.is_empty()
            && let Some(stripped) = clean.strip_prefix(&format!("{entry_dir}/"))
        {
            files_by_rel_path.insert(stripped.to_owned(), f.clone());
        }
        files_by_rel_path.insert(clean, f);
    }

    let frame_ancestors = config.frame_ancestors.trim();
    if frame_ancestors.is_empty()
        || frame_ancestors
            .bytes()
            .any(|b| b == b';' || b == b',' || b < 0x20 || b == 0x7f)
    {
        ports.unregister(port);
        return Err(ClientError::invalid_input(
            "invalid frame_ancestors CSP directive value",
        ));
    }

    let csp_raw = format!(
        "default-src 'self'; base-uri 'none'; form-action 'none'; \
         script-src 'self' 'wasm-unsafe-eval' blob:; \
         style-src 'self' 'unsafe-inline' blob:; \
         img-src 'self' data: blob:; \
         font-src 'self' data: blob:; \
         media-src 'self' data: blob:; \
         connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; \
         frame-ancestors {frame_ancestors}; \
         frame-src 'none'; \
         object-src 'none';"
    );
    let csp_header = match HeaderValue::from_str(&csp_raw) {
        Ok(val) => val,
        Err(err) => {
            ports.unregister(port);
            return Err(ClientError::invalid_input(format!(
                "invalid local origin CSP header: {err}"
            )));
        }
    };

    let (events_tx, _) = broadcast::channel(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (http_cancel_tx, _) = watch::channel(false);
    let is_worker = config.worker_prelude_js.is_some();
    let worker_attach_nonce = if is_worker {
        Some(mint_random_256bit_hex()?)
    } else {
        None
    };

    let inner = Arc::new(ServerInner {
        node_id: config.node_id,
        pid: config.process.pid,
        port,
        is_worker,
        ports: Arc::clone(&ports),
        summary: summary.clone(),
        launch_target: config.launch_target,
        entry_rel: entry_rel.clone(),
        entry_html: config.process.entry_html,
        ui_kit: config.process.ui_kit,
        capabilities: RwLock::new(config.process.capabilities),
        mounts: RwLock::new(config.process.mounts),
        files_by_rel_path,
        sdk_js_bytes: config.sdk_js_bytes,
        ui_kit_css_bytes: config.ui_kit_css_bytes,
        worker_prelude_js: config.worker_prelude_js,
        worker_attach_nonce: worker_attach_nonce.clone(),
        frame_ancestors: frame_ancestors.to_owned(),
        boot_secret: boot_secret.clone(),
        sdk_boot_secret: sdk_boot_secret.clone(),
        rpc_token,
        media_token,
        csp_header,
        boot_phase: Mutex::new(BootPhase::AwaitingEntry),
        design: RwLock::new(config.design),
        events_tx,
        srv_hub: Mutex::new(OrderedSrvHub::default()),
        pkg_manage_connections: Mutex::new(HashSet::new()),
        ui_rpc: config.ui_rpc,
        http_auth: config.http_auth,
        http_cancel_tx: Mutex::new(http_cancel_tx),
        shutdown_rx: shutdown_rx.clone(),
    });

    let loop_inner = Arc::clone(&inner);
    let mut loop_shutdown = shutdown_rx;
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = loop_shutdown.changed() => {
                    if changed.is_err() || *loop_shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let conn_inner = Arc::clone(&loop_inner);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let req_inner = Arc::clone(&conn_inner);
                            async move { Ok::<_, std::convert::Infallible>(handle_request(req_inner, req).await) }
                        });
                        drop(
                            http1::Builder::new()
                                .serve_connection(io, svc)
                                .with_upgrades()
                                .await,
                        );
                    });
                }
            }
        }
    });

    let origin = format!("http://127.0.0.1:{port}");
    let (launch_url, worker_prelude_url, worker_entry_url) = if is_worker {
        let normalized_entry = if entry_rel.is_empty() {
            "worker.js".to_owned()
        } else {
            entry_rel
        };
        (
            format!("{origin}{WORKER_BOOT_PREFIX}{boot_secret}"),
            Some(format!(
                "{origin}{WORKER_PRELUDE_PREFIX}{sdk_boot_secret}.js"
            )),
            Some(format!(
                "{origin}{WORKER_ENTRY_PREFIX}{sdk_boot_secret}/{normalized_entry}"
            )),
        )
    } else {
        (
            format!("{origin}{BOOT_ENTRY_PREFIX}{boot_secret}"),
            None,
            None,
        )
    };

    Ok(LocalOriginServerHandle {
        pid: inner.pid,
        port,
        origin,
        launch_url,
        is_worker,
        worker_prelude_url,
        worker_entry_url,
        worker_attach_nonce,
        summary,
        inner,
        ports,
        shutdown_tx,
        task,
    })
}

fn is_allowed_host(port: u16, headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return false;
    };
    host == format!("127.0.0.1:{port}")
        || host == format!("localhost:{port}")
        || host == format!("[::1]:{port}")
}

fn is_allowed_origin(port: u16, headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return false;
    };
    origin == format!("http://127.0.0.1:{port}")
        || origin == format!("http://localhost:{port}")
        || origin == format!("http://[::1]:{port}")
}

fn apply_security_headers(inner: &ServerInner, headers: &mut HeaderMap) {
    headers.insert(header::CONTENT_SECURITY_POLICY, inner.csp_header.clone());
    headers.insert("origin-agent-cluster", HeaderValue::from_static("?1"));
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn status_response(inner: &ServerInner, status: StatusCode, body: &str) -> Response<BoxBody> {
    let mut res = Response::new(full_body(body.as_bytes().to_vec()));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    res
}

fn json_response(inner: &ServerInner, payload: &Value) -> Response<BoxBody> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut res = Response::new(full_body(bytes));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    res
}

async fn read_body_limited(
    body: Incoming,
    limit: usize,
) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    let mut collected = Vec::new();
    let mut stream = body;
    while let Some(frame_res) = stream.frame().await {
        let frame = frame_res.map_err(|_| (StatusCode::BAD_REQUEST, "failed reading body"))?;
        if let Ok(data) = frame.into_data() {
            if collected.len().saturating_add(data.len()) > limit {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds limit"));
            }
            collected.extend_from_slice(&data);
        }
    }
    Ok(collected)
}

async fn handle_request(inner: Arc<ServerInner>, req: Request<Incoming>) -> Response<BoxBody> {
    if *inner.shutdown_rx.borrow() {
        return status_response(&inner, StatusCode::SERVICE_UNAVAILABLE, "server closed");
    }
    if !is_allowed_host(inner.port, req.headers()) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden host");
    }
    if req.method() == Method::OPTIONS {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden");
    }

    let path = req.uri().path().to_owned();

    if inner.is_worker {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return status_response(&inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(secret) = path.strip_prefix(WORKER_BOOT_PREFIX) {
            return handle_worker_boot_document(&inner, req.method(), secret);
        }
        if let Some(rest) = path.strip_prefix(WORKER_PRELUDE_PREFIX) {
            return handle_worker_prelude(&inner, req.method(), rest);
        }
        if let Some(rest) = path.strip_prefix(WORKER_ENTRY_PREFIX) {
            return handle_worker_entry_module(&inner, req.method(), rest);
        }
        return status_response(&inner, StatusCode::NOT_FOUND, "not found");
    }

    if path == "/_spacekernel/rpc" {
        return handle_rpc(inner, req).await;
    }
    if path == "/_spacekernel/http/proxy" {
        return handle_http_proxy(inner, req).await;
    }
    if path == "/_spacekernel/events" {
        return handle_events_ws(inner, req);
    }

    if req.method() != Method::GET && req.method() != Method::HEAD {
        return status_response(&inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    if path == "/_spacekernel/tokens.css" {
        let css = {
            let Ok(d) = inner.design.read() else {
                return status_response(
                    &inner,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "design state lock poisoned",
                );
            };
            render_design_tokens_css(&d.tokens, d.is_dark)
        };
        let mut res = Response::new(full_body(css.into_bytes()));
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        );
        apply_security_headers(&inner, res.headers_mut());
        return res;
    }

    if path == "/_spacekernel/ui.css" {
        let bytes = inner.ui_kit_css_bytes.clone().unwrap_or_default();
        let mut res = Response::new(full_body(bytes));
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        );
        apply_security_headers(&inner, res.headers_mut());
        return res;
    }

    if let Some(secret) = path.strip_prefix(BOOT_ENTRY_PREFIX) {
        return handle_boot_document(&inner, req.method(), secret);
    }

    if path.starts_with("/s/") {
        return handle_boot_sdk(&inner, req.method(), &path);
    }

    if let Some(rest) = path.strip_prefix(HOST_ASSET_ROUTE_PREFIX) {
        return handle_host_asset_media(inner, req, rest).await;
    }

    if let Some(rest) = path.strip_prefix(FS_MEDIA_ROUTE_PREFIX) {
        return handle_fs_media(inner, req, rest).await;
    }

    handle_static_asset(&inner, &req, &path)
}

fn handle_worker_boot_document(
    inner: &ServerInner,
    method: &Method,
    provided_secret: &str,
) -> Response<BoxBody> {
    if method != Method::GET {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    {
        let Ok(mut phase) = inner.boot_phase.lock() else {
            return status_response(
                inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "boot phase lock poisoned",
            );
        };
        if provided_secret.is_empty()
            || provided_secret.contains('/')
            || *phase != BootPhase::AwaitingEntry
            || !constant_time_eq(provided_secret, &inner.boot_secret)
        {
            return status_response(inner, StatusCode::FORBIDDEN, "forbidden");
        }
        *phase = BootPhase::Ready;
    }

    let Ok(boot_nonce) = mint_random_256bit_hex() else {
        return status_response(inner, StatusCode::INTERNAL_SERVER_ERROR, "nonce error");
    };
    let attach_nonce = inner.worker_attach_nonce.as_deref().unwrap_or("");
    let attach_nonce_json =
        serde_json::to_string(attach_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    let worker_boot_csp = format!(
        "default-src 'none'; script-src 'nonce-{boot_nonce}'; worker-src 'self'; child-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors {};",
        inner.frame_ancestors
    );
    let html = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"></head><body><script nonce="{boot_nonce}">
(function(){{
  const attachNonce = {attach_nonce_json};
  const ch = new MessageChannel();
  const ctrlPort = ch.port1;
  let activeWorker = null;
  ctrlPort.onmessage = function(ev) {{
    const msg = ev && ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'spacekernel:worker-terminate') {{
      if (activeWorker) {{
        try {{ activeWorker.terminate(); }} catch (_) {{}}
        activeWorker = null;
      }}
      try {{ ctrlPort.close(); }} catch (_) {{}}
      return;
    }}
    if (msg.type === 'spacekernel:worker-start') {{
      try {{
        if (activeWorker) {{
          try {{ activeWorker.terminate(); }} catch (_) {{}}
        }}
        if (typeof msg.preludeUrl !== 'string' || !msg.preludeUrl) {{
          throw new Error('missing worker preludeUrl');
        }}
        const worker = new Worker(msg.preludeUrl, {{ type: 'module', name: 'spacekernel-worker' }});
        activeWorker = worker;
        worker.onerror = function(err) {{
          try {{ ctrlPort.postMessage({{ type: 'spacekernel:worker-error', message: (err && err.message) || 'worker error' }}); }} catch (_) {{}}
        }};
        worker.postMessage({{
          type: 'spacekernel:worker-init',
          port: msg.rpcPort,
          meta: msg.meta || {{}},
          entryUrl: msg.entryUrl || '',
        }}, [msg.rpcPort]);
      }} catch (err) {{
        try {{ ctrlPort.postMessage({{ type: 'spacekernel:worker-error', message: err && err.message ? err.message : String(err) }}); }} catch (_) {{}}
      }}
    }}
  }};
  ctrlPort.start();
  window.parent.postMessage({{ type: 'spacekernel:worker-attach', attachNonce: attachNonce }}, '*', [ch.port2]);
}})();
</script></body></html>"#
    );

    let mut res = Response::new(full_body(html.into_bytes()));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    if let Ok(csp) = HeaderValue::from_str(&worker_boot_csp) {
        res.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    res
}

fn handle_worker_prelude(inner: &ServerInner, method: &Method, rest: &str) -> Response<BoxBody> {
    if method != Method::GET && method != Method::HEAD {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let Some(secret) = rest.strip_suffix(".js") else {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    };
    if secret.contains('/') || !constant_time_eq(secret, &inner.sdk_boot_secret) {
        return status_response(inner, StatusCode::FORBIDDEN, "forbidden");
    }
    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        inner.worker_prelude_js.clone().unwrap_or_default()
    };
    let mut res = Response::new(full_body(body));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(NATIVE_WORKER_SCRIPT_CSP),
    );
    res
}

fn handle_worker_entry_module(
    inner: &ServerInner,
    method: &Method,
    rest: &str,
) -> Response<BoxBody> {
    if method != Method::GET && method != Method::HEAD {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let Some((secret, rel_raw)) = rest.split_once('/') else {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    };
    if !constant_time_eq(secret, &inner.sdk_boot_secret) {
        return status_response(inner, StatusCode::FORBIDDEN, "forbidden");
    }
    if rel_raw.is_empty() || rel_raw.contains("..") || rel_raw.contains('\0') {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    }
    let rel = rel_raw.trim_start_matches('/');
    let expected_entry = if inner.entry_rel.is_empty() {
        "worker.js"
    } else {
        inner.entry_rel.as_str()
    };

    let (bytes, mime): (Vec<u8>, String) = if rel == expected_entry {
        (
            inner.entry_html.as_bytes().to_vec(),
            "text/javascript; charset=utf-8".to_owned(),
        )
    } else if let Some(file) = inner.files_by_rel_path.get(rel) {
        let lower_mime = file.mime.to_ascii_lowercase();
        if lower_mime.starts_with("text/html")
            || lower_mime.starts_with("application/xhtml+xml")
            || lower_mime.starts_with("image/svg+xml")
        {
            return status_response(inner, StatusCode::FORBIDDEN, "forbidden worker asset");
        }
        let mime = if file.mime.is_empty() {
            if rel.ends_with(".wasm") {
                "application/wasm".to_owned()
            } else {
                "text/javascript; charset=utf-8".to_owned()
            }
        } else {
            file.mime.clone()
        };
        (file.bytes.clone(), mime)
    } else {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    };

    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        bytes
    };
    let mut res = Response::new(full_body(body));
    if let Ok(ct) = HeaderValue::from_str(&mime) {
        res.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    apply_security_headers(inner, res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(NATIVE_WORKER_SCRIPT_CSP),
    );
    res
}

fn handle_boot_document(
    inner: &ServerInner,
    method: &Method,
    provided_secret: &str,
) -> Response<BoxBody> {
    if method != Method::GET {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    {
        let Ok(mut phase) = inner.boot_phase.lock() else {
            return status_response(
                inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "boot phase lock poisoned",
            );
        };
        if provided_secret.is_empty()
            || provided_secret.contains('/')
            || *phase != BootPhase::AwaitingEntry
            || !constant_time_eq(provided_secret, &inner.boot_secret)
        {
            return status_response(inner, StatusCode::FORBIDDEN, "forbidden");
        }
        *phase = BootPhase::AwaitingSdk;
    }
    let html = inject_minimal_origin_head(
        &inner.entry_html,
        &inner.sdk_boot_secret,
        inner.ui_kit && inner.ui_kit_css_bytes.is_some(),
    );
    let mut res = Response::new(full_body(html.into_bytes()));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    res
}

fn handle_boot_sdk(inner: &ServerInner, method: &Method, path: &str) -> Response<BoxBody> {
    if method != Method::GET {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    {
        let Ok(mut phase) = inner.boot_phase.lock() else {
            return status_response(
                inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "boot phase lock poisoned",
            );
        };
        if segments.len() != 3
            || segments[0] != "s"
            || segments[2] != "spacekernel.js"
            || *phase != BootPhase::AwaitingSdk
            || !constant_time_eq(segments[1], &inner.sdk_boot_secret)
        {
            return status_response(inner, StatusCode::FORBIDDEN, "forbidden");
        }
        *phase = BootPhase::Ready;
    }

    let Ok(caps) = inner.capabilities.read().map(|g| g.clone()) else {
        return status_response(
            inner,
            StatusCode::INTERNAL_SERVER_ERROR,
            "capability state lock poisoned",
        );
    };
    let Ok(mounts) = inner.mounts.read().map(|g| g.clone()) else {
        return status_response(
            inner,
            StatusCode::INTERNAL_SERVER_ERROR,
            "mount state lock poisoned",
        );
    };
    let Ok(design) = inner.design.read().map(|g| g.clone()) else {
        return status_response(
            inner,
            StatusCode::INTERNAL_SERVER_ERROR,
            "design state lock poisoned",
        );
    };

    let (env, include_personal_space_hex) = filter_env_for_process(
        &design.env,
        &caps,
        &mounts,
        &inner.summary.personal_space_hex,
    );

    let mut meta_obj = serde_json::Map::new();
    meta_obj.insert("abiVersion".to_owned(), json!(1));
    meta_obj.insert("pid".to_owned(), json!(inner.pid));
    meta_obj.insert("ppid".to_owned(), json!(inner.summary.ppid));
    meta_obj.insert("appId".to_owned(), json!(inner.summary.app_id));
    meta_obj.insert(
        "sourceSpaceHex".to_owned(),
        json!(inner.summary.source_space_hex),
    );
    if include_personal_space_hex {
        meta_obj.insert(
            "personalSpaceHex".to_owned(),
            json!(inner.summary.personal_space_hex),
        );
    }
    meta_obj.insert("name".to_owned(), json!(inner.summary.name));
    meta_obj.insert("iconDataUrl".to_owned(), json!(inner.summary.icon_data_url));
    meta_obj.insert("kind".to_owned(), json!(inner.summary.kind));
    meta_obj.insert("mounts".to_owned(), json!(mounts));
    meta_obj.insert("capabilities".to_owned(), json!(caps));
    meta_obj.insert("tokens".to_owned(), json!(design.tokens));
    meta_obj.insert("env".to_owned(), env);
    if let Some(ref target) = inner.launch_target {
        meta_obj.insert("launchTarget".to_owned(), json!(target));
    }
    let meta = Value::Object(meta_obj);

    let mut boot_cfg = serde_json::Map::new();
    boot_cfg.insert(
        "rpcUrl".to_owned(),
        Value::String("/_spacekernel/rpc".to_owned()),
    );
    if caps.iter().any(|c| c.starts_with("io:http:")) {
        boot_cfg.insert(
            "httpProxyUrl".to_owned(),
            Value::String("/_spacekernel/http/proxy".to_owned()),
        );
    }
    boot_cfg.insert(
        "eventsUrl".to_owned(),
        Value::String(format!("ws://127.0.0.1:{}/_spacekernel/events", inner.port)),
    );
    boot_cfg.insert(
        "rpcToken".to_owned(),
        Value::String(inner.rpc_token.clone()),
    );
    boot_cfg.insert("meta".to_owned(), meta);

    let sdk_src = String::from_utf8_lossy(&inner.sdk_js_bytes);
    let cfg_json =
        serde_json::to_string(&Value::Object(boot_cfg)).unwrap_or_else(|_| "{}".to_owned());
    let wrapped = format!("(function(__SPACEKERNEL_BOOT__){{\n{sdk_src}\n}})({cfg_json});\n");

    let mut res = Response::new(full_body(wrapped.into_bytes()));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    apply_security_headers(inner, res.headers_mut());
    res
}

fn handle_static_asset(
    inner: &ServerInner,
    req: &Request<Incoming>,
    path: &str,
) -> Response<BoxBody> {
    if path.contains("..")
        || path.contains('\0')
        || path.starts_with("/_spacekernel/")
        || path.starts_with(BOOT_ENTRY_PREFIX)
    {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    }
    let sec_dest = req
        .headers()
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        sec_dest.as_str(),
        "document" | "iframe" | "frame" | "object" | "embed"
    ) {
        return status_response(
            inner,
            StatusCode::FORBIDDEN,
            "navigation to static asset is forbidden",
        );
    }
    let rel = path.trim_start_matches('/');
    let Some(file) = inner.files_by_rel_path.get(rel) else {
        return status_response(inner, StatusCode::NOT_FOUND, "not found");
    };
    let mime = if file.mime.is_empty() {
        "application/octet-stream"
    } else {
        file.mime.as_str()
    };
    let lower_mime = mime.to_ascii_lowercase();
    if lower_mime.starts_with("text/html") || lower_mime.starts_with("application/xhtml+xml") {
        return status_response(
            inner,
            StatusCode::FORBIDDEN,
            "html static assets are forbidden",
        );
    }

    let body = if req.method() == Method::HEAD {
        Vec::new()
    } else {
        file.bytes.clone()
    };
    let mut res = Response::new(full_body(body));
    if let Ok(ct) = HeaderValue::from_str(mime) {
        res.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    apply_security_headers(inner, res.headers_mut());
    if lower_mime.starts_with("image/svg+xml") || rel.to_ascii_lowercase().ends_with(".svg") {
        res.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
        );
    }
    res
}

fn is_forbidden_media_fetch_dest(headers: &HeaderMap) -> bool {
    let sec_dest = headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        sec_dest.as_str(),
        "document"
            | "iframe"
            | "frame"
            | "object"
            | "embed"
            | "script"
            | "worker"
            | "sharedworker"
            | "serviceworker"
    )
}

fn infer_safe_media_mime(path: &str) -> &'static str {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    let ext = leaf
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "ogv" => "video/ogg",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn serve_http_range_stream<F, Fut>(
    inner: &Arc<ServerInner>,
    req: &Request<Incoming>,
    total_size: u64,
    mime: &str,
    etag: Option<&str>,
    read_chunk: F,
) -> Response<BoxBody>
where
    F: Fn(u64, u64) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(Vec<u8>, bool), ClientError>> + Send + 'static,
{
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return status_response(inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let is_head = req.method() == Method::HEAD;

    let (start, end, is_partial) = if total_size == 0 {
        if req.headers().contains_key(header::RANGE) {
            let mut res = status_response(
                inner,
                StatusCode::RANGE_NOT_SATISFIABLE,
                "range not satisfiable",
            );
            res.headers_mut()
                .insert(header::CONTENT_RANGE, HeaderValue::from_static("bytes */0"));
            return res;
        }
        let mut res = Response::new(full_body(Vec::new()));
        if let Ok(ct) = HeaderValue::from_str(mime) {
            res.headers_mut().insert(header::CONTENT_TYPE, ct);
        }
        res.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        res.headers_mut()
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        apply_security_headers(inner, res.headers_mut());
        return res;
    } else {
        match req
            .headers()
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
        {
            Some(range_hdr) => match parse_http_byte_range(range_hdr, total_size) {
                Ok(Some((s, e))) => (s, e, true),
                Ok(None) => (0, total_size - 1, false),
                Err(_) => {
                    let mut res = status_response(
                        inner,
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        "range not satisfiable",
                    );
                    if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                        res.headers_mut().insert(header::CONTENT_RANGE, v);
                    }
                    return res;
                }
            },
            None => (0, total_size - 1, false),
        }
    };

    let content_len = end - start + 1;
    let body: BoxBody = if is_head {
        full_body(Vec::new())
    } else {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, StreamBodyError>>(2);
        let mut shutdown_rx = inner.shutdown_rx.clone();
        tokio::spawn(async move {
            let mut cursor = start;
            while cursor <= end {
                let permit = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    res = tx.reserve() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                if *shutdown_rx.borrow() {
                    break;
                }
                let remaining = end - cursor + 1;
                let want = remaining.min(RANGE_STREAM_CHUNK_BYTES);
                match read_chunk(cursor, want).await {
                    Ok((bytes, eof)) => {
                        if bytes.is_empty() {
                            permit.send(Err(StreamBodyError(
                                "unexpected empty range chunk".to_owned(),
                            )));
                            break;
                        }
                        let take = usize::try_from(remaining).unwrap_or(usize::MAX);
                        let bytes = if bytes.len() > take {
                            bytes[..take].to_vec()
                        } else {
                            bytes
                        };
                        let advance = bytes.len() as u64;
                        permit.send(Ok(Frame::data(Bytes::from(bytes))));
                        cursor = cursor.saturating_add(advance);
                        if eof {
                            break;
                        }
                    }
                    Err(err) => {
                        permit.send(Err(StreamBodyError(format!(
                            "range read error: {}",
                            err.message
                        ))));
                        break;
                    }
                }
            }
        });
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        BodyExt::boxed(StreamBody::new(stream))
    };

    let mut res = Response::new(body);
    *res.status_mut() = if is_partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    if let Ok(ct) = HeaderValue::from_str(mime) {
        res.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    res.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(cl) = HeaderValue::from_str(&content_len.to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, cl);
    }
    if is_partial
        && let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_size}"))
    {
        res.headers_mut().insert(header::CONTENT_RANGE, cr);
    }
    if let Some(tag) = etag
        && let Ok(v) = HeaderValue::from_str(tag)
    {
        res.headers_mut().insert(header::ETAG, v);
    }
    apply_security_headers(inner, res.headers_mut());
    if mime.to_ascii_lowercase().starts_with("image/svg+xml") {
        res.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
        );
    }
    res
}

async fn handle_host_asset_media(
    inner: Arc<ServerInner>,
    req: Request<Incoming>,
    rest: &str,
) -> Response<BoxBody> {
    if is_forbidden_media_fetch_dest(req.headers()) {
        return status_response(
            &inner,
            StatusCode::FORBIDDEN,
            "navigation to host asset is forbidden",
        );
    }
    {
        let Ok(caps) = inner.capabilities.read() else {
            return status_response(
                &inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "capability state lock poisoned",
            );
        };
        if !caps.iter().any(|c| {
            c == "srv:connect:kernel.host.assets.read@1"
                || c == "srv:connect:kernel.host.assets.write@1"
        }) {
            return status_response(&inner, StatusCode::FORBIDDEN, "permission denied");
        }
    }

    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 2 {
        return status_response(&inner, StatusCode::NOT_FOUND, "invalid asset route");
    }
    let slot = segments[0].to_owned();

    let Ok(Some(meta)) = host::host_asset_get_meta(inner.node_id, inner.pid, slot.clone()).await
    else {
        return status_response(&inner, StatusCode::NOT_FOUND, "no host asset");
    };
    if meta.size_bytes == 0 {
        return status_response(&inner, StatusCode::NOT_FOUND, "empty host asset");
    }

    let node_id = inner.node_id;
    let pid = inner.pid;
    let revision = meta.revision;
    let etag = format!("\"asset-{revision}\"");
    serve_http_range_stream(
        &inner,
        &req,
        meta.size_bytes,
        &meta.mime,
        Some(&etag),
        move |offset, len| {
            let slot = slot.clone();
            async move {
                let chunk =
                    host::host_asset_read_range(node_id, pid, slot, Some(revision), offset, len)
                        .await?;
                Ok((chunk.data, chunk.eof))
            }
        },
    )
}

async fn handle_fs_media(
    inner: Arc<ServerInner>,
    req: Request<Incoming>,
    rest: &str,
) -> Response<BoxBody> {
    if is_forbidden_media_fetch_dest(req.headers()) {
        return status_response(
            &inner,
            StatusCode::FORBIDDEN,
            "navigation to media stream is forbidden",
        );
    }
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 2 {
        return status_response(&inner, StatusCode::NOT_FOUND, "invalid media route");
    }
    if !constant_time_eq(segments[0], &inner.media_token) {
        return status_response(&inner, StatusCode::FORBIDDEN, "invalid media token");
    }
    let Ok(handle_id) = segments[1].parse::<u64>() else {
        return status_response(&inner, StatusCode::NOT_FOUND, "invalid handle id");
    };

    let meta = match host::fs_handle_meta(inner.node_id, inner.pid, handle_id) {
        Ok(m) => m,
        Err(err) if err.code == ClientErrorCode::PermissionDenied => {
            return status_response(&inner, StatusCode::FORBIDDEN, "permission denied");
        }
        Err(_) => {
            return status_response(&inner, StatusCode::NOT_FOUND, "handle not found");
        }
    };
    if meta.writable {
        return status_response(
            &inner,
            StatusCode::FORBIDDEN,
            "media stream requires a read-only handle",
        );
    }

    let mime = infer_safe_media_mime(meta.path.as_str());
    let etag = meta.version_hex.as_deref().map(|v| format!("\"{v}\""));
    let node_id = inner.node_id;
    let pid = inner.pid;
    serve_http_range_stream(
        &inner,
        &req,
        meta.size,
        mime,
        etag.as_deref(),
        move |offset, len| async move {
            let chunk = host::fs_read_range(node_id, pid, handle_id, offset, len).await?;
            Ok((chunk.data, chunk.eof))
        },
    )
}

async fn handle_http_proxy(inner: Arc<ServerInner>, req: Request<Incoming>) -> Response<BoxBody> {
    if req.method() != Method::POST {
        return status_response(&inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if !is_allowed_origin(inner.port, req.headers()) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden origin");
    }
    let token = req
        .headers()
        .get("x-spacekernel-token")
        .and_then(|v| v.to_str().ok());
    if !token.is_some_and(|t| constant_time_eq(t, &inner.rpc_token)) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden token");
    }
    {
        let Ok(caps) = inner.capabilities.read() else {
            return status_response(
                &inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "capability state lock poisoned",
            );
        };
        if !caps.iter().any(|c| c.starts_with("io:http:")) {
            return status_response(
                &inner,
                StatusCode::FORBIDDEN,
                "permission denied: io:http required",
            );
        }
    }

    let raw_body = match read_body_limited(req.into_body(), MAX_HTTP_PROXY_BODY_BYTES).await {
        Ok(b) => b,
        Err((status, msg)) => return status_response(&inner, status, msg),
    };
    let envelope: Value = match serde_json::from_slice::<Value>(&raw_body) {
        Ok(v) if v.is_object() => v,
        _ => return status_response(&inner, StatusCode::BAD_REQUEST, "invalid proxy JSON"),
    };

    let url = envelope
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let method = envelope
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_owned();
    let mut headers = BTreeMap::new();
    if let Some(map) = envelope.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(vs) = v.as_str() {
                headers.insert(k.clone(), vs.to_owned());
            }
        }
    }
    let body = envelope.get("body").and_then(|b| match b {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Null => None,
        other => serde_json::to_vec(&other).ok(),
    });

    let cancel_rx = {
        let Ok(tx) = inner.http_cancel_tx.lock() else {
            return status_response(
                &inner,
                StatusCode::INTERNAL_SERVER_ERROR,
                "http cancellation channel lock poisoned",
            );
        };
        tx.subscribe()
    };

    let proxy_res = match execute_streaming_http_proxy(
        ProxyRequestSpec {
            url,
            method,
            headers,
            body,
        },
        inner.http_auth.clone(),
        Arc::clone(&inner.ports),
        cancel_rx,
    )
    .await
    {
        Ok(r) => r,
        Err(ProxyError::BadRequest(msg)) => {
            return status_response(&inner, StatusCode::BAD_REQUEST, &msg);
        }
        Err(ProxyError::Forbidden(msg)) => {
            return status_response(&inner, StatusCode::FORBIDDEN, &msg);
        }
        Err(ProxyError::Upstream(msg)) => {
            return status_response(&inner, StatusCode::BAD_GATEWAY, &msg);
        }
        Err(ProxyError::Cancelled) => {
            return status_response(&inner, StatusCode::FORBIDDEN, "http grant revoked");
        }
    };

    let rx = proxy_res.chunks;
    let stream = futures_util::stream::unfold((rx, false), |(mut rx, failed)| async move {
        if failed {
            return None;
        }
        match rx.recv().await {
            Some(Ok(bytes)) => Some((Ok(Frame::data(bytes)), (rx, false))),
            Some(Err(err)) => Some((Err(StreamBodyError(err.to_string())), (rx, true))),
            None => None,
        }
    });
    let mut res = Response::new(BodyExt::boxed(StreamBody::new(stream)));
    *res.status_mut() = StatusCode::from_u16(proxy_res.status).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Some(ct) = proxy_res.content_type
        && let Ok(v) = HeaderValue::from_str(&ct)
    {
        res.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    apply_security_headers(&inner, res.headers_mut());
    res
}

fn handle_events_ws(inner: Arc<ServerInner>, mut req: Request<Incoming>) -> Response<BoxBody> {
    if !is_allowed_origin(inner.port, req.headers()) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden origin");
    }
    let header_token = req
        .headers()
        .get("x-spacekernel-token")
        .and_then(|v| v.to_str().ok());
    let pre_authed = match header_token {
        Some(t) if constant_time_eq(t, &inner.rpc_token) => true,
        Some(_) => return status_response(&inner, StatusCode::FORBIDDEN, "forbidden token"),
        None => false,
    };
    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
    else {
        return status_response(
            &inner,
            StatusCode::BAD_REQUEST,
            "websocket upgrade required",
        );
    };
    let accept_key = derive_accept_key(ws_key.as_bytes());
    let ws_inner = Arc::clone(&inner);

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

        if !pre_authed {
            let auth_ok = tokio::time::timeout(Duration::from_secs(5), async {
                let Some(msg) = ws.next().await else {
                    return false;
                };
                let Ok(WsMessage::Text(text)) = msg else {
                    return false;
                };
                serde_json::from_str::<Value>(text.as_str()).is_ok_and(|parsed| {
                    parsed.get("type").and_then(Value::as_str) == Some("auth")
                        && parsed
                            .get("token")
                            .and_then(Value::as_str)
                            .is_some_and(|t| constant_time_eq(t, &ws_inner.rpc_token))
                })
            })
            .await
            .unwrap_or(false);

            if !auth_ok {
                drop(ws.close(None).await);
                return;
            }
        }

        let mut events_rx = ws_inner.events_tx.subscribe();
        let mut srv_rx = {
            let mut hub = ws_inner.srv_hub.lock().unwrap_or_else(|e| e.into_inner());
            hub.subscribe()
        };
        let mut shutdown_rx = ws_inner.shutdown_rx.clone();
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        drop(ws.close(None).await);
                        break;
                    }
                }
                srv_evt = srv_rx.recv() => {
                    match srv_evt {
                        Some(OriginWsEvent::Text(payload)) => {
                            if ws.send(WsMessage::Text(payload.into())).await.is_err() {
                                break;
                            }
                        }
                        Some(OriginWsEvent::Binary(payload)) => {
                            if ws.send(WsMessage::Binary(payload)).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                evt = events_rx.recv() => {
                    match evt {
                        Ok(OriginWsEvent::Text(payload)) => {
                            if ws.send(WsMessage::Text(payload.into())).await.is_err() {
                                break;
                            }
                        }
                        Ok(OriginWsEvent::Binary(payload)) => {
                            if ws.send(WsMessage::Binary(payload)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let notice = json!({ "event": "fs-watch", "lagged": true }).to_string();
                            if ws.send(WsMessage::Text(notice.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                inbound = ws.next() => {
                    match inbound {
                        Some(Ok(WsMessage::Ping(p))) => {
                            if ws.send(WsMessage::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(WsMessage::Close(_))) | None => break,
                        Some(Ok(_)) => continue,
                        Some(Err(_)) => break,
                    }
                }
            }
        }
    });

    let mut res = Response::new(full_body(Vec::new()));
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    res.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    res.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(v) = HeaderValue::from_str(&accept_key) {
        res.headers_mut().insert("sec-websocket-accept", v);
    }
    apply_security_headers(&inner, res.headers_mut());
    res
}

async fn handle_rpc(inner: Arc<ServerInner>, req: Request<Incoming>) -> Response<BoxBody> {
    if req.method() != Method::POST {
        return status_response(&inner, StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if !is_allowed_origin(inner.port, req.headers()) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden origin");
    }
    let token = req
        .headers()
        .get("x-spacekernel-token")
        .and_then(|v| v.to_str().ok());
    if !token.is_some_and(|t| constant_time_eq(t, &inner.rpc_token)) {
        return status_response(&inner, StatusCode::FORBIDDEN, "forbidden token");
    }

    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let raw_body = match read_body_limited(req.into_body(), MAX_RPC_BODY_BYTES).await {
        Ok(b) => b,
        Err((status, msg)) => return status_response(&inner, status, msg),
    };

    let (method, params, connection_id, binary) =
        if content_type.starts_with(SPACEKERNEL_FRAME_MIME) {
            match decode_spacekernel_frame(&raw_body) {
                Ok((header, payload)) => {
                    let method = header
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let params = header
                        .get("params")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                    let connection_id = header
                        .get("connectionId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    (method, params, connection_id, Some(payload))
                }
                Err(err) => {
                    return json_response(
                        &inner,
                        &json!({
                            "ok": false,
                            "errorCode": err.code,
                            "errorMessage": err.message,
                        }),
                    );
                }
            }
        } else if content_type.starts_with("application/json") || content_type.is_empty() {
            match serde_json::from_slice::<Value>(&raw_body) {
                Ok(Value::Object(mut obj)) => {
                    let method = obj
                        .remove("method")
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .unwrap_or_default();
                    let params = obj
                        .remove("params")
                        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                    let connection_id = obj
                        .remove("connectionId")
                        .and_then(|v| v.as_str().map(ToOwned::to_owned));
                    (method, params, connection_id, None)
                }
                _ => {
                    return json_response(
                        &inner,
                        &json!({
                            "ok": false,
                            "errorCode": "InvalidInput",
                            "errorMessage": "RPC body must be a JSON object",
                        }),
                    );
                }
            }
        } else {
            return status_response(
                &inner,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported content type",
            );
        };

    match dispatch_native_origin_rpc(&inner, &method, params, connection_id, binary).await {
        Ok(NativeRpcOutput::Json(val)) => json_response(
            &inner,
            &json!({
                "ok": true,
                "result": val,
            }),
        ),
        Ok(NativeRpcOutput::Binary {
            scalar,
            binary_key,
            payload,
        }) => {
            let header_val = json!({
                "ok": true,
                "binaryMode": "field",
                "binaryKey": binary_key,
                "result": scalar,
            });
            match encode_spacekernel_frame(&header_val, &payload) {
                Ok(frame) => {
                    let mut res = Response::new(full_body(frame));
                    res.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(SPACEKERNEL_FRAME_MIME),
                    );
                    apply_security_headers(&inner, res.headers_mut());
                    res
                }
                Err(err) => json_response(
                    &inner,
                    &json!({
                        "ok": false,
                        "errorCode": err.code,
                        "errorMessage": err.message,
                    }),
                ),
            }
        }
        Err(err) => json_response(
            &inner,
            &json!({
                "ok": false,
                "errorCode": err.code,
                "errorMessage": err.message,
                "error": format!("{:?}: {}", err.code, err.message),
            }),
        ),
    }
}

enum NativeRpcOutput {
    Json(Value),
    Binary {
        scalar: Value,
        binary_key: String,
        payload: Vec<u8>,
    },
}

fn extract_inline_bytes(params: &Value, binary: Option<Vec<u8>>) -> Result<Vec<u8>, ClientError> {
    if let Some(bytes) = binary {
        return Ok(bytes);
    }
    if let Some(raw_b64) = params.get("base64")
        && !raw_b64.is_null()
    {
        let b64 = raw_b64
            .as_str()
            .ok_or_else(|| ClientError::invalid_input("base64 payload must be a string"))?;
        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ClientError::invalid_input(format!("invalid base64 payload: {e}")));
    }
    if let Some(text) = params
        .get("text")
        .or_else(|| params.get("content"))
        .and_then(Value::as_str)
    {
        return Ok(text.as_bytes().to_vec());
    }
    Ok(Vec::new())
}

fn is_srv_control_method(method: &str) -> bool {
    matches!(
        method,
        "sys.connect"
            | "sys.disconnect"
            | "srv.connect"
            | "srv.disconnect"
            | "srv.ready"
            | "srv.unready"
            | "srv.listInstances"
            | "srv.callChunk"
            | "srv.callReply"
            | "srv.callError"
            | "srv.callCancel"
            | "srv.emit"
            | "srv.ack"
    )
}

async fn dispatch_native_origin_rpc(
    inner: &ServerInner,
    method: &str,
    params: Value,
    connection_id: Option<String>,
    binary: Option<Vec<u8>>,
) -> Result<NativeRpcOutput, ClientError> {
    let node_id = inner.node_id;
    let pid = inner.pid;

    // 0. Zero-copy in-process connected /srv call fast-path (preserves binary tail payloads
    //    for `kernel.pubsub@1::publish`, `kernel.stream@1::send`, userland /srv calls, etc.).
    if let Some(conn_id) = connection_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_srv_control_method(method)
    {
        let is_pkg_manage_conn = inner
            .pkg_manage_connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(conn_id);
        if is_pkg_manage_conn && matches!(method, "uninstall" | "bindingsSet" | "bindingsClear") {
            let out = (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
            return Ok(match (out.binary_key, out.binary) {
                (Some(key), Some(bytes)) => NativeRpcOutput::Binary {
                    scalar: out.value,
                    binary_key: key,
                    payload: bytes,
                },
                (None, Some(bytes)) => NativeRpcOutput::Binary {
                    scalar: out.value,
                    binary_key: "bytes".to_owned(),
                    payload: bytes,
                },
                _ => NativeRpcOutput::Json(out.value),
            });
        }
        let original_params = params.clone();
        let mut forwarded = match params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        let handles = forwarded
            .remove("__srvHandles")
            .filter(Value::is_array)
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let params_json =
            serde_json::to_string(&Value::Object(forwarded)).unwrap_or_else(|_| "{}".to_owned());
        let resp = dispatch_host_command(
            "srv_call_with_handles",
            json!({
                "nodeId": node_id,
                "pid": pid,
                "connectionId": conn_id,
                "method": method,
                "paramsJson": params_json,
                "handles": handles,
            }),
            binary.clone(),
        )
        .await?;
        if resp
            .result
            .get("pendingApproval")
            .is_some_and(|v| !v.is_null())
        {
            let out = (inner.ui_rpc)(
                pid,
                method.to_owned(),
                original_params,
                connection_id,
                binary,
            )
            .await?;
            return Ok(match (out.binary_key, out.binary) {
                (Some(key), Some(bytes)) => NativeRpcOutput::Binary {
                    scalar: out.value,
                    binary_key: key,
                    payload: bytes,
                },
                (None, Some(bytes)) => NativeRpcOutput::Binary {
                    scalar: out.value,
                    binary_key: "bytes".to_owned(),
                    payload: bytes,
                },
                _ => NativeRpcOutput::Json(out.value),
            });
        }
        let result_json = resp
            .result
            .get("resultJson")
            .and_then(Value::as_str)
            .unwrap_or("");
        let decoded: Value = if result_json.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(result_json).unwrap_or(Value::Null)
        };
        if let (Some(key), Some(bytes)) = (
            resp.result.get("binaryKey").and_then(Value::as_str),
            resp.binary,
        ) {
            return Ok(NativeRpcOutput::Binary {
                scalar: decoded,
                binary_key: key.to_owned(),
                payload: bytes,
            });
        }
        return Ok(NativeRpcOutput::Json(decoded));
    }

    // 1. Zero-copy in-process FS & kernel service dispatch (never crosses WebView IPC)
    match method {
        "fs.stat" => {
            let path = params.get("path").and_then(Value::as_str).unwrap_or("/");
            let resp = dispatch_host_command(
                "fs_stat",
                json!({ "nodeId": node_id, "pid": pid, "path": path }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.readdir" => {
            let path = params.get("path").and_then(Value::as_str).unwrap_or("/");
            let resp = dispatch_host_command(
                "fs_readdir",
                json!({ "nodeId": node_id, "pid": pid, "path": path }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.read" => {
            let path = params.get("path").and_then(Value::as_str).unwrap_or("/");
            let encoding = params
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("utf8");
            let resp = dispatch_host_command(
                "fs_read",
                json!({ "nodeId": node_id, "pid": pid, "path": path }),
                None,
            )
            .await?;
            let bytes = resp.binary.unwrap_or_default();
            return match encoding {
                "bytes" => Ok(NativeRpcOutput::Binary {
                    scalar: json!({}),
                    binary_key: "bytes".to_owned(),
                    payload: bytes,
                }),
                "base64" => Ok(NativeRpcOutput::Json(json!({
                    "base64": base64::engine::general_purpose::STANDARD.encode(bytes),
                }))),
                _ => Ok(NativeRpcOutput::Json(json!({
                    "text": String::from_utf8_lossy(&bytes).into_owned(),
                }))),
            };
        }
        "fs.write" => {
            let path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("path is required"))?;
            let bytes = extract_inline_bytes(&params, binary)?;
            if let Some(policy) = params
                .get("writePolicy")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                dispatch_host_command(
                    "fs_write_with_policy",
                    json!({ "nodeId": node_id, "pid": pid, "path": path, "writePolicy": policy }),
                    Some(bytes),
                )
                .await?;
            } else {
                dispatch_host_command(
                    "fs_write",
                    json!({ "nodeId": node_id, "pid": pid, "path": path }),
                    Some(bytes),
                )
                .await?;
            }
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "fs.open" => {
            let path = params.get("path").and_then(Value::as_str).unwrap_or("/");
            let writable = params
                .get("writable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resp = dispatch_host_command(
                "fs_open",
                json!({ "nodeId": node_id, "pid": pid, "path": path, "writable": writable }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.readRange" => {
            let handle_id = params
                .get("handleId")
                .and_then(Value::as_u64)
                .ok_or_else(|| ClientError::invalid_input("handleId is required"))?;
            let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let len = params.get("len").and_then(Value::as_u64).unwrap_or(0);
            let resp = dispatch_host_command(
                "fs_read_range",
                json!({
                    "nodeId": node_id,
                    "pid": pid,
                    "handleId": handle_id,
                    "offset": offset,
                    "len": len,
                }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Binary {
                scalar: resp.result,
                binary_key: "data".to_owned(),
                payload: resp.binary.unwrap_or_default(),
            });
        }
        "fs.getReadUrl" => {
            let handle_id = params
                .get("handleId")
                .and_then(Value::as_u64)
                .ok_or_else(|| ClientError::invalid_input("handleId is required"))?;
            let meta = host::fs_handle_meta(node_id, pid, handle_id)?;
            if meta.writable {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "fs.getReadUrl requires a read-only handle",
                ));
            }
            let url = format!(
                "http://127.0.0.1:{}{FS_MEDIA_ROUTE_PREFIX}{}/{handle_id}",
                inner.port, inner.media_token
            );
            return Ok(NativeRpcOutput::Json(json!({ "url": url })));
        }
        "fs.close" => {
            let handle_id = params
                .get("handleId")
                .and_then(Value::as_u64)
                .ok_or_else(|| ClientError::invalid_input("handleId is required"))?;
            dispatch_host_command(
                "fs_close",
                json!({ "nodeId": node_id, "pid": pid, "handleId": handle_id }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "fs.mkdir" => {
            let path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("path is required"))?;
            let policy = params.get("writePolicy").and_then(Value::as_str);
            dispatch_host_command(
                "fs_mkdir",
                json!({ "nodeId": node_id, "pid": pid, "path": path, "writePolicy": policy }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "fs.remove" => {
            let path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("path is required"))?;
            dispatch_host_command(
                "fs_remove",
                json!({ "nodeId": node_id, "pid": pid, "path": path }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "fs.rename" => {
            let from = params
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("from is required"))?;
            let to = params
                .get("to")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("to is required"))?;
            dispatch_host_command(
                "fs_rename",
                json!({ "nodeId": node_id, "pid": pid, "from": from, "to": to }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "fs.watch" => {
            let path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("path is required"))?;
            let recursive = params
                .get("recursive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resp = dispatch_host_command(
                "fs_watch",
                json!({ "nodeId": node_id, "pid": pid, "path": path, "recursive": recursive }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.unwatch" => {
            let watch_id = params
                .get("watchId")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("watchId is required"))?;
            let resp = dispatch_host_command(
                "fs_unwatch",
                json!({ "nodeId": node_id, "pid": pid, "watchId": watch_id }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.history" => {
            let path = params.get("path").and_then(Value::as_str).unwrap_or("/");
            let resp = dispatch_host_command(
                "fs_file_history",
                json!({ "nodeId": node_id, "pid": pid, "path": path }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.beginWrite" => {
            let mut obj = params.as_object().cloned().unwrap_or_default();
            obj.insert("nodeId".to_owned(), json!(node_id));
            obj.insert("pid".to_owned(), json!(pid));
            let resp = dispatch_host_command("fs_begin_write", Value::Object(obj), None).await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.writeChunk" => {
            let mut obj = params.as_object().cloned().unwrap_or_default();
            obj.insert("nodeId".to_owned(), json!(node_id));
            obj.insert("pid".to_owned(), json!(pid));
            let bytes = extract_inline_bytes(&params, binary)?;
            let resp =
                dispatch_host_command("fs_write_chunk", Value::Object(obj), Some(bytes)).await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.commitWrite" => {
            let session_id = params
                .get("sessionId")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("sessionId is required"))?;
            let resp = dispatch_host_command(
                "fs_commit_write",
                json!({ "nodeId": node_id, "pid": pid, "sessionId": session_id }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "fs.abortWrite" => {
            let session_id = params
                .get("sessionId")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("sessionId is required"))?;
            dispatch_host_command(
                "fs_abort_write",
                json!({ "nodeId": node_id, "pid": pid, "sessionId": session_id }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "srv.connect" | "sys.connect" => {
            let contract = params
                .get("contract")
                .or_else(|| params.get("serviceId"))
                .or_else(|| params.get("target").and_then(|t| t.get("contract")))
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("contract or serviceId is required"))?;
            if contract == "kernel.pkg.manage@1" {
                let out =
                    (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
                if let Some(conn_id) = out.value.get("connectionId").and_then(Value::as_str) {
                    inner
                        .pkg_manage_connections
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(conn_id.to_owned());
                }
                return Ok(NativeRpcOutput::Json(out.value));
            }
            let target = if let Some(inst) = params.get("instanceId").and_then(Value::as_str) {
                json!({ "kind": "instance", "contract": contract, "instanceId": inst })
            } else if let Some(app_id) = params.get("providerAppId").and_then(Value::as_str) {
                json!({
                    "kind": "provider",
                    "contract": contract,
                    "appId": app_id,
                    "sourceSpaceHex": params.get("providerSourceSpaceHex").and_then(Value::as_str),
                    "unitId": params.get("providerUnitId").and_then(Value::as_str),
                })
            } else {
                json!({ "kind": "contract", "contract": contract })
            };
            let resp = dispatch_host_command(
                "srv_connect_target",
                json!({
                    "nodeId": node_id,
                    "pid": pid,
                    "target": target,
                    "versionRange": params.get("versionRange").and_then(Value::as_str),
                }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "srv.disconnect" | "sys.disconnect" => {
            let conn_id = params
                .get("connectionId")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("connectionId is required"))?;
            let was_pkg_manage = inner
                .pkg_manage_connections
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(conn_id);
            if was_pkg_manage {
                let out =
                    (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
                return Ok(NativeRpcOutput::Json(out.value));
            }
            dispatch_host_command(
                "srv_disconnect",
                json!({ "nodeId": node_id, "pid": pid, "connectionId": conn_id }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(Value::Null));
        }
        "srv.call" => {
            let conn_id = params
                .get("connectionId")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("connectionId is required"))?;
            let call_method = params
                .get("method")
                .and_then(Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("method is required"))?;
            let is_pkg_manage_conn = inner
                .pkg_manage_connections
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(conn_id);
            if is_pkg_manage_conn
                && matches!(call_method, "uninstall" | "bindingsSet" | "bindingsClear")
            {
                let out =
                    (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
                return Ok(match (out.binary_key, out.binary) {
                    (Some(key), Some(bytes)) => NativeRpcOutput::Binary {
                        scalar: out.value,
                        binary_key: key,
                        payload: bytes,
                    },
                    (None, Some(bytes)) => NativeRpcOutput::Binary {
                        scalar: out.value,
                        binary_key: "bytes".to_owned(),
                        payload: bytes,
                    },
                    _ => NativeRpcOutput::Json(out.value),
                });
            }
            let call_params = params
                .get("params")
                .cloned()
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            let resp = dispatch_host_command(
                "srv_call",
                json!({
                    "nodeId": node_id,
                    "pid": pid,
                    "connectionId": conn_id,
                    "method": call_method,
                    "paramsJson": serde_json::to_string(&call_params).unwrap_or_else(|_| "{}".to_owned()),
                }),
                binary.clone(),
            )
            .await?;
            if resp
                .result
                .get("pendingApproval")
                .is_some_and(|v| !v.is_null())
            {
                let out =
                    (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
                return Ok(match (out.binary_key, out.binary) {
                    (Some(key), Some(bytes)) => NativeRpcOutput::Binary {
                        scalar: out.value,
                        binary_key: key,
                        payload: bytes,
                    },
                    (None, Some(bytes)) => NativeRpcOutput::Binary {
                        scalar: out.value,
                        binary_key: "bytes".to_owned(),
                        payload: bytes,
                    },
                    _ => NativeRpcOutput::Json(out.value),
                });
            }
            let result_json = resp
                .result
                .get("resultJson")
                .and_then(Value::as_str)
                .unwrap_or("");
            let decoded: Value = if result_json.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(result_json).unwrap_or(Value::Null)
            };
            if let (Some(key), Some(bytes)) = (
                resp.result.get("binaryKey").and_then(Value::as_str),
                resp.binary,
            ) {
                return Ok(NativeRpcOutput::Binary {
                    scalar: decoded,
                    binary_key: key.to_owned(),
                    payload: bytes,
                });
            }
            return Ok(NativeRpcOutput::Json(decoded));
        }
        "permissions.query" => {
            let resp = dispatch_host_command(
                "permissions_query",
                json!({ "nodeId": node_id, "pid": pid, "target": params.get("target") }),
                None,
            )
            .await?;
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        "permissions.revoke" => {
            let resp = dispatch_host_command(
                "permissions_revoke_self",
                json!({ "nodeId": node_id, "pid": pid, "target": params.get("target") }),
                None,
            )
            .await?;
            let mut http_cap_revoked = false;
            if let Some(updates) = resp.result.get("updates").and_then(Value::as_array) {
                for item in updates {
                    if item.get("pid").and_then(Value::as_u64) != Some(pid) {
                        continue;
                    }
                    let next_caps: Vec<String> = item
                        .get("capabilities")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();
                    let next_mounts = item
                        .get("mounts")
                        .and_then(parse_fs_mounts)
                        .unwrap_or_default();
                    {
                        let mut caps_guard = inner
                            .capabilities
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        if caps_guard
                            .iter()
                            .filter(|c| c.starts_with("io:http:"))
                            .any(|old| !next_caps.iter().any(|cur| cur == old))
                        {
                            http_cap_revoked = true;
                        }
                        *caps_guard = next_caps;
                    }
                    {
                        let mut mounts_guard =
                            inner.mounts.write().unwrap_or_else(|e| e.into_inner());
                        *mounts_guard = next_mounts;
                    }
                }
            }
            // Immediately sever live HTTP/SSE streams on self-revocation.
            if http_cap_revoked
                || params
                    .get("target")
                    .and_then(|t| t.get("kind"))
                    .and_then(Value::as_str)
                    == Some("httpEndpoint")
            {
                // Revocation best-effort: always abort active streams even if lock was poisoned.
                let mut guard = inner
                    .http_cancel_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.send_replace(true);
                let (next_tx, _) = watch::channel(false);
                *guard = next_tx;
            }
            return Ok(NativeRpcOutput::Json(resp.result));
        }
        _ => {}
    }

    // 2. Delegate UI, compositor, WM, modal-gated, and host-state RPCs to the SolidJS host shell,
    //    preserving binary payloads in both directions.
    let out = (inner.ui_rpc)(pid, method.to_owned(), params, connection_id, binary).await?;
    Ok(match (out.binary_key, out.binary) {
        (Some(key), Some(bytes)) => NativeRpcOutput::Binary {
            scalar: out.value,
            binary_key: key,
            payload: bytes,
        },
        (None, Some(bytes)) => NativeRpcOutput::Binary {
            scalar: out.value,
            binary_key: "bytes".to_owned(),
            payload: bytes,
        },
        _ => NativeRpcOutput::Json(out.value),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use space_os::runtime_services::model::{LaunchTypeKind, ProcessKindInfo};

    fn dummy_process(caps: Vec<String>) -> LaunchedProcessInfo {
        LaunchedProcessInfo {
            pid: 42,
            ppid: Some(1),
            kind: ProcessKindInfo::Gui,
            app_id: "org.spacekernel.test".to_owned(),
            source_space_hex: None,
            personal_space_hex: "aa".repeat(32),
            name: BTreeMap::from([("en".to_owned(), "Test App".to_owned())]),
            icon_data_url: None,
            ui_kit: false,
            launch_type: LaunchTypeKind::Singleton,
            tree_hash_hex: "00".repeat(32),
            entry_path: "index.html".to_owned(),
            entry_html: "<!doctype html><html><head><title>T</title></head><body>ok</body></html>"
                .to_owned(),
            app_files: vec![
                AppBundleFileInfo {
                    path: "hello.txt".to_owned(),
                    mime: "text/plain".to_owned(),
                    bytes: b"hello static".to_vec(),
                },
                AppBundleFileInfo {
                    path: "icon.svg".to_owned(),
                    mime: "image/svg+xml".to_owned(),
                    bytes: b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".to_vec(),
                },
            ],
            mounts: Vec::new(),
            capabilities: caps,
            http_hosts: Vec::new(),
        }
    }

    #[tokio::test]
    async fn local_origin_enforces_one_shot_boot_rpc_range_ws_and_live_http_abort() {
        let ports = Arc::new(AllowedLoopbackPorts::default());
        let ui_rpc: UiRpcCallback = Arc::new(move |_pid, method, params, _conn, bin| {
            Box::pin(async move {
                match method.as_str() {
                    "test.echo" => Ok(UiRpcOutput::json(json!({ "echo": params }))),
                    "test.binEcho" => Ok(UiRpcOutput::with_binary(
                        json!({ "len": bin.as_ref().map_or(0, Vec::len) }),
                        "bytes".to_owned(),
                        bin.unwrap_or_default(),
                    )),
                    other => Err(ClientError::new(
                        ClientErrorCode::Unsupported,
                        format!("unexpected {other}"),
                    )),
                }
            })
        });

        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_port = sse_listener.local_addr().unwrap().port();
        let scoped_http_auth = TargetAuthorizer::PolicyFn(Arc::new(move |scheme, host, port| {
            if scheme == space_os::runtime_services::model::HttpSchemeKind::Http
                && host == "127.0.0.1"
                && port.get() == sse_port
            {
                Ok(true)
            } else {
                Err(ProxyError::Forbidden(
                    "denied by scoped test policy".to_owned(),
                ))
            }
        }));

        let handle = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 1,
                process: dummy_process(vec![
                    "srv:connect:kernel.host.assets.read@1".to_owned(),
                    "io:http:*".to_owned(),
                ]),
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"window.__sdkLoaded = true;".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::from([("--ui-bg".to_owned(), "#ffffff".to_owned())]),
                    is_dark: false,
                    env: json!({ "locale": "en" }),
                },
                ui_rpc,
                http_auth: scoped_http_auth,
            },
        )
        .await
        .expect("start local origin server");

        // 1. Navigation allowlist checks
        assert!(ports.is_allowed_navigation_url(&Url::parse("tauri://localhost/").unwrap()));
        assert!(ports.is_allowed_navigation_url(&Url::parse(&handle.launch_url).unwrap()));
        assert!(
            !ports.is_allowed_navigation_url(
                &Url::parse(&format!(
                    "http://127.0.0.1:{}/",
                    handle.port.wrapping_add(1)
                ))
                .unwrap()
            )
        );
        assert!(!ports.is_allowed_navigation_url(&Url::parse("https://evil.example/").unwrap()));

        let client = reqwest::Client::new();

        // 2. Single-use boot route + single-use SDK route
        let boot1 = client.get(&handle.launch_url).send().await.expect("boot1");
        assert_eq!(boot1.status(), StatusCode::OK);
        let csp = boot1
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csp.contains("frame-ancestors tauri://localhost"));
        let html = boot1.text().await.unwrap();
        assert!(html.contains("/spacekernel.js"));

        let boot2 = client.get(&handle.launch_url).send().await.expect("boot2");
        assert_eq!(boot2.status(), StatusCode::FORBIDDEN);

        let sdk_url = format!(
            "{}/s/{}/spacekernel.js",
            handle.origin, handle.inner.sdk_boot_secret
        );
        let sdk1 = client.get(&sdk_url).send().await.expect("sdk1");
        assert_eq!(sdk1.status(), StatusCode::OK);
        let sdk_body = sdk1.text().await.unwrap();
        assert!(sdk_body.contains("__SPACEKERNEL_BOOT__"));

        let sdk2 = client.get(&sdk_url).send().await.expect("sdk2");
        assert_eq!(sdk2.status(), StatusCode::FORBIDDEN);

        // 3. RPC token & origin checks + JSON roundtrip
        let rpc_url = format!("{}/_spacekernel/rpc", handle.origin);
        let bad_token = client
            .post(&rpc_url)
            .header(header::ORIGIN, &handle.origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-spacekernel-token", "wrong")
            .body(json!({ "method": "test.echo", "params": { "a": 1 } }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(bad_token.status(), StatusCode::FORBIDDEN);

        let good_rpc = client
            .post(&rpc_url)
            .header(header::ORIGIN, &handle.origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-spacekernel-token", &handle.inner.rpc_token)
            .body(json!({ "method": "test.echo", "params": { "a": 7 } }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(good_rpc.status(), StatusCode::OK);
        let rpc_json: Value = serde_json::from_str(&good_rpc.text().await.unwrap()).unwrap();
        assert_eq!(rpc_json["ok"], true);
        assert_eq!(rpc_json["result"]["echo"]["a"], 7);

        // 4. Host-asset navigation guard (direct Rust 206 streaming is tested on a live node below)
        let media_url = format!("{}/_spacekernel/host-asset/wallpaper/1", handle.origin);
        let nav_res = client
            .get(&media_url)
            .header("Sec-Fetch-Dest", "document")
            .send()
            .await
            .unwrap();
        assert_eq!(nav_res.status(), StatusCode::FORBIDDEN);

        // 5. Authenticated WebSocket push events
        let ws_url = format!("ws://127.0.0.1:{}/_spacekernel/events", handle.port);
        let ws_req = http::Request::builder()
            .uri(&ws_url)
            .header("Host", format!("127.0.0.1:{}", handle.port))
            .header("Origin", &handle.origin)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
            .await
            .expect("ws connect");
        ws.send(WsMessage::Text(
            json!({ "type": "auth", "token": handle.inner.rpc_token })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        handle.push_event(
            "fs-watch",
            json!({ "watchId": "watch-1", "path": "/spaces/aa/data", "lagged": false }),
        );
        let pushed = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("ws recv timeout")
            .expect("ws frame")
            .expect("ws ok");
        let WsMessage::Text(txt) = pushed else {
            panic!("expected text ws frame");
        };
        let pushed_json: Value = serde_json::from_str(txt.as_str()).unwrap();
        assert_eq!(pushed_json["event"], "fs-watch");
        assert_eq!(pushed_json["watchId"], "watch-1");

        // 5b. True binary WebSocket frame push (no JSON array or base64 serialization)
        handle.push_binary_event(
            "srv-event",
            json!({
                "connectionId": "srv-1",
                "serviceId": "kernel.stream@1",
                "data": { "kind": "stream.data", "streamId": "s-1" },
            }),
            "payload",
            &[0xDE, 0xAD, 0xBE, 0xEF],
        );
        let bin_pushed = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("ws bin recv timeout")
            .expect("ws bin frame")
            .expect("ws bin ok");
        let WsMessage::Binary(bin_bytes) = bin_pushed else {
            panic!("expected binary ws frame");
        };
        let (bin_header, bin_payload) =
            decode_spacekernel_frame(&bin_bytes).expect("decode ws binary frame");
        assert_eq!(bin_header["event"], "srv-event");
        assert_eq!(bin_header["binaryKey"], "payload");
        assert_eq!(bin_header["serviceId"], "kernel.stream@1");
        assert_eq!(bin_payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // 6. Live SSE stream hot-revocation abort MUST terminate with a stream error (NOT clean EOF!)
        let sse_task = tokio::spawn(async move {
            let (stream, _) = sse_listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let svc = service_fn(|_req| async move {
                let (tx, rx) =
                    tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(Frame::data(Bytes::from_static(b"data: chunk1\n\n"))))
                        .await;
                    // Hold stream open indefinitely until client/proxy aborts.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let _ = tx
                        .send(Ok(Frame::data(Bytes::from_static(b"data: chunk2\n\n"))))
                        .await;
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                let mut res = Response::new(BodyExt::boxed(StreamBody::new(stream)));
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                );
                Ok::<_, std::convert::Infallible>(res)
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });

        let proxy_url = format!("{}/_spacekernel/http/proxy", handle.origin);
        let mut sse_res = client
            .post(&proxy_url)
            .header(header::ORIGIN, &handle.origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-spacekernel-token", &handle.inner.rpc_token)
            .body(
                json!({
                    "url": format!("http://127.0.0.1:{sse_port}/events"),
                    "method": "GET",
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(sse_res.status(), StatusCode::OK);
        let first_chunk = sse_res.chunk().await.unwrap().expect("first SSE chunk");
        assert_eq!(first_chunk.as_ref(), b"data: chunk1\n\n");

        // Trigger hot-revocation abort: stream MUST abort with an HTTP body error (never clean EOF)!
        handle.abort_active_http_streams();
        let next_chunk = tokio::time::timeout(Duration::from_secs(1), sse_res.chunk())
            .await
            .expect("SSE stream did not abort promptly on hot revocation");
        assert!(
            next_chunk.is_err(),
            "aborted HTTP proxy stream must surface a stream error rather than clean EOF: {next_chunk:?}"
        );

        sse_task.abort();
        let closed_port = handle.port;
        handle.shutdown();
        assert!(!ports.is_active(closed_port));
        assert!(
            !ports.register(closed_port),
            "retired loopback port must never be re-registered in-session"
        );
    }

    #[tokio::test]
    async fn local_origin_security_boundaries_csp_head_base64_host_origin_svg_ws_and_poison() {
        // 1. Invalid frame_ancestors (CRLF / CSP directive injection) fails closed at startup.
        let ports = Arc::new(AllowedLoopbackPorts::default());
        let noop_rpc: UiRpcCallback =
            Arc::new(|_, _, _, _, _| Box::pin(async { Ok(UiRpcOutput::json(Value::Null)) }));
        let deny_http = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| {
            Err(ProxyError::Forbidden("denied".to_owned()))
        }));
        for bad_ancestors in [
            "tauri://localhost; script-src 'unsafe-inline'",
            "tauri://localhost\r\nX-Injected: 1",
            "",
        ] {
            let err = start_local_origin_server(
                Arc::clone(&ports),
                LocalOriginConfig {
                    node_id: 1,
                    process: dummy_process(vec![]),
                    launch_target: None,
                    frame_ancestors: bad_ancestors.to_owned(),
                    sdk_js_bytes: b"".to_vec(),
                    ui_kit_css_bytes: None,
                    worker_prelude_js: None,
                    design: OriginDesignState {
                        tokens: BTreeMap::new(),
                        is_dark: false,
                        env: json!({}),
                    },
                    ui_rpc: Arc::clone(&noop_rpc),
                    http_auth: deny_http.clone(),
                },
            )
            .await
            .err()
            .expect("malformed frame_ancestors must fail closed at startup");
            assert_eq!(err.code, ClientErrorCode::InvalidInput);
        }

        // 2. `<head` injection boundary MUST NOT match `<header>`, and MUST inject into real `<head ...>`.
        let header_only = "<header><h1>Banner</h1></header><main>body</main>";
        let injected_header_only = inject_minimal_origin_head(header_only, "sec123", false);
        assert!(
            injected_header_only.starts_with("<!doctype html><html><head>"),
            "must wrap document instead of injecting inside <header>: {injected_header_only}"
        );
        assert!(injected_header_only.contains("<header><h1>Banner</h1></header>"));

        let header_then_head = "<header>x</header><head class=\"ok\"><title>T</title></head>";
        let injected_real_head = inject_minimal_origin_head(header_then_head, "sec123", false);
        assert!(
            injected_real_head.contains("<header>x</header><head class=\"ok\"><link "),
            "must skip <header> and inject after real <head ...>: {injected_real_head}"
        );

        // 3. `extract_inline_bytes` MUST reject malformed base64 while keeping empty writes valid.
        let bad_b64 = extract_inline_bytes(&json!({ "base64": "!!!not-valid-base64!!!" }), None)
            .expect_err("malformed base64 must be rejected");
        assert_eq!(bad_b64.code, ClientErrorCode::InvalidInput);
        assert_eq!(
            extract_inline_bytes(&json!({ "base64": "" }), None).expect("empty base64"),
            Vec::<u8>::new()
        );
        assert_eq!(
            extract_inline_bytes(&json!({}), None).expect("omitted payload"),
            Vec::<u8>::new()
        );
        assert_eq!(
            extract_inline_bytes(&json!({ "base64": "aGk=" }), None).expect("valid base64"),
            b"hi".to_vec()
        );

        // 4. Real TCP server boundary checks: Host, Origin, pre-auth WS token, and SVG sandbox CSP.
        let handle = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 1,
                process: dummy_process(vec![]),
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc: noop_rpc,
                http_auth: deny_http,
            },
        )
        .await
        .expect("start server");

        let client = reqwest::Client::new();

        // 4a. Forged Host header -> 403 Forbidden.
        let bad_host = client
            .get(format!("{}/hello.txt", handle.origin))
            .header(header::HOST, "evil.example")
            .send()
            .await
            .expect("bad host req");
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // 4b. Forged Origin header on RPC -> 403 Forbidden.
        let bad_origin_rpc = client
            .post(format!("{}/_spacekernel/rpc", handle.origin))
            .header(header::ORIGIN, "https://evil.example")
            .header("x-spacekernel-token", &handle.inner.rpc_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "method": "test.echo", "params": {} }).to_string())
            .send()
            .await
            .expect("bad origin rpc");
        assert_eq!(bad_origin_rpc.status(), StatusCode::FORBIDDEN);

        // 4c. Invalid pre-auth WS token header -> 403 Forbidden before upgrade.
        let bad_ws = client
            .get(format!("{}/_spacekernel/events", handle.origin))
            .header(header::ORIGIN, &handle.origin)
            .header("x-spacekernel-token", "wrong-token")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .expect("bad ws token");
        assert_eq!(bad_ws.status(), StatusCode::FORBIDDEN);

        // 4d. Static SVG asset receives strict sandbox CSP.
        let svg_res = client
            .get(format!("{}/icon.svg", handle.origin))
            .send()
            .await
            .expect("svg req");
        assert_eq!(svg_res.status(), StatusCode::OK);
        let svg_csp = svg_res
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .expect("svg csp")
            .to_str()
            .expect("utf8");
        assert!(svg_csp.contains("default-src 'none'"));
        assert!(svg_csp.contains("sandbox"));

        handle.shutdown();

        // 5. Poisoned AllowedLoopbackPorts fails closed for admission & navigation checks.
        let poisoned_ports = AllowedLoopbackPorts::default();
        assert!(poisoned_ports.register(41_001));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = poisoned_ports.inner.write().expect("lock");
            panic!("poison AllowedLoopbackPorts");
        }));
        assert!(
            !poisoned_ports.is_active(41_001),
            "poisoned port allowlist must deny navigation fail-closed"
        );
        assert!(
            !poisoned_ports.register(41_002),
            "poisoned port allowlist must refuse new port registration"
        );
    }

    #[tokio::test]
    async fn boot_sdk_injects_launch_target_and_isolates_multi_node_same_pid_origins() {
        let ports = Arc::new(AllowedLoopbackPorts::default());
        let noop_rpc: UiRpcCallback =
            Arc::new(|_, _, _, _, _| Box::pin(async { Ok(UiRpcOutput::json(Value::Null)) }));
        let deny_http = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| {
            Err(ProxyError::Forbidden("denied".to_owned()))
        }));
        let target = OpenTargetInfo {
            handle_id: "h-doc-1".to_owned(),
            path: "/open/h-doc-1/notes.md".to_owned(),
            display_path: "/notes.md".to_owned(),
            name: "notes.md".to_owned(),
            mime: "text/markdown".to_owned(),
            action: space_os::runtime_services::model::OpenActionKind::Edit,
            writable: true,
        };

        let h1 = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 10,
                process: dummy_process(vec![]),
                launch_target: Some(target.clone()),
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"/*sdk*/".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc: Arc::clone(&noop_rpc),
                http_auth: deny_http.clone(),
            },
        )
        .await
        .expect("start node 10 origin");

        let h2 = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 20,
                process: dummy_process(vec![]),
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"/*sdk*/".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc: noop_rpc,
                http_auth: deny_http,
            },
        )
        .await
        .expect("start node 20 origin with same pid");

        assert_eq!(h1.pid, h2.pid);
        assert_ne!(h1.port, h2.port);
        assert_ne!(h1.origin, h2.origin);

        let client = reqwest::Client::new();
        let entry1 = client.get(&h1.launch_url).send().await.expect("entry1");
        assert_eq!(entry1.status(), StatusCode::OK);
        let html1 = entry1.text().await.expect("html1");
        let sdk_prefix = "/s/";
        let start = html1.find(sdk_prefix).expect("sdk url in entry1");
        let rest = &html1[start..];
        let end = rest.find('"').expect("closing quote");
        let sdk_path1 = &rest[..end];

        let sdk_res1 = client
            .get(format!("{}{sdk_path1}", h1.origin))
            .send()
            .await
            .expect("sdk1");
        assert_eq!(sdk_res1.status(), StatusCode::OK);
        let sdk_body1 = sdk_res1.text().await.expect("sdk body1");
        assert!(sdk_body1.contains("\"launchTarget\""));
        assert!(sdk_body1.contains("\"/open/h-doc-1/notes.md\""));
        assert!(sdk_body1.contains("\"handleId\":\"h-doc-1\""));

        // Replay of one-shot boot SDK URL must fail closed with 403.
        let sdk_replay = client
            .get(format!("{}{sdk_path1}", h1.origin))
            .send()
            .await
            .expect("sdk replay");
        assert_eq!(sdk_replay.status(), StatusCode::FORBIDDEN);

        // Node 20 origin (same PID, no launchTarget) must not receive node 10's target.
        let entry2 = client.get(&h2.launch_url).send().await.expect("entry2");
        assert_eq!(entry2.status(), StatusCode::OK);
        let html2 = entry2.text().await.expect("html2");
        let start2 = html2.find(sdk_prefix).expect("sdk url in entry2");
        let rest2 = &html2[start2..];
        let end2 = rest2.find('"').expect("closing quote");
        let sdk_path2 = &rest2[..end2];
        let sdk_res2 = client
            .get(format!("{}{sdk_path2}", h2.origin))
            .send()
            .await
            .expect("sdk2");
        assert_eq!(sdk_res2.status(), StatusCode::OK);
        let sdk_body2 = sdk_res2.text().await.expect("sdk body2");
        assert!(!sdk_body2.contains("\"launchTarget\""));

        h1.shutdown();
        h2.shutdown();
    }

    #[tokio::test]
    async fn fs_media_handle_streams_pinned_http_206_and_revokes_on_close() {
        node_bootstrap::ensure_platform_driver_registered();
        let tmp = std::env::temp_dir().join(format!(
            "sk-local-origin-media-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let data_dir = tmp.join("node");
        let key_file = tmp.join("master.key");
        std::fs::create_dir_all(&data_dir).expect("mkdir");

        let node_id = host::open_node(
            data_dir.to_string_lossy().into_owned(),
            Some(key_file.to_string_lossy().into_owned()),
            None,
            true,
        )
        .await
        .expect("open node");
        let init = host::create_node_identity(node_id)
            .await
            .expect("create identity");
        let personal_staged = host::begin_create_space(node_id, Some(init.personal_space_hex))
            .await
            .expect("begin personal space");
        host::host_space_fs_mkdir(
            node_id,
            space_os::runtime_services::model::HostSpaceFsTarget::Staging {
                staging_id: personal_staged.staging_id.clone(),
            },
            "/data".to_owned(),
            Some(space_os::runtime_services::model::FsWritePolicy::DomainEditors),
        )
        .await
        .expect("mkdir personal /data");
        host::commit_create_space(node_id, personal_staged.staging_id)
            .await
            .expect("commit personal space");

        let staged = host::begin_create_space(node_id, None)
            .await
            .expect("begin space");
        host::host_space_fs_mkdir(
            node_id,
            space_os::runtime_services::model::HostSpaceFsTarget::Staging {
                staging_id: staged.staging_id.clone(),
            },
            "/data".to_owned(),
            Some(space_os::runtime_services::model::FsWritePolicy::DomainEditors),
        )
        .await
        .expect("mkdir /data");
        let space = host::commit_create_space(node_id, staged.staging_id)
            .await
            .expect("commit space");
        let wb = host::proc_spawn_workbench(
            node_id,
            space_os::runtime_services::model::TargetKindInfo::SessionGraphical,
        )
        .await
        .expect("spawn workbench");
        let files_spawn = host::proc_spawn_instance(
            node_id,
            wb.pid,
            None,
            "sys.files".to_owned(),
            space_os::runtime_services::model::LaunchOriginKind::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn files");
        let proc = files_spawn.launched.expect("files launched");
        let pid = proc.pid;

        let clip_path = format!("/spaces/{}/data/clip.mp4", space.space_hex);
        let v1_bytes = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
        let v2_bytes = b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_vec();
        host::fs_write(node_id, pid, clip_path.clone(), v1_bytes.clone())
            .await
            .expect("write v1");

        let ports = Arc::new(AllowedLoopbackPorts::default());
        let noop_ui: UiRpcCallback = Arc::new(|_pid, m, _p, _c, _bin| {
            Box::pin(async move {
                Err(ClientError::new(
                    ClientErrorCode::Unsupported,
                    format!("unexpected {m}"),
                ))
            })
        });
        let deny_http = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| {
            Err(ProxyError::Forbidden("denied".to_owned()))
        }));
        let handle = start_local_origin_server(
            ports,
            LocalOriginConfig {
                node_id,
                process: proc,
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc: noop_ui,
                http_auth: deny_http,
            },
        )
        .await
        .expect("start origin");

        let client = reqwest::Client::new();
        // 1. Open read-only handle and resolve Native HTTP 206 URL via RPC
        let handle_id = host::fs_open(node_id, pid, clip_path.clone(), false)
            .await
            .expect("fs open");
        let rpc_body = serde_json::to_string(&json!({
            "method": "fs.getReadUrl",
            "params": { "handleId": handle_id }
        }))
        .expect("serialize rpc");
        let rpc_res = client
            .post(format!("{}/_spacekernel/rpc", handle.origin))
            .header("Origin", &handle.origin)
            .header("X-SpaceKernel-Token", &handle.inner.rpc_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_body)
            .send()
            .await
            .expect("rpc getReadUrl");
        assert_eq!(rpc_res.status(), StatusCode::OK);
        let rpc_json: Value =
            serde_json::from_str(&rpc_res.text().await.expect("rpc text")).expect("rpc json");
        let media_url = rpc_json["result"]["url"].as_str().expect("url").to_owned();

        // 2. HTTP 206 Range read returns exact v1 slice
        let r1 = client
            .get(&media_url)
            .header(header::RANGE, "bytes=10-15")
            .send()
            .await
            .expect("range 1");
        assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r1.headers().get(header::CONTENT_TYPE).unwrap(), "video/mp4");
        assert_eq!(
            r1.headers().get(header::CONTENT_RANGE).unwrap(),
            &format!("bytes 10-15/{}", v1_bytes.len())
        );
        assert_eq!(r1.bytes().await.unwrap().as_ref(), b"ABCDEF");

        // 3. Overwriting file mid-playback stays pinned to v1 snapshot on open handle
        host::fs_write(node_id, pid, clip_path, v2_bytes)
            .await
            .expect("write v2");
        let r2 = client
            .get(&media_url)
            .header(header::RANGE, "bytes=0-9")
            .send()
            .await
            .expect("range 2");
        assert_eq!(r2.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r2.bytes().await.unwrap().as_ref(), b"0123456789");

        // 4. Wrong media token & document navigation fail closed
        let bad_token = client
            .get(format!(
                "{}{FS_MEDIA_ROUTE_PREFIX}wrong/{handle_id}",
                handle.origin
            ))
            .send()
            .await
            .expect("bad token");
        assert_eq!(bad_token.status(), StatusCode::FORBIDDEN);

        let nav_attempt = client
            .get(&media_url)
            .header("Sec-Fetch-Dest", "document")
            .send()
            .await
            .expect("nav attempt");
        assert_eq!(nav_attempt.status(), StatusCode::FORBIDDEN);

        // 5. Closing handle immediately revokes media URL
        host::fs_close(node_id, pid, handle_id)
            .await
            .expect("close handle");
        let after_close = client.get(&media_url).send().await.expect("after close");
        assert_eq!(after_close.status(), StatusCode::NOT_FOUND);

        handle.shutdown();
        let _ = host::close_node(node_id).await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn worker_origin_serves_boot_prelude_entry_with_strict_csp_and_ordered_srv_binary_rpc() {
        // 1. HTML comment before <head> still injects inside <head>; unclosed comment fails closed.
        let commented = "<!-- license header --><!doctype html><html><head><title>App</title></head><body>ok</body></html>";
        let injected = inject_minimal_origin_head(commented, "sec-abc", false);
        assert!(
            injected.contains("<head><link "),
            "comment preceding <head> should still inject into <head>: {injected}"
        );
        let unclosed = "<!-- unclosed <head><title>Fake</title></head>";
        let wrapped = inject_minimal_origin_head(unclosed, "sec-abc", false);
        assert!(
            wrapped.starts_with("<!doctype html><html><head>"),
            "unclosed comment must fail closed by wrapping document: {wrapped}"
        );

        // 2. Zero-capability surface gets strictly allowlisted env (no spaceHex/userHex/surfacePrefs leak).
        let ports = Arc::new(AllowedLoopbackPorts::default());
        let bin_rpc: UiRpcCallback = Arc::new(|_pid, method, _params, _conn, bin| {
            Box::pin(async move {
                if method == "custom.echoBytes" {
                    let bytes = bin.unwrap_or_default();
                    return Ok(UiRpcOutput::with_binary(
                        json!({ "count": bytes.len() }),
                        "bytes".to_owned(),
                        bytes,
                    ));
                }
                Ok(UiRpcOutput::json(Value::Null))
            })
        });
        let deny_http = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| {
            Err(ProxyError::Forbidden("denied".to_owned()))
        }));
        let gui = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 7,
                process: dummy_process(vec![]),
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: b"/*sdk*/".to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: true,
                    env: json!({
                        "locale": "en",
                        "isDark": true,
                        "spaceHex": "deadbeef",
                        "spaceName": "Secret Space",
                        "spaceRole": "Owner",
                        "canWriteSpace": true,
                        "isPersonalSpace": false,
                        "userHex": "cafebabe",
                        "surfacePrefs": { "wallpaper": "secret" },
                        "hostAssets": { "backdrop": { "revision": 1 } },
                        "storagePersistence": "granted",
                    }),
                },
                ui_rpc: bin_rpc.clone(),
                http_auth: deny_http.clone(),
            },
        )
        .await
        .expect("start gui");

        let client = reqwest::Client::new();
        let boot = client.get(&gui.launch_url).send().await.expect("boot");
        assert_eq!(boot.status(), StatusCode::OK);
        let sdk_url = format!(
            "{}/s/{}/spacekernel.js",
            gui.origin, gui.inner.sdk_boot_secret
        );
        let sdk_text = client
            .get(&sdk_url)
            .send()
            .await
            .expect("sdk")
            .text()
            .await
            .expect("sdk text");
        assert!(sdk_text.contains("\"locale\":\"en\""));
        assert!(!sdk_text.contains("Secret Space"));
        assert!(!sdk_text.contains("deadbeef"));
        assert!(!sdk_text.contains("cafebabe"));
        assert!(!sdk_text.contains("\"surfacePrefs\""));
        assert!(!sdk_text.contains("\"personalSpaceHex\""));

        // 3. Fallback UI RPC preserves binary payloads in both directions via spacekernel-frame.
        let req_frame = encode_spacekernel_frame(
            &json!({ "method": "custom.echoBytes", "params": {} }),
            &[1, 2, 3, 4, 5],
        )
        .expect("encode req frame");
        let bin_res = client
            .post(format!("{}/_spacekernel/rpc", gui.origin))
            .header(header::ORIGIN, &gui.origin)
            .header("x-spacekernel-token", &gui.inner.rpc_token)
            .header(header::CONTENT_TYPE, SPACEKERNEL_FRAME_MIME)
            .body(req_frame)
            .send()
            .await
            .expect("bin rpc");
        assert_eq!(bin_res.status(), StatusCode::OK);
        assert_eq!(
            bin_res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(SPACEKERNEL_FRAME_MIME)
        );
        let resp_bytes = bin_res.bytes().await.expect("resp bytes");
        let (resp_hdr, resp_tail) = decode_spacekernel_frame(&resp_bytes).expect("decode resp");
        assert_eq!(resp_hdr["ok"], true);
        assert_eq!(resp_hdr["binaryKey"], "bytes");
        assert_eq!(resp_hdr["result"]["count"], 5);
        assert_eq!(resp_tail, vec![1, 2, 3, 4, 5]);

        // 4. Dedicated ordered /srv channel survives >300 fs-watch events without dropping /srv frames.
        let ws_url = format!("ws://127.0.0.1:{}/_spacekernel/events", gui.port);
        let ws_req = http::Request::builder()
            .uri(&ws_url)
            .header("Host", format!("127.0.0.1:{}", gui.port))
            .header("Origin", &gui.origin)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
            .await
            .expect("ws connect");
        ws.send(WsMessage::Text(
            json!({ "type": "auth", "token": gui.inner.rpc_token })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        for seq in 0u32..320 {
            gui.push_event("fs-watch", json!({ "watchId": "w", "seq": seq }));
        }
        for seq in 0u8..5 {
            gui.push_srv_binary_event(
                json!({ "connectionId": "c1", "serviceId": "svc", "data": { "seq": u64::from(seq) } }),
                "payload",
                &[seq],
            );
        }
        let mut seen_srv_seqs = Vec::new();
        while seen_srv_seqs.len() < 5 {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("ws frame timeout")
                .expect("ws item")
                .expect("ws ok");
            if let WsMessage::Binary(raw) = msg {
                let (hdr, payload) = decode_spacekernel_frame(&raw).expect("decode srv frame");
                if hdr["event"] == "srv-event" {
                    seen_srv_seqs.push((hdr["data"]["seq"].as_u64().unwrap(), payload));
                }
            }
        }
        assert_eq!(
            seen_srv_seqs,
            vec![
                (0, vec![0]),
                (1, vec![1]),
                (2, vec![2]),
                (3, vec![3]),
                (4, vec![4]),
            ]
        );
        gui.shutdown();

        // 5. Worker-mode origin serves /_spacekernel/worker-boot, prelude, and entry with NATIVE_WORKER_SCRIPT_CSP.
        let mut worker_proc = dummy_process(vec![]);
        worker_proc.kind = ProcessKindInfo::Service;
        worker_proc.entry_path = "worker.js".to_owned();
        worker_proc.entry_html = "export const ok = true;".to_owned();
        let worker = start_local_origin_server(
            Arc::clone(&ports),
            LocalOriginConfig {
                node_id: 7,
                process: worker_proc,
                launch_target: None,
                frame_ancestors: "tauri://localhost".to_owned(),
                sdk_js_bytes: Vec::new(),
                ui_kit_css_bytes: None,
                worker_prelude_js: Some(b"/*worker-prelude*/".to_vec()),
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc: bin_rpc,
                http_auth: deny_http,
            },
        )
        .await
        .expect("start worker origin");
        assert!(worker.is_worker);
        assert!(worker.launch_url.contains("/_spacekernel/worker-boot/"));
        let boot_res = client
            .get(&worker.launch_url)
            .send()
            .await
            .expect("worker boot");
        assert_eq!(boot_res.status(), StatusCode::OK);
        let boot_csp = boot_res
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(boot_csp.contains("worker-src 'self'"));
        assert!(boot_csp.contains("connect-src 'none'"));
        let boot_replay = client
            .get(&worker.launch_url)
            .send()
            .await
            .expect("worker boot replay");
        assert_eq!(boot_replay.status(), StatusCode::FORBIDDEN);

        let prelude_url = worker.worker_prelude_url.as_ref().expect("prelude url");
        let prelude_res = client.get(prelude_url).send().await.expect("prelude");
        assert_eq!(prelude_res.status(), StatusCode::OK);
        assert_eq!(
            prelude_res
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(NATIVE_WORKER_SCRIPT_CSP)
        );
        assert_eq!(prelude_res.text().await.unwrap(), "/*worker-prelude*/");

        let entry_url = worker.worker_entry_url.as_ref().expect("entry url");
        let entry_res = client.get(entry_url).send().await.expect("entry");
        assert_eq!(entry_res.status(), StatusCode::OK);
        assert_eq!(
            entry_res
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(NATIVE_WORKER_SCRIPT_CSP)
        );
        assert_eq!(entry_res.text().await.unwrap(), "export const ok = true;");
        worker.shutdown();
    }
}
