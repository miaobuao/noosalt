#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

#[cfg(not(target_arch = "wasm32"))]
pub mod android_push;
#[cfg(not(target_arch = "wasm32"))]
pub mod http_proxy;
#[cfg(not(target_arch = "wasm32"))]
pub mod local_origin;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_picker;
#[cfg(not(target_arch = "wasm32"))]
pub mod updater;

#[cfg(not(target_arch = "wasm32"))]
mod native_app {
    use std::collections::{BTreeMap, HashMap};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use base64::Engine as _;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use space_os::runtime_services::error::{ClientError, ClientErrorCode};
    use space_os::runtime_services::host;
    use space_os::runtime_services::host_dispatch::dispatch_host_command;
    use space_os::runtime_services::model::{
        CommittedOpenOutcome, FsMountInfo, HandleResourceKindInfo, LaunchOriginKind,
        LaunchedProcessInfo, OpenActionKind, OpenTargetInfo, PickedHandleInfo, ProcessKindInfo,
        SaveBindingSpec, TargetKindInfo,
    };
    #[cfg(desktop)]
    use tauri::menu::{MenuBuilder, MenuItemBuilder, SubmenuBuilder};
    use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
    #[cfg(desktop)]
    use tauri::{LogicalPosition, LogicalSize, WindowEvent};
    use tokio::sync::oneshot;

    use crate::http_proxy::TargetAuthorizer;
    use crate::local_origin::{
        AllowedLoopbackPorts, LaunchedProcessSummary, LocalOriginConfig, LocalOriginServerHandle,
        OriginDesignState, UiRpcCallback, UiRpcOutput, decode_spacekernel_frame,
        encode_spacekernel_frame, parse_fs_mounts, start_local_origin_server,
    };

    type PendingUiRpcMap =
        Arc<Mutex<HashMap<String, oneshot::Sender<Result<UiRpcOutput, ClientError>>>>>;

    struct HostState {
        ports: Arc<AllowedLoopbackPorts>,
        origins: Arc<Mutex<HashMap<(u64, u64), LocalOriginServerHandle>>>,
        event_subs: Mutex<HashMap<String, Arc<AtomicBool>>>,
        pending_ui_rpcs: PendingUiRpcMap,
        next_sub_id: AtomicU64,
        next_ui_rpc_id: Arc<AtomicU64>,
        selftest_path: Option<PathBuf>,
    }

    impl HostState {
        fn new(selftest_path: Option<PathBuf>) -> Self {
            Self {
                ports: Arc::new(AllowedLoopbackPorts::default()),
                origins: Arc::new(Mutex::new(HashMap::new())),
                event_subs: Mutex::new(HashMap::new()),
                pending_ui_rpcs: Arc::new(Mutex::new(HashMap::new())),
                next_sub_id: AtomicU64::new(1),
                next_ui_rpc_id: Arc::new(AtomicU64::new(1)),
                selftest_path,
            }
        }

        fn make_ui_rpc_callback(&self, app: AppHandle, node_id: u64) -> UiRpcCallback {
            let pending = Arc::clone(&self.pending_ui_rpcs);
            let counter = Arc::clone(&self.next_ui_rpc_id);
            Arc::new(move |pid, method, params, connection_id, binary| {
                let app_handle = app.clone();
                let pending_map = Arc::clone(&pending);
                let id_num = counter.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    let request_id = format!("ui-rpc-{id_num}");
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut guard = pending_map.lock().map_err(|_| {
                            ClientError::internal("pending UI RPC registry lock poisoned")
                        })?;
                        guard.insert(request_id.clone(), tx);
                    }
                    let params_json =
                        serde_json::to_string(&params).unwrap_or_else(|_| "{}".to_owned());
                    let binary_base64 =
                        binary.map(|b| base64::engine::general_purpose::STANDARD.encode(b));
                    if let Err(err) = app_handle.emit(
                        "host://rpc-ui",
                        json!({
                            "requestId": request_id,
                            "nodeId": node_id,
                            "pid": pid,
                            "method": method,
                            "paramsJson": params_json,
                            "connectionId": connection_id,
                            "binaryBase64": binary_base64,
                        }),
                    ) {
                        // Best-effort cleanup of the pending waiter entry on emit failure.
                        let mut guard = pending_map.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&request_id);
                        return Err(ClientError::internal(format!("emit UI RPC: {err}")));
                    }
                    match rx.await {
                        Ok(res) => res,
                        Err(_) => Err(ClientError::new(
                            ClientErrorCode::Cancelled,
                            "UI RPC channel closed",
                        )),
                    }
                })
            })
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnWorkbenchReq {
        node_id: u64,
        target_kind: TargetKindInfo,
        tokens: BTreeMap<String, String>,
        is_dark: bool,
        env: Value,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnInstanceReq {
        node_id: u64,
        caller_pid: u64,
        app_id: String,
        #[serde(default)]
        source_space_hex: Option<String>,
        #[serde(default)]
        domain_hex: Option<String>,
        #[serde(default)]
        unit_id: Option<String>,
        #[serde(default)]
        instance_key: Option<String>,
        #[serde(default)]
        source_surface: Option<String>,
        #[serde(default)]
        focus_grant: Option<String>,
        #[serde(default)]
        seat_epoch: Option<u64>,
        #[serde(default)]
        launch_origin: Option<LaunchOriginKind>,
        tokens: BTreeMap<String, String>,
        is_dark: bool,
        env: Value,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnWorkerReq {
        node_id: u64,
        app_id: String,
        #[serde(default)]
        source_space_hex: Option<String>,
        unit_id: String,
        prelude_js: String,
        tokens: BTreeMap<String, String>,
        is_dark: bool,
        env: Value,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnedWorkerWire {
        process: LaunchedProcessSummary,
        origin: String,
        boot_url: String,
        prelude_url: String,
        entry_url: String,
        attach_nonce: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CommitOpenReq {
        node_id: u64,
        caller_pid: u64,
        desktop_pid: u64,
        path: String,
        action: OpenActionKind,
        target_app_id: String,
        #[serde(default)]
        target_source_space_hex: Option<String>,
        #[serde(default)]
        save_binding: Option<SaveBindingSpec>,
        tokens: BTreeMap<String, String>,
        is_dark: bool,
        env: Value,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct UpdateTokensReq {
        #[serde(default)]
        node_id: Option<u64>,
        tokens: BTreeMap<String, String>,
        is_dark: bool,
        env: Value,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct UiRpcReply {
        request_id: String,
        ok: bool,
        #[serde(default)]
        result: Option<Value>,
        #[serde(default)]
        result_json: Option<String>,
        #[serde(default)]
        binary_key: Option<String>,
        #[serde(default)]
        binary_base64: Option<String>,
        #[serde(default)]
        error_code: Option<space_os::runtime_services::error::ClientErrorCode>,
        #[serde(default)]
        error_message: Option<String>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnedSurfaceWire {
        process: LaunchedProcessSummary,
        launch_url: String,
        origin: String,
        port: u16,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnedInstanceWire {
        launched: Option<SpawnedSurfaceWire>,
        event_json: String,
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", content = "value", rename_all = "camelCase")]
    enum CommittedOpenNativeOutcome {
        ReusedExisting { pid: u64 },
        SpawnedNew(Box<SpawnedSurfaceWire>),
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CommittedOpenNativeWire {
        outcome: CommittedOpenNativeOutcome,
        target: OpenTargetInfo,
        instance_id: String,
        surface_id: String,
    }

    fn main_window_frame_ancestors(app: &AppHandle) -> String {
        if let Some(win) = app.get_webview_window("main")
            && let Ok(url) = win.url()
        {
            let scheme = url.scheme();
            if scheme == "tauri" {
                return "tauri://localhost".to_owned();
            }
            if let Some(host_str) = url.host_str() {
                if let Some(port) = url.port() {
                    return format!("{scheme}://{host_str}:{port}");
                }
                return format!("{scheme}://{host_str}");
            }
        }
        "tauri://localhost http://tauri.localhost https://tauri.localhost".to_owned()
    }

    /// Clears WebView browsing data across all platforms via Tauri's native API. Invoked on
    /// app startup (before any app surface mounts) and full account-switch teardown so residual
    /// storage from prior sessions or OS-reused loopback ports can never cross accounts/restarts.
    /// Individual surface closes stay isolated in-session via non-reused ephemeral ports.
    fn clear_webview_browsing_data(app: &AppHandle) -> Result<(), String> {
        let Some(win) = app.get_webview_window("main") else {
            return Ok(());
        };
        win.clear_all_browsing_data()
            .map_err(|err| format!("clear webview browsing data: {err}"))
    }

    async fn mount_origin_for_process(
        app: &AppHandle,
        state: &HostState,
        node_id: u64,
        process: LaunchedProcessInfo,
        launch_target: Option<OpenTargetInfo>,
        design: OriginDesignState,
    ) -> Result<SpawnedSurfaceWire, String> {
        let pid = process.pid;
        if process.kind != ProcessKindInfo::Gui {
            drop(host::proc_kill(node_id, pid).await);
            return Err("refusing to mount GUI origin for non-GUI process".to_owned());
        }
        let sdk_js_bytes = match host::read_sys_asset("/sys/sdk/spacekernel.js".to_owned()).await {
            Ok(bytes) => bytes,
            Err(e) => {
                drop(host::proc_kill(node_id, pid).await);
                return Err(e.message);
            }
        };
        let ui_kit_css_bytes = if process.ui_kit {
            host::read_sys_asset("/sys/sdk/ui.css".to_owned())
                .await
                .ok()
        } else {
            None
        };
        let handle = match start_local_origin_server(
            Arc::clone(&state.ports),
            LocalOriginConfig {
                node_id,
                process,
                launch_target,
                frame_ancestors: main_window_frame_ancestors(app),
                sdk_js_bytes,
                ui_kit_css_bytes,
                worker_prelude_js: None,
                design,
                ui_rpc: state.make_ui_rpc_callback(app.clone(), node_id),
                http_auth: TargetAuthorizer::Kernel { node_id, pid },
            },
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                drop(host::proc_kill(node_id, pid).await);
                return Err(e.message);
            }
        };

        let wire = SpawnedSurfaceWire {
            process: handle.summary.clone(),
            launch_url: handle.launch_url.clone(),
            origin: handle.origin.clone(),
            port: handle.port,
        };

        let insert_res = {
            match state.origins.lock() {
                Ok(mut guard) => Ok(guard.insert((node_id, pid), handle)),
                Err(_) => {
                    handle.shutdown();
                    Err("origin server registry lock poisoned".to_owned())
                }
            }
        };
        let prev = match insert_res {
            Ok(prev) => prev,
            Err(err) => {
                drop(host::proc_kill(node_id, pid).await);
                return Err(err);
            }
        };
        if let Some(old) = prev {
            old.shutdown();
        }
        Ok(wire)
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PickOsHandlesReq {
        node_id: u64,
        pid: u64,
        kind: HandleResourceKindInfo,
        intent: String,
        #[serde(default)]
        multiple: bool,
        #[serde(default)]
        suggested_name: Option<String>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct NativePickGrantResultWire {
        status: &'static str,
        handles: Vec<PickedHandleInfo>,
        mounts: Vec<FsMountInfo>,
    }

    #[tauri::command]
    async fn host_pick_and_grant_os_handles(
        state: State<'_, HostState>,
        req: PickOsHandlesReq,
    ) -> Result<NativePickGrantResultWire, String> {
        use crate::native_picker::{
            NativePickIntent, NativePickKind, NativePickOutcome, pick_os_paths,
        };

        let pick_kind = match req.kind {
            HandleResourceKindInfo::File => NativePickKind::File,
            HandleResourceKindInfo::Directory => NativePickKind::Directory,
        };
        let pick_intent = match req.intent.as_str() {
            "save" => NativePickIntent::Save,
            _ => NativePickIntent::Open,
        };
        let outcome = pick_os_paths(
            pick_kind,
            pick_intent,
            req.multiple,
            req.suggested_name.as_deref(),
        )
        .await?;

        let paths = match outcome {
            NativePickOutcome::Selected(paths) => paths,
            NativePickOutcome::Cancelled => {
                return Ok(NativePickGrantResultWire {
                    status: "cancelled",
                    handles: Vec::new(),
                    mounts: Vec::new(),
                });
            }
            NativePickOutcome::Unsupported => {
                return Ok(NativePickGrantResultWire {
                    status: "unsupported",
                    handles: Vec::new(),
                    mounts: Vec::new(),
                });
            }
        };

        let writable = pick_intent == NativePickIntent::Save;
        let allow_create =
            pick_intent == NativePickIntent::Save && pick_kind == NativePickKind::File;
        let mut handles = Vec::new();
        let mut mounts = Vec::new();
        for os_path in paths {
            let outcome = host::portal_grant_picked_host_path(
                req.node_id,
                req.pid,
                os_path,
                req.kind,
                writable,
                allow_create,
            )
            .await
            .map_err(|e| e.message)?;
            handles.push(outcome.handle);
            mounts = outcome.mounts;
        }
        if !mounts.is_empty()
            && let Ok(guard) = state.origins.lock()
            && let Some(origin) = guard.get(&(req.node_id, req.pid))
        {
            origin.update_mounts(mounts.clone());
        }
        Ok(NativePickGrantResultWire {
            status: "granted",
            handles,
            mounts,
        })
    }

    #[tauri::command]
    fn host_init(app: AppHandle, state: State<'_, HostState>) -> Result<Value, String> {
        node_bootstrap::ensure_platform_driver_registered();
        Ok(json!({
            "version": app.package_info().version.to_string(),
            "runtime": "tauri",
            "selftest": state.selftest_path.is_some(),
        }))
    }

    #[tauri::command]
    fn host_default_root_dir(app: AppHandle) -> Result<String, String> {
        if let Ok(override_dir) = std::env::var("SPACE_HOST_DATA_DIR")
            && !override_dir.trim().is_empty()
        {
            return Ok(override_dir);
        }
        let dir = app
            .path()
            .app_data_dir()
            .map_err(|e| format!("resolve app_data_dir: {e}"))?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("create app_data_dir: {e}"))?;
        Ok(dir.to_string_lossy().into_owned())
    }

    fn encode_ipc_invoke_response(
        header: &Value,
        binary: &[u8],
    ) -> Result<tauri::ipc::Response, String> {
        let frame = encode_spacekernel_frame(header, binary).map_err(|e| e.message)?;
        Ok(tauri::ipc::Response::new(frame))
    }

    fn parse_ipc_invoke_request(
        request: &tauri::ipc::Request<'_>,
    ) -> Result<(String, Value, Option<Vec<u8>>), ClientError> {
        match request.body() {
            tauri::ipc::InvokeBody::Raw(bytes) => {
                let (header, tail) = decode_spacekernel_frame(bytes)?;
                let command = header
                    .get("command")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ClientError::invalid_input("missing command in invoke frame"))?
                    .to_owned();
                let params = header
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                let binary = if tail.is_empty() { None } else { Some(tail) };
                Ok((command, params, binary))
            }
            tauri::ipc::InvokeBody::Json(val) => {
                let command = val
                    .get("command")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ClientError::invalid_input("missing command in JSON invoke"))?
                    .to_owned();
                let params = if let Some(raw_json) = val.get("paramsJson").and_then(Value::as_str) {
                    if raw_json.trim().is_empty() {
                        Value::Object(serde_json::Map::new())
                    } else {
                        serde_json::from_str(raw_json).map_err(|e| {
                            ClientError::invalid_input(format!("invalid paramsJson: {e}"))
                        })?
                    }
                } else {
                    val.get("params")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(serde_json::Map::new()))
                };
                let binary = match val.get("binaryBase64").and_then(Value::as_str) {
                    Some(b64) => Some(
                        base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| {
                                ClientError::invalid_input(format!("invalid base64 payload: {e}"))
                            })?,
                    ),
                    None => None,
                };
                Ok((command, params, binary))
            }
        }
    }

    fn apply_origin_permission_updates(
        origins: &HashMap<(u64, u64), LocalOriginServerHandle>,
        node_id: u64,
        updates_val: Option<&Value>,
        fallback_pid: Option<u64>,
        http_endpoint_revoked: bool,
    ) {
        let mut handled_any = false;
        if let Some(arr) = updates_val.and_then(Value::as_array) {
            for item in arr {
                let Some(pid) = item.get("pid").and_then(Value::as_u64) else {
                    continue;
                };
                let Some(origin) = origins.get(&(node_id, pid)) else {
                    continue;
                };
                handled_any = true;
                let prev_caps = origin.capabilities();
                let next_mounts = item
                    .get("mounts")
                    .and_then(parse_fs_mounts)
                    .unwrap_or_default();
                let next_caps: Vec<String> = item
                    .get("capabilities")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let http_cap_revoked = prev_caps
                    .iter()
                    .filter(|c| c.starts_with("io:http:"))
                    .any(|old| !next_caps.iter().any(|cur| cur == old));
                origin.update_permissions(next_mounts, next_caps);
                if http_cap_revoked || http_endpoint_revoked {
                    origin.abort_active_http_streams();
                }
            }
        }
        if !handled_any
            && http_endpoint_revoked
            && let Some(pid) = fallback_pid
            && let Some(origin) = origins.get(&(node_id, pid))
        {
            origin.abort_active_http_streams();
        }
    }

    #[tauri::command]
    async fn host_invoke(
        state: State<'_, HostState>,
        request: tauri::ipc::Request<'_>,
    ) -> Result<tauri::ipc::Response, String> {
        node_bootstrap::ensure_platform_driver_registered();
        let (command, params, binary) = match parse_ipc_invoke_request(&request) {
            Ok(parsed) => parsed,
            Err(err) => {
                return encode_ipc_invoke_response(
                    &json!({
                        "ok": false,
                        "code": err.code,
                        "message": err.message,
                    }),
                    &[],
                );
            }
        };

        let target_node_id = params.get("nodeId").and_then(Value::as_u64);
        let target_pid = params.get("pid").and_then(Value::as_u64);
        let target_is_http_endpoint = params
            .get("target")
            .and_then(|t| t.get("kind"))
            .and_then(Value::as_str)
            == Some("httpEndpoint");
        let requested_decision = params
            .get("decision")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        match dispatch_host_command(&command, params, binary).await {
            Ok(resp) => {
                if command == "close_node" {
                    if let Some(closed_node_id) = target_node_id {
                        let handles: Vec<LocalOriginServerHandle> = {
                            let mut guard = state.origins.lock().unwrap_or_else(|e| e.into_inner());
                            let keys: Vec<(u64, u64)> = guard
                                .keys()
                                .copied()
                                .filter(|(nid, _)| *nid == closed_node_id)
                                .collect();
                            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
                        };
                        for handle in handles {
                            handle.shutdown();
                        }
                    }
                } else if matches!(command.as_str(), "proc_kill" | "host_proc_kill") {
                    if let Some(nid) = target_node_id
                        && let Some(killed_arr) = resp.result.as_array()
                    {
                        let handles: Vec<LocalOriginServerHandle> = {
                            let mut guard = state.origins.lock().unwrap_or_else(|e| e.into_inner());
                            killed_arr
                                .iter()
                                .filter_map(Value::as_u64)
                                .filter_map(|pid| guard.remove(&(nid, pid)))
                                .collect()
                        };
                        for handle in handles {
                            handle.shutdown();
                        }
                    }
                } else if matches!(
                    command.as_str(),
                    "permissions_set_by_host"
                        | "permissions_commit_approval"
                        | "permissions_revoke_self"
                ) {
                    if let Some(nid) = target_node_id {
                        let http_endpoint_revoked = target_is_http_endpoint
                            && (command == "permissions_revoke_self"
                                || matches!(
                                    requested_decision.as_deref(),
                                    Some("deny" | "prompt")
                                )
                                || resp
                                    .result
                                    .get("state")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| s != "granted"));
                        let guard = state.origins.lock().unwrap_or_else(|e| e.into_inner());
                        apply_origin_permission_updates(
                            &guard,
                            nid,
                            resp.result.get("updates"),
                            target_pid,
                            http_endpoint_revoked,
                        );
                    }
                } else if matches!(
                    command.as_str(),
                    "portal_grant_picked_space_handle"
                        | "portal_grant_picked_space_save_file"
                        | "portal_register_external_mount"
                        | "portal_unregister_external_mount"
                ) && let (Some(nid), Some(pid)) = (target_node_id, target_pid)
                {
                    let mounts_val = resp.result.get("mounts").unwrap_or(&resp.result);
                    if let Some(next_mounts) = parse_fs_mounts(mounts_val)
                        && let Ok(guard) = state.origins.lock()
                        && let Some(origin) = guard.get(&(nid, pid))
                    {
                        origin.update_mounts(next_mounts);
                    }
                }
                crate::android_push::handle_host_command_effect(
                    &command,
                    target_node_id,
                    &resp.result,
                )
                .await;
                encode_ipc_invoke_response(
                    &json!({
                        "ok": true,
                        "result": resp.result,
                    }),
                    resp.binary.as_deref().unwrap_or(&[]),
                )
            }
            Err(err) => encode_ipc_invoke_response(
                &json!({
                    "ok": false,
                    "code": err.code,
                    "message": err.message,
                }),
                &[],
            ),
        }
    }

    #[tauri::command]
    fn host_subscribe_events(
        app: AppHandle,
        state: State<'_, HostState>,
        node_id: u64,
        cursor: u64,
    ) -> Result<String, String> {
        node_bootstrap::ensure_platform_driver_registered();
        let sub_id = format!("sub-{}", state.next_sub_id.fetch_add(1, Ordering::Relaxed));
        let active = Arc::new(AtomicBool::new(true));
        {
            let mut guard = state
                .event_subs
                .lock()
                .map_err(|_| "event subscription registry lock poisoned".to_owned())?;
            guard.insert(sub_id.clone(), Arc::clone(&active));
        }
        let emit_sub_id = sub_id.clone();
        let origins = Arc::clone(&state.origins);
        host::subscribe_events(node_id, cursor, move |mut batch| {
            if !active.load(Ordering::Acquire) {
                return false;
            }
            // Fast path: push service events (including true binary WebSocket frames) and
            // FS watch events directly to native `LocalOriginServer` handles in Rust so
            // binary payloads never cross Tauri IPC or get JSON-serialized as byte arrays.
            if let Ok(guard) = origins.lock() {
                batch.service_events.retain(|sev| {
                    let Some(handle) = guard.get(&(node_id, sev.pid)) else {
                        return true;
                    };
                    // Worker origins do not attach WebSockets; forward worker srv-events through HostStage.
                    if handle.is_worker {
                        return true;
                    }
                    let data: Value = if sev.event_json.trim().is_empty() {
                        Value::Object(serde_json::Map::new())
                    } else {
                        serde_json::from_str(&sev.event_json)
                            .unwrap_or_else(|_| Value::Object(serde_json::Map::new()))
                    };
                    let header = json!({
                        "connectionId": sev.connection_id,
                        "serviceId": sev.service_id,
                        "data": data,
                    });
                    if let Some(bytes) = sev.binary_payload.as_deref() {
                        handle.push_srv_binary_event(header, "payload", bytes);
                    } else {
                        handle.push_srv_event(header);
                    }
                    false
                });
                batch.fs_watch_events.retain(|wev| {
                    let Some(handle) = guard.get(&(node_id, wev.pid)) else {
                        return true;
                    };
                    if handle.is_worker {
                        return true;
                    }
                    handle.push_event(
                        "fs-watch",
                        json!({
                            "watchId": wev.watch_id,
                            "path": wev.path,
                            "lagged": wev.lagged,
                        }),
                    );
                    false
                });
            }
            if batch.events.is_empty()
                && batch.fs_watch_events.is_empty()
                && batch.service_events.is_empty()
                && batch.service_directives.is_empty()
                && !batch.lagged
                && batch.fault.is_none()
            {
                return true;
            }
            app.emit(
                "host://batch",
                json!({
                    "subId": emit_sub_id,
                    "batch": batch,
                }),
            )
            .is_ok()
        })
        .map_err(|e| e.message)?;
        Ok(sub_id)
    }

    #[tauri::command]
    fn host_unsubscribe_events(state: State<'_, HostState>, sub_id: String) {
        let mut guard = state.event_subs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = guard.remove(&sub_id) {
            flag.store(false, Ordering::Release);
        }
    }

    #[tauri::command]
    async fn origin_spawn_workbench(
        app: AppHandle,
        state: State<'_, HostState>,
        req: SpawnWorkbenchReq,
    ) -> Result<SpawnedSurfaceWire, String> {
        let process = host::proc_spawn_workbench(req.node_id, req.target_kind)
            .await
            .map_err(|e| e.message)?;
        mount_origin_for_process(
            &app,
            &state,
            req.node_id,
            process,
            None,
            OriginDesignState {
                tokens: req.tokens,
                is_dark: req.is_dark,
                env: req.env,
            },
        )
        .await
    }

    #[tauri::command]
    async fn origin_spawn_instance(
        app: AppHandle,
        state: State<'_, HostState>,
        req: SpawnInstanceReq,
    ) -> Result<SpawnedInstanceWire, String> {
        let _ = (&req.domain_hex, &req.unit_id, &req.instance_key);
        let res = host::proc_spawn_instance(
            req.node_id,
            req.caller_pid,
            req.source_space_hex,
            req.app_id,
            req.launch_origin.unwrap_or(LaunchOriginKind::Launcher),
            req.source_surface,
            req.focus_grant,
            req.seat_epoch,
        )
        .await
        .map_err(|e| e.message)?;

        let launched = match res.launched {
            Some(proc_info) => Some(
                mount_origin_for_process(
                    &app,
                    &state,
                    req.node_id,
                    proc_info,
                    None,
                    OriginDesignState {
                        tokens: req.tokens,
                        is_dark: req.is_dark,
                        env: req.env,
                    },
                )
                .await?,
            ),
            None => None,
        };

        Ok(SpawnedInstanceWire {
            launched,
            event_json: res.event_json,
        })
    }

    #[tauri::command]
    async fn origin_spawn_worker(
        app: AppHandle,
        state: State<'_, HostState>,
        req: SpawnWorkerReq,
    ) -> Result<SpawnedWorkerWire, String> {
        let process = host::proc_spawn_service_unit(
            req.node_id,
            req.app_id,
            req.source_space_hex,
            req.unit_id,
        )
        .await
        .map_err(|e| e.message)?;
        let pid = process.pid;
        let handle = match start_local_origin_server(
            Arc::clone(&state.ports),
            LocalOriginConfig {
                node_id: req.node_id,
                process,
                launch_target: None,
                frame_ancestors: main_window_frame_ancestors(&app),
                sdk_js_bytes: Vec::new(),
                ui_kit_css_bytes: None,
                worker_prelude_js: Some(req.prelude_js.into_bytes()),
                design: OriginDesignState {
                    tokens: req.tokens,
                    is_dark: req.is_dark,
                    env: req.env,
                },
                ui_rpc: state.make_ui_rpc_callback(app.clone(), req.node_id),
                http_auth: TargetAuthorizer::Kernel {
                    node_id: req.node_id,
                    pid,
                },
            },
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                drop(host::proc_kill(req.node_id, pid).await);
                return Err(e.message);
            }
        };

        let wire = SpawnedWorkerWire {
            process: handle.summary.clone(),
            origin: handle.origin.clone(),
            boot_url: handle.launch_url.clone(),
            prelude_url: handle.worker_prelude_url.clone().unwrap_or_default(),
            entry_url: handle.worker_entry_url.clone().unwrap_or_default(),
            attach_nonce: handle.worker_attach_nonce.clone().unwrap_or_default(),
        };

        let insert_res = match state.origins.lock() {
            Ok(mut guard) => Ok(guard.insert((req.node_id, pid), handle)),
            Err(_) => {
                handle.shutdown();
                Err("origin server registry lock poisoned".to_owned())
            }
        };
        let prev = match insert_res {
            Ok(prev) => prev,
            Err(err) => {
                drop(host::proc_kill(req.node_id, pid).await);
                return Err(err);
            }
        };
        if let Some(old) = prev {
            old.shutdown();
        }
        Ok(wire)
    }

    #[tauri::command]
    async fn origin_commit_open(
        app: AppHandle,
        state: State<'_, HostState>,
        req: CommitOpenReq,
    ) -> Result<CommittedOpenNativeWire, String> {
        let committed = host::sys_commit_open(
            req.node_id,
            req.caller_pid,
            req.desktop_pid,
            req.path,
            req.action,
            req.target_app_id,
            req.target_source_space_hex,
            req.save_binding,
        )
        .await
        .map_err(|e| e.message)?;

        let outcome = match committed.outcome {
            CommittedOpenOutcome::ReusedExisting { pid } => {
                CommittedOpenNativeOutcome::ReusedExisting { pid }
            }
            CommittedOpenOutcome::SpawnedNew(proc_info) => {
                let surface = mount_origin_for_process(
                    &app,
                    &state,
                    req.node_id,
                    *proc_info,
                    Some(committed.target.clone()),
                    OriginDesignState {
                        tokens: req.tokens,
                        is_dark: req.is_dark,
                        env: req.env,
                    },
                )
                .await?;
                CommittedOpenNativeOutcome::SpawnedNew(Box::new(surface))
            }
        };

        Ok(CommittedOpenNativeWire {
            outcome,
            target: committed.target,
            instance_id: committed.instance_id,
            surface_id: committed.surface_id,
        })
    }

    #[tauri::command]
    fn origin_close_surface(_app: AppHandle, state: State<'_, HostState>, node_id: u64, pid: u64) {
        let removed = {
            let mut guard = state.origins.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&(node_id, pid))
        };
        if let Some(handle) = removed {
            handle.shutdown();
        }
    }

    #[tauri::command]
    fn origin_push_event(
        state: State<'_, HostState>,
        node_id: u64,
        pid: u64,
        event_name: String,
        payload_json: String,
    ) {
        let payload: Value = serde_json::from_str(&payload_json)
            .unwrap_or_else(|_| Value::Object(Default::default()));
        let Ok(guard) = state.origins.lock() else {
            return;
        };
        if let Some(handle) = guard.get(&(node_id, pid)) {
            handle.push_event(&event_name, payload);
        }
    }

    #[tauri::command]
    fn origin_update_tokens(state: State<'_, HostState>, req: UpdateTokensReq) {
        let design = OriginDesignState {
            tokens: req.tokens,
            is_dark: req.is_dark,
            env: req.env,
        };
        let Ok(guard) = state.origins.lock() else {
            return;
        };
        for ((origin_nid, _), handle) in guard.iter() {
            if req.node_id.is_none_or(|nid| nid == *origin_nid) {
                handle.update_design(design.clone());
            }
        }
    }

    fn validate_external_url(raw: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("external URL is required".to_owned());
        }
        if trimmed.len() > 4096 {
            return Err("external URL exceeds maximum length".to_owned());
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("external URL contains invalid control characters".to_owned());
        }
        let parsed = url::Url::parse(trimmed).map_err(|_| "invalid external URL".to_owned())?;
        match parsed.scheme() {
            "http" | "https" => {
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(
                        "external URLs with embedded credentials are not allowed".to_owned()
                    );
                }
                if parsed.host_str().is_none_or(str::is_empty) {
                    return Err("external URL host is required".to_owned());
                }
            }
            "mailto" => {
                if parsed.path().trim().is_empty() {
                    return Err("mailto URL recipient is required".to_owned());
                }
            }
            other => {
                return Err(format!("unsupported external URL scheme '{other}'"));
            }
        }
        Ok(parsed.into())
    }

    #[tauri::command]
    async fn open_external_url(url: String) -> Result<(), String> {
        let normalized = validate_external_url(&url)?;
        #[cfg(target_os = "macos")]
        {
            let mut cmd = tokio::process::Command::new("open");
            cmd.arg("--")
                .arg(&normalized)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let mut child = cmd.spawn().map_err(|e| format!("open external URL: {e}"))?;
            tokio::spawn(async move {
                drop(child.wait().await);
            });
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let mut cmd = tokio::process::Command::new("xdg-open");
            cmd.arg(&normalized)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let mut child = cmd.spawn().map_err(|e| format!("open external URL: {e}"))?;
            tokio::spawn(async move {
                drop(child.wait().await);
            });
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let mut cmd = tokio::process::Command::new("rundll32");
            cmd.creation_flags(CREATE_NO_WINDOW)
                .arg("url.dll,FileProtocolHandler")
                .arg(&normalized)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let mut child = cmd.spawn().map_err(|e| format!("open external URL: {e}"))?;
            tokio::spawn(async move {
                drop(child.wait().await);
            });
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = normalized;
            Err("external URL opening is not supported on this platform".to_owned())
        }
    }

    #[tauri::command]
    fn host_clear_origin_data(app: AppHandle, _origin: String) -> Result<(), String> {
        clear_webview_browsing_data(&app)
    }

    #[tauri::command]
    fn host_switch_account_teardown(
        app: AppHandle,
        state: State<'_, HostState>,
    ) -> Result<(), String> {
        // 1. Stop all event subscriptions (best-effort teardown proceeds even across lock poison).
        {
            let mut subs = state.event_subs.lock().unwrap_or_else(|e| e.into_inner());
            for (_, flag) in subs.drain() {
                flag.store(false, Ordering::Release);
            }
        }
        // 2. Shutdown all per-PID LocalOriginServer instances & abort active HTTP/SSE streams.
        let handles: Vec<LocalOriginServerHandle> = {
            let mut guard = state.origins.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.shutdown();
        }
        // 3. Wipe shared WebView browsing data once all surfaces are shut down.
        let wipe_res = clear_webview_browsing_data(&app);
        // 4. Cancel any pending UI RPC waiters.
        {
            let mut pending = state
                .pending_ui_rpcs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.clear();
        }
        // 5. Immediately wipe Android preview keyring & Keystore key on account teardown.
        crate::android_push::wipe_preview_ring_sync_now();
        wipe_res
    }

    #[tauri::command]
    async fn android_push_list_distributors()
    -> Result<crate::android_push::AndroidPushDistributorsStatus, String> {
        crate::android_push::list_distributors().await
    }

    #[tauri::command]
    async fn android_push_select_distributor(
        distributor_package: String,
        vapid_public_key: Option<String>,
    ) -> Result<crate::android_push::AndroidPushActionResult, String> {
        crate::android_push::select_distributor(distributor_package, vapid_public_key).await
    }

    #[tauri::command]
    async fn android_push_unregister_distributor()
    -> Result<crate::android_push::AndroidPushActionResult, String> {
        crate::android_push::unregister_distributor().await
    }

    #[tauri::command]
    async fn android_push_request_notification_permission()
    -> Result<crate::android_push::AndroidPushPermissionResult, String> {
        crate::android_push::request_notification_permission().await
    }

    #[tauri::command]
    async fn android_push_open_battery_settings()
    -> Result<crate::android_push::AndroidPushActionResult, String> {
        crate::android_push::open_battery_settings().await
    }

    #[tauri::command]
    fn android_push_take_pending_route() -> Option<String> {
        crate::android_push::take_pending_notification_route()
    }

    #[tauri::command]
    fn host_rpc_ui_reply(
        state: State<'_, HostState>,
        request: tauri::ipc::Request<'_>,
    ) -> Result<(), String> {
        let (reply, binary_tail): (UiRpcReply, Option<Vec<u8>>) = match request.body() {
            tauri::ipc::InvokeBody::Raw(bytes) => {
                let (header, tail) = decode_spacekernel_frame(bytes).map_err(|e| e.message)?;
                let parsed: UiRpcReply = serde_json::from_value(header)
                    .map_err(|e| format!("invalid UI RPC reply header: {e}"))?;
                let bin = if tail.is_empty() && parsed.binary_key.is_none() {
                    None
                } else {
                    Some(tail)
                };
                (parsed, bin)
            }
            tauri::ipc::InvokeBody::Json(val) => {
                let inner = val.get("reply").unwrap_or(val);
                let parsed: UiRpcReply = serde_json::from_value(inner.clone())
                    .map_err(|e| format!("invalid UI RPC reply JSON: {e}"))?;
                let bin = match parsed.binary_base64.as_deref() {
                    Some(b64) => Some(
                        base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| format!("invalid UI RPC reply base64: {e}"))?,
                    ),
                    None => None,
                };
                (parsed, bin)
            }
        };

        let tx = {
            let mut guard = state
                .pending_ui_rpcs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&reply.request_id)
        };
        if let Some(sender) = tx {
            let outcome = if reply.ok {
                let parsed = if let Some(val) = reply.result {
                    val
                } else {
                    reply
                        .result_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        .unwrap_or(Value::Null)
                };
                let out = match (reply.binary_key, binary_tail) {
                    (Some(key), Some(bytes)) => UiRpcOutput::with_binary(parsed, key, bytes),
                    (None, Some(bytes)) if !bytes.is_empty() => {
                        UiRpcOutput::with_binary(parsed, "bytes".to_owned(), bytes)
                    }
                    _ => UiRpcOutput::json(parsed),
                };
                Ok(out)
            } else {
                Err(ClientError::new(
                    reply
                        .error_code
                        .unwrap_or(space_os::runtime_services::error::ClientErrorCode::Internal),
                    reply
                        .error_message
                        .unwrap_or_else(|| "host UI RPC failed".to_owned()),
                ))
            };
            drop(sender.send(outcome));
        }
        Ok(())
    }

    #[tauri::command]
    async fn host_spawn_selftest_origin(
        app: AppHandle,
        state: State<'_, HostState>,
    ) -> Result<Value, String> {
        if state.selftest_path.is_none() {
            return Err("selftest mode not enabled".to_owned());
        }
        let probe_html =
            r#"<!doctype html><html><head><title>Probe</title></head><body>probe</body></html>"#;
        let probe_sdk = r#"
(async function() {
  const boot = typeof __SPACEKERNEL_BOOT__ !== 'undefined' ? __SPACEKERNEL_BOOT__ : null;
  let parentDocumentBlocked = false;
  try {
    void window.parent.document.title;
  } catch (_) {
    parentDocumentBlocked = true;
  }
  let rpcEchoOk = false;
  let range206Status = 0;
  let range206Body = '';
  try {
    if (boot) {
      const rpcRes = await fetch(boot.rpcUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-SpaceKernel-Token': boot.rpcToken,
        },
        body: JSON.stringify({ method: 'selftest.echo', params: { ok: 42 } }),
      });
      const rpcJson = await rpcRes.json();
      rpcEchoOk = Boolean(rpcJson && rpcJson.ok && rpcJson.result && rpcJson.result.ok === 42);

      const rangeRes = await fetch('/_spacekernel/host-asset/selftest/1', {
        headers: { Range: 'bytes=2-7' },
      });
      range206Status = rangeRes.status;
      range206Body = await rangeRes.text();
    }
  } catch (_) {}

  window.parent.postMessage({
    type: 'host-isolation-child-probe',
    payload: {
      childOrigin: window.location.origin,
      hasTauriGlobal: typeof window.__TAURI__ !== 'undefined',
      hasTauriInternals: typeof window.__TAURI_INTERNALS__ !== 'undefined',
      parentDocumentBlocked,
      sdkLoaded: Boolean(boot),
      rpcEchoOk,
      range206Status,
      range206Body,
    },
  }, '*');
})();
"#;
        let process = LaunchedProcessInfo {
            pid: 999_001,
            ppid: None,
            kind: space_os::runtime_services::model::ProcessKindInfo::Gui,
            app_id: "org.spacekernel.selftest".to_owned(),
            source_space_hex: None,
            personal_space_hex: "00".repeat(32),
            name: BTreeMap::from([("en".to_owned(), "Selftest".to_owned())]),
            icon_data_url: None,
            ui_kit: false,
            launch_type: space_os::runtime_services::model::LaunchTypeKind::Singleton,
            tree_hash_hex: "00".repeat(32),
            entry_path: "index.html".to_owned(),
            entry_html: probe_html.to_owned(),
            app_files: Vec::new(),
            mounts: Vec::new(),
            capabilities: vec!["srv:connect:kernel.host.assets.read@1".to_owned()],
            http_hosts: Vec::new(),
        };
        let ui_rpc: UiRpcCallback = Arc::new(|_pid, method, params, _conn, _bin| {
            Box::pin(async move {
                let sample = b"0123456789ABCDEF";
                match method.as_str() {
                    "selftest.echo" => Ok(UiRpcOutput::json(params)),
                    "host.getAssetMeta" => Ok(UiRpcOutput::json(json!({
                        "asset": {
                            "slot": "selftest",
                            "revision": 1,
                            "fileName": "selftest.bin",
                            "mime": "application/octet-stream",
                            "kind": "video",
                            "sizeBytes": sample.len(),
                        }
                    }))),
                    "host.readAssetRange" => {
                        let offset = usize::try_from(params["offset"].as_u64().unwrap_or(0))
                            .unwrap_or(usize::MAX);
                        let len = usize::try_from(params["len"].as_u64().unwrap_or(0))
                            .unwrap_or(usize::MAX);
                        let end = offset.saturating_add(len).min(sample.len());
                        let slice = &sample[offset.min(sample.len())..end];
                        Ok(UiRpcOutput::json(json!({
                            "dataBase64": base64::engine::general_purpose::STANDARD.encode(slice),
                            "eof": end >= sample.len(),
                        })))
                    }
                    other => Err(ClientError::new(
                        ClientErrorCode::Unsupported,
                        format!("unexpected selftest RPC {other}"),
                    )),
                }
            })
        });
        let handle = start_local_origin_server(
            Arc::clone(&state.ports),
            LocalOriginConfig {
                node_id: 0,
                process,
                launch_target: None,
                frame_ancestors: main_window_frame_ancestors(&app),
                sdk_js_bytes: probe_sdk.as_bytes().to_vec(),
                ui_kit_css_bytes: None,
                worker_prelude_js: None,
                design: OriginDesignState {
                    tokens: BTreeMap::new(),
                    is_dark: false,
                    env: json!({}),
                },
                ui_rpc,
                http_auth: TargetAuthorizer::Kernel {
                    node_id: 0,
                    pid: 999_001,
                },
            },
        )
        .await
        .map_err(|e| e.message)?;

        let out = json!({
            "launchUrl": handle.launch_url,
            "origin": handle.origin,
            "port": handle.port,
        });
        match state.origins.lock() {
            Ok(mut guard) => {
                if let Some(old) = guard.insert((0, 999_001), handle) {
                    old.shutdown();
                }
            }
            Err(_) => {
                handle.shutdown();
                return Err("origin server registry lock poisoned".to_owned());
            }
        }
        Ok(out)
    }

    #[tauri::command]
    fn host_write_selftest_report(
        app: AppHandle,
        state: State<'_, HostState>,
        report_json: String,
        exit_now: Option<bool>,
    ) -> Result<(), String> {
        let Some(ref path) = state.selftest_path else {
            return Err("selftest mode not enabled".to_owned());
        };
        std::fs::write(path, report_json).map_err(|e| format!("write selftest report: {e}"))?;
        if exit_now.unwrap_or(true) {
            app.exit(0);
        }
        Ok(())
    }

    #[cfg(desktop)]
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PersistedWindowGeometry {
        width: f64,
        height: f64,
        x: Option<f64>,
        y: Option<f64>,
        #[serde(default)]
        maximized: bool,
    }

    #[cfg(desktop)]
    fn window_state_path(app: &AppHandle) -> Option<PathBuf> {
        let dir = app.path().app_data_dir().ok()?;
        Some(dir.join("window-state.json"))
    }

    #[cfg(desktop)]
    fn load_window_geometry(app: &AppHandle) -> Option<PersistedWindowGeometry> {
        let path = window_state_path(app)?;
        let raw = std::fs::read_to_string(path).ok()?;
        let parsed: PersistedWindowGeometry = serde_json::from_str(&raw).ok()?;
        if !parsed.width.is_finite()
            || !parsed.height.is_finite()
            || parsed.width < 360.0
            || parsed.height < 560.0
            || parsed.width > 16_384.0
            || parsed.height > 16_384.0
        {
            return None;
        }
        Some(parsed)
    }

    #[cfg(desktop)]
    fn capture_window_geometry(
        app: &AppHandle,
        win: &tauri::WebviewWindow,
    ) -> Option<(PathBuf, PersistedWindowGeometry)> {
        let path = window_state_path(app)?;
        let scale = win.scale_factor().ok()?;
        if !scale.is_finite() || scale <= 0.0 {
            return None;
        }
        let maximized = win.is_maximized().unwrap_or(false);
        let size = win.inner_size().ok()?;
        let logical_size: LogicalSize<f64> = size.to_logical(scale);
        if logical_size.width < 360.0 || logical_size.height < 560.0 {
            return None;
        }
        let pos = win.outer_position().ok().map(|p| {
            let lp: LogicalPosition<f64> = p.to_logical(scale);
            (lp.x, lp.y)
        });
        Some((
            path,
            PersistedWindowGeometry {
                width: logical_size.width.round(),
                height: logical_size.height.round(),
                x: pos.map(|(x, _)| x.round()),
                y: pos.map(|(_, y)| y.round()),
                maximized,
            },
        ))
    }

    #[cfg(desktop)]
    fn write_window_geometry_atomic(path: &PathBuf, geom: &PersistedWindowGeometry, rev: u64) {
        if let Some(parent) = path.parent() {
            drop(std::fs::create_dir_all(parent));
        }
        let Ok(json_bytes) = serde_json::to_vec(geom) else {
            return;
        };
        let tmp_path = path.with_extension(format!("json.tmp.{}.{rev}", std::process::id()));
        if std::fs::write(&tmp_path, json_bytes).is_ok()
            && std::fs::rename(&tmp_path, path).is_err()
        {
            drop(std::fs::remove_file(&tmp_path));
        }
    }

    #[cfg(desktop)]
    fn schedule_window_geometry_save(
        app: &AppHandle,
        win: &tauri::WebviewWindow,
        rev_counter: &Arc<AtomicU64>,
        immediate: bool,
    ) {
        let Some((path, geom)) = capture_window_geometry(app, win) else {
            return;
        };
        let rev = rev_counter.fetch_add(1, Ordering::AcqRel) + 1;
        if immediate {
            write_window_geometry_atomic(&path, &geom, rev);
            return;
        }
        let latest_rev = Arc::clone(rev_counter);
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if latest_rev.load(Ordering::Acquire) != rev {
                return;
            }
            drop(
                tokio::task::spawn_blocking(move || {
                    write_window_geometry_atomic(&path, &geom, rev);
                })
                .await,
            );
        });
    }

    #[cfg(desktop)]
    fn build_desktop_menu(
        app: &tauri::App,
        product_name: &str,
    ) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
        let safe_mode_item = MenuItemBuilder::with_id("safe-mode", "Safe Mode")
            .accelerator("CmdOrCtrl+Shift+Alt+R")
            .build(app)?;
        let edit_menu = SubmenuBuilder::new(app, "Edit")
            .undo()
            .redo()
            .separator()
            .cut()
            .copy()
            .paste()
            .select_all()
            .build()?;

        #[cfg(target_os = "macos")]
        {
            let app_menu = SubmenuBuilder::new(app, product_name)
                .about(None)
                .separator()
                .item(&safe_mode_item)
                .separator()
                .services()
                .separator()
                .hide()
                .hide_others()
                .show_all()
                .separator()
                .quit()
                .build()?;
            let window_menu = SubmenuBuilder::new(app, "Window")
                .minimize()
                .close_window()
                .build()?;
            MenuBuilder::new(app)
                .item(&app_menu)
                .item(&edit_menu)
                .item(&window_menu)
                .build()
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = product_name;
            let workspace_menu = SubmenuBuilder::new(app, "Workspace")
                .item(&safe_mode_item)
                .separator()
                .quit()
                .build()?;
            MenuBuilder::new(app)
                .item(&workspace_menu)
                .item(&edit_menu)
                .build()
        }
    }

    #[cfg(desktop)]
    fn trigger_safe_mode(app: &AppHandle) {
        drop(app.emit("host://safe-mode", json!({ "source": "native-escape" })));
        if let Some(win) = app.get_webview_window("main") {
            drop(win.eval("window.location.href = '/?safe_mode=1';"));
        }
    }

    #[tauri::command]
    fn host_app_update_env(app: AppHandle) -> crate::updater::AppUpdateEnvWire {
        crate::updater::app_update_env(&app)
    }

    #[tauri::command]
    async fn host_check_app_update(
        app: AppHandle,
    ) -> Result<crate::updater::NativeUpdateCheckWire, String> {
        crate::updater::check_app_update(&app).await
    }

    #[tauri::command]
    async fn host_install_desktop_update(app: AppHandle) -> Result<(), String> {
        crate::updater::install_desktop_update(&app).await
    }

    #[cfg_attr(mobile, tauri::mobile_entry_point)]
    pub fn run() {
        node_bootstrap::ensure_platform_driver_registered();

        let selftest_path = std::env::var("SPACE_HOST_SELFTEST_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let state = HostState::new(selftest_path);
        let nav_ports = Arc::clone(&state.ports);

        let initial_url = WebviewUrl::App(PathBuf::from("index.html"));

        let builder = tauri::Builder::default().manage(state);

        #[cfg(desktop)]
        let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());

        let builder = builder
            .invoke_handler(tauri::generate_handler![
                host_init,
                host_default_root_dir,
                host_invoke,
                host_pick_and_grant_os_handles,
                host_subscribe_events,
                host_unsubscribe_events,
                origin_spawn_workbench,
                origin_spawn_instance,
                origin_spawn_worker,
                origin_commit_open,
                origin_close_surface,
                origin_push_event,
                origin_update_tokens,
                open_external_url,
                host_clear_origin_data,
                host_switch_account_teardown,
                host_rpc_ui_reply,
                host_spawn_selftest_origin,
                host_write_selftest_report,
                android_push_list_distributors,
                android_push_select_distributor,
                android_push_unregister_distributor,
                android_push_request_notification_permission,
                android_push_open_battery_settings,
                android_push_take_pending_route,
                host_app_update_env,
                host_check_app_update,
                host_install_desktop_update,
            ])
            .setup(move |app| {
                crate::android_push::register_tauri_app_handle(app.handle().clone());
                let window_title = app
                    .config()
                    .product_name
                    .as_deref()
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or("Space");

                #[cfg(desktop)]
                {
                    let menu = build_desktop_menu(app, window_title)?;
                    drop(app.set_menu(menu));
                }

                let nav_ports_main = Arc::clone(&nav_ports);
                #[cfg(desktop)]
                let saved_geom = load_window_geometry(app.handle());
                #[cfg(desktop)]
                let (init_w, init_h) = saved_geom
                    .as_ref()
                    .map(|g| (g.width, g.height))
                    .unwrap_or((1280.0, 800.0));
                #[cfg(not(desktop))]
                let (init_w, init_h) = (1280.0, 800.0);

                let win_builder = WebviewWindowBuilder::new(app, "main", initial_url)
                    .title(window_title)
                    .inner_size(init_w, init_h)
                    .min_inner_size(360.0, 560.0)
                    .on_navigation(move |url| nav_ports_main.is_allowed_navigation_url(url))
                    .on_new_window(|_url, _| tauri::webview::NewWindowResponse::Deny);

                #[cfg(desktop)]
                let win_builder = if let Some(ref g) = saved_geom
                    && let (Some(x), Some(y)) = (g.x, g.y)
                    && x.is_finite()
                    && y.is_finite()
                    && (-4000.0..=16_000.0).contains(&x)
                    && (-4000.0..=16_000.0).contains(&y)
                {
                    win_builder.position(x, y)
                } else {
                    win_builder
                };

                let win = win_builder.build()?;
                #[cfg(desktop)]
                {
                    if saved_geom.as_ref().is_some_and(|g| g.maximized) {
                        drop(win.maximize());
                    }
                    let app_for_geom = app.handle().clone();
                    let win_for_geom = win.clone();
                    let geom_rev = Arc::new(AtomicU64::new(0));
                    win.on_window_event(move |event| match event {
                        WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
                            schedule_window_geometry_save(
                                &app_for_geom,
                                &win_for_geom,
                                &geom_rev,
                                false,
                            );
                        }
                        WindowEvent::CloseRequested { .. } => {
                            schedule_window_geometry_save(
                                &app_for_geom,
                                &win_for_geom,
                                &geom_rev,
                                true,
                            );
                        }
                        _ => {}
                    });
                }
                // Clear any residual WebView storage from prior sessions before mounting app surfaces.
                win.clear_all_browsing_data()?;

                let _ = win;
                Ok(())
            });

        #[cfg(desktop)]
        let builder = builder.on_menu_event(|app, event| {
            if event.id() == "safe-mode" {
                trigger_safe_mode(app);
            }
        });

        if let Err(err) = builder.run(tauri::generate_context!()) {
            let _ = err;
        }
    }

    #[cfg(test)]
    mod external_url_tests {
        use super::validate_external_url;

        #[test]
        fn accepts_safe_http_https_and_mailto_urls() {
            assert_eq!(
                validate_external_url("https://example.com/docs?q=1&b=2").unwrap(),
                "https://example.com/docs?q=1&b=2"
            );
            assert_eq!(
                validate_external_url("http://127.0.0.1:8080/path").unwrap(),
                "http://127.0.0.1:8080/path"
            );
            assert_eq!(
                validate_external_url("mailto:alice@example.com").unwrap(),
                "mailto:alice@example.com"
            );
        }

        #[test]
        fn rejects_unsafe_schemes_credentials_and_control_chars() {
            assert!(validate_external_url("javascript:alert(1)").is_err());
            assert!(validate_external_url("file:///etc/passwd").is_err());
            assert!(validate_external_url("data:text/html,hi").is_err());
            assert!(validate_external_url("https://user:pass@example.com").is_err());
            assert!(validate_external_url("https://example.com/\nfoo").is_err());
            assert!(validate_external_url("mailto:").is_err());
            assert!(
                validate_external_url(&format!("https://example.com/{}", "a".repeat(4100)))
                    .is_err()
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_app::run;

#[cfg(target_os = "android")]
mod android_jni {
    // Tauri's Android runtime (`tao`) owns `ndk_context::initialize_android_context` during
    // `MainActivity.onCreate`, so this JNI entry point initializes ONLY the Android Keystore
    // bridge and never re-initializes `ndk_context` (which would double-init panic/abort).
    #[allow(
        unsafe_code,
        reason = "JNI exported entry point required by Android runtime and Keystore bridge"
    )]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_spacekernel_host_AndroidKeystoreHelper_nativeInit<'local>(
        mut env: jni::JNIEnv<'local>,
        class: jni::objects::JClass<'local>,
        app_context: jni::objects::JObject<'local>,
    ) -> jni::sys::jboolean {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            if app_context.is_null() || class.is_null() {
                return jni::sys::JNI_FALSE;
            }
            if crate::android_push::android_jni::init_android_push_runtime(
                &mut env,
                &class,
                &app_context,
            )
            .is_err()
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort JNI exception clear before returning JNI_FALSE"
                )]
                let _ = env.exception_clear();
                return jni::sys::JNI_FALSE;
            }
            match node_bootstrap::init_android_keyhost(&mut env, class) {
                Ok(()) => jni::sys::JNI_TRUE,
                Err(_) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort JNI exception clear before returning JNI_FALSE"
                    )]
                    let _ = env.exception_clear();
                    jni::sys::JNI_FALSE
                }
            }
        }))
        .unwrap_or(jni::sys::JNI_FALSE)
    }
}
