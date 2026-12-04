#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Standalone lazy-loaded WebAssembly module exposing `space-shell`
//! (`bashkit` interpreter + interactive `vt100` PTY) over a JS 9P bridge without
//! adding any bundle weight to the main `host-wasm` WebAssembly binary.

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;

    use send_wrapper::SendWrapper;
    use serde::{Deserialize, Serialize};
    use space_fs::{
        FsBackend, FsDirEntry, FsError, FsNodeKind, FsPath, FsSegment, FsStat, FsWritePolicy,
        Namespace, ScopedFuture,
    };
    use space_shell::{
        ShellFsPolicy, ShellSession, TerminalDimensions, TerminalSession, TerminalSessionStatus,
    };
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::{JsFuture, future_to_promise};

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct JsTranscriptRecord {
        command: String,
        output: String,
        output_truncated: bool,
        exit_code: i32,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct JsExecResult {
        stdout: String,
        stderr: String,
        exit_code: i32,
        cwd: String,
    }

    #[derive(Clone, Copy, Deserialize)]
    enum JsFsErrorCode {
        NotFound,
        ReadOnly,
        PermissionDenied,
        AlreadyExists,
        Conflict,
        Cancelled,
        Unsupported,
        NotADirectory,
        IsADirectory,
        InvalidPath,
        InvalidInput,
        SessionInvalidated,
        MissingObject,
        #[serde(other)]
        Other,
    }

    #[derive(Deserialize)]
    struct JsFsErrorWire {
        #[serde(default)]
        code: Option<JsFsErrorCode>,
        #[serde(default)]
        message: Option<String>,
    }

    #[derive(Clone, Copy, Deserialize)]
    enum JsFsNodeKind {
        #[serde(alias = "directory", alias = "dir")]
        Directory,
        #[serde(alias = "append_log", alias = "appendLog")]
        AppendLog,
        #[serde(alias = "file")]
        File,
    }

    impl From<JsFsNodeKind> for FsNodeKind {
        fn from(kind: JsFsNodeKind) -> Self {
            match kind {
                JsFsNodeKind::Directory => Self::Directory,
                JsFsNodeKind::AppendLog => Self::AppendLog,
                JsFsNodeKind::File => Self::File,
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JsFsStatWire {
        kind: JsFsNodeKind,
        size: u64,
        readonly: bool,
        #[serde(default, alias = "version_hex")]
        version_hex: Option<String>,
        #[serde(default, alias = "resource_hex")]
        resource_hex: Option<String>,
        #[serde(default, alias = "entry_hex")]
        entry_hex: Option<String>,
        #[serde(default, alias = "write_policy")]
        write_policy: Option<FsWritePolicy>,
        #[serde(default, alias = "creator_user_hex")]
        creator_user_hex: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JsFsDirEntryWire {
        name: FsSegment,
        kind: JsFsNodeKind,
        size: u64,
        readonly: bool,
        #[serde(default, alias = "version_hex")]
        version_hex: Option<String>,
        #[serde(default, alias = "resource_hex")]
        resource_hex: Option<String>,
        #[serde(default, alias = "entry_hex")]
        entry_hex: Option<String>,
        #[serde(default, alias = "write_policy")]
        write_policy: Option<FsWritePolicy>,
        #[serde(default, alias = "creator_user_hex")]
        creator_user_hex: Option<String>,
    }

    fn decode_js_json<T: serde::de::DeserializeOwned>(
        val: &JsValue,
        context: &str,
    ) -> Result<T, FsError> {
        let json = js_sys::JSON::stringify(val)
            .ok()
            .and_then(|s| s.as_string())
            .ok_or_else(|| FsError::Backend(format!("{context}: non-serializable JS value")))?;
        serde_json::from_str(&json).map_err(|e| FsError::Backend(format!("{context}: {e}")))
    }

    fn encode_js_json<T: Serialize>(value: &T) -> Result<JsValue, JsError> {
        let json = serde_json::to_string(value).map_err(|e| JsError::new(&e.to_string()))?;
        js_sys::JSON::parse(&json).map_err(|e| JsError::new(&format!("{e:?}")))
    }

    fn method(obj: &js_sys::Object, name: &str) -> Option<js_sys::Function> {
        let val = js_sys::Reflect::get(obj, &JsValue::from_str(name)).ok()?;
        val.dyn_into::<js_sys::Function>().ok()
    }

    fn map_js_fs_error(err: &JsValue) -> FsError {
        if let Some(msg) = err.as_string() {
            return FsError::Backend(msg);
        }
        let fallback_msg = err
            .dyn_ref::<js_sys::Error>()
            .and_then(|e| e.message().as_string())
            .unwrap_or_else(|| "fs bridge error".to_owned());
        let Some(wire) = js_sys::JSON::stringify(err)
            .ok()
            .and_then(|s| s.as_string())
            .and_then(|raw| serde_json::from_str::<JsFsErrorWire>(&raw).ok())
        else {
            return FsError::Backend(fallback_msg);
        };
        let msg = wire.message.unwrap_or(fallback_msg);
        match wire.code {
            Some(JsFsErrorCode::NotFound) => FsError::NotFound,
            Some(JsFsErrorCode::ReadOnly) => FsError::ReadOnly,
            Some(JsFsErrorCode::PermissionDenied) => FsError::PermissionDenied,
            Some(JsFsErrorCode::AlreadyExists) => FsError::AlreadyExists,
            Some(JsFsErrorCode::Conflict) => FsError::Conflict,
            Some(JsFsErrorCode::Cancelled) => FsError::Cancelled,
            Some(JsFsErrorCode::Unsupported) => FsError::Unsupported,
            Some(JsFsErrorCode::NotADirectory) => FsError::NotADirectory,
            Some(JsFsErrorCode::IsADirectory) => FsError::IsADirectory,
            Some(JsFsErrorCode::InvalidPath) => FsError::InvalidPath,
            Some(JsFsErrorCode::InvalidInput) => FsError::InvalidInput(msg),
            Some(JsFsErrorCode::SessionInvalidated) => FsError::SessionInvalidated,
            Some(JsFsErrorCode::MissingObject) => FsError::MissingObject,
            Some(JsFsErrorCode::Other) | None => FsError::Backend(msg),
        }
    }

    fn write_policy_wire(policy: FsWritePolicy) -> std::borrow::Cow<'static, str> {
        policy.to_wire()
    }

    struct JsNamespaceMethods {
        obj: js_sys::Object,
        stat: js_sys::Function,
        readdir: js_sys::Function,
        read: js_sys::Function,
        write: js_sys::Function,
        mkdir: js_sys::Function,
        remove: js_sys::Function,
        rename: js_sys::Function,
        mkdir_with_policy: Option<js_sys::Function>,
        write_with_policy: Option<js_sys::Function>,
    }

    /// Bridges an authenticated host `pid`'s 9P `Namespace` JS callbacks into `FsBackend`.
    /// All required JS methods are validated and captured once at construction time so runtime
    /// property mutation cannot replace or delete methods mid-session.
    struct JsNamespaceBackend {
        methods: SendWrapper<JsNamespaceMethods>,
    }

    impl JsNamespaceBackend {
        fn new(value: JsValue) -> Result<Self, JsError> {
            let obj: js_sys::Object = value
                .dyn_into()
                .map_err(|_| JsError::new("fsBridge must be an object"))?;
            let require = |name: &str| -> Result<js_sys::Function, JsError> {
                method(&obj, name).ok_or_else(|| {
                    JsError::new(&format!("fsBridge missing required method '{name}'"))
                })
            };
            let methods = JsNamespaceMethods {
                stat: require("stat")?,
                readdir: require("readdir")?,
                read: require("read")?,
                write: require("write")?,
                mkdir: require("mkdir")?,
                remove: require("remove")?,
                rename: require("rename")?,
                mkdir_with_policy: method(&obj, "mkdirWithPolicy"),
                write_with_policy: method(&obj, "writeWithPolicy"),
                obj,
            };
            Ok(Self {
                methods: SendWrapper::new(methods),
            })
        }

        async fn apply_js(
            &self,
            func: &js_sys::Function,
            args: &[JsValue],
        ) -> Result<JsValue, FsError> {
            let js_args = js_sys::Array::new();
            for arg in args {
                js_args.push(arg);
            }
            let ret = js_sys::Reflect::apply(func, &self.methods.obj, &js_args)
                .map_err(|e| map_js_fs_error(&e))?;
            match ret.dyn_into::<js_sys::Promise>() {
                Ok(promise) => JsFuture::from(promise)
                    .await
                    .map_err(|e| map_js_fs_error(&e)),
                Err(v) => Ok(v),
            }
        }
    }

    impl FsBackend for JsNamespaceBackend {
        fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
            Box::pin(async move {
                let val = self
                    .apply_js(&self.methods.stat, &[JsValue::from_str(path.as_str())])
                    .await?;
                let wire: JsFsStatWire = decode_js_json(&val, "invalid stat result")?;
                Ok(FsStat {
                    path: path.clone(),
                    kind: wire.kind.into(),
                    size: wire.size,
                    readonly: wire.readonly,
                    version_hex: wire.version_hex,
                    resource_hex: wire.resource_hex,
                    entry_hex: wire.entry_hex,
                    write_policy: wire.write_policy,
                    creator_user_hex: wire.creator_user_hex,
                })
            })
        }

        fn readdir<'a>(
            &'a self,
            path: &'a FsPath,
        ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
            Box::pin(async move {
                let val = self
                    .apply_js(&self.methods.readdir, &[JsValue::from_str(path.as_str())])
                    .await?;
                let entries: Vec<JsFsDirEntryWire> =
                    decode_js_json(&val, "invalid readdir result")?;
                Ok(entries
                    .into_iter()
                    .map(|e| FsDirEntry {
                        name: e.name,
                        kind: e.kind.into(),
                        size: e.size,
                        readonly: e.readonly,
                        version_hex: e.version_hex,
                        resource_hex: e.resource_hex,
                        entry_hex: e.entry_hex,
                        write_policy: e.write_policy,
                        creator_user_hex: e.creator_user_hex,
                    })
                    .collect())
            })
        }

        fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
            Box::pin(async move {
                let val = self
                    .apply_js(&self.methods.read, &[JsValue::from_str(path.as_str())])
                    .await?;
                if let Ok(u8a) = val.clone().dyn_into::<js_sys::Uint8Array>() {
                    return Ok(u8a.to_vec());
                }
                if let Some(s) = val.as_string() {
                    return Ok(s.into_bytes());
                }
                Err(FsError::Backend("read did not return Uint8Array".into()))
            })
        }

        fn read_range<'a>(
            &'a self,
            path: &'a FsPath,
            offset: u64,
            len: u64,
        ) -> ScopedFuture<'a, Result<space_fs::FsReadChunk, FsError>> {
            Box::pin(async move {
                let bytes = self.read(path).await?;
                let total = bytes.len() as u64;
                let (start, end, eof) = space_fs::clamp_byte_range(total, offset, len);
                let start_idx = usize::try_from(start).unwrap_or(bytes.len());
                let end_idx = usize::try_from(end).unwrap_or(bytes.len());
                space_fs::FsReadChunk::new(bytes[start_idx..end_idx].to_vec(), total, eof)
            })
        }

        fn write<'a>(
            &'a self,
            path: &'a FsPath,
            data: &'a [u8],
        ) -> ScopedFuture<'a, Result<(), FsError>> {
            Box::pin(async move {
                let bytes = js_sys::Uint8Array::from(data);
                let _ = self
                    .apply_js(
                        &self.methods.write,
                        &[JsValue::from_str(path.as_str()), bytes.into()],
                    )
                    .await?;
                Ok(())
            })
        }

        fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
            Box::pin(async move {
                let _ = self
                    .apply_js(&self.methods.mkdir, &[JsValue::from_str(path.as_str())])
                    .await?;
                Ok(())
            })
        }

        fn mkdir_with_policy<'a>(
            &'a self,
            path: &'a FsPath,
            policy: FsWritePolicy,
        ) -> ScopedFuture<'a, Result<(), FsError>> {
            Box::pin(async move {
                let func = self
                    .methods
                    .mkdir_with_policy
                    .as_ref()
                    .ok_or(FsError::Unsupported)?;
                let _ = self
                    .apply_js(
                        func,
                        &[
                            JsValue::from_str(path.as_str()),
                            JsValue::from_str(write_policy_wire(policy).as_ref()),
                        ],
                    )
                    .await?;
                Ok(())
            })
        }

        fn write_with_policy<'a>(
            &'a self,
            path: &'a FsPath,
            data: &'a [u8],
            policy: FsWritePolicy,
        ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
            Box::pin(async move {
                let func = self
                    .methods
                    .write_with_policy
                    .as_ref()
                    .ok_or(FsError::Unsupported)?;
                let bytes = js_sys::Uint8Array::from(data);
                let val = self
                    .apply_js(
                        func,
                        &[
                            JsValue::from_str(path.as_str()),
                            bytes.into(),
                            JsValue::from_str(write_policy_wire(policy).as_ref()),
                        ],
                    )
                    .await?;
                Ok(val.as_string())
            })
        }

        fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
            Box::pin(async move {
                let _ = self
                    .apply_js(&self.methods.remove, &[JsValue::from_str(path.as_str())])
                    .await?;
                Ok(())
            })
        }

        fn rename<'a>(
            &'a self,
            from: &'a FsPath,
            to: &'a FsPath,
        ) -> ScopedFuture<'a, Result<(), FsError>> {
            Box::pin(async move {
                let _ = self
                    .apply_js(
                        &self.methods.rename,
                        &[
                            JsValue::from_str(from.as_str()),
                            JsValue::from_str(to.as_str()),
                        ],
                    )
                    .await?;
                Ok(())
            })
        }
    }

    fn build_namespace(fs_bridge: JsValue) -> Result<Arc<Namespace>, JsError> {
        let backend = Arc::new(JsNamespaceBackend::new(fs_bridge)?);
        let ns = Arc::new(Namespace::new());
        ns.bind(FsPath::root(), backend, true, "js-pid-ns")
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(ns)
    }

    #[wasm_bindgen]
    pub struct WebShellSession {
        ns: Arc<Namespace>,
        session: Rc<RefCell<Option<ShellSession>>>,
    }

    struct ShellSessionGuard {
        slot: Rc<RefCell<Option<ShellSession>>>,
        inner: Option<ShellSession>,
    }

    impl Drop for ShellSessionGuard {
        fn drop(&mut self) {
            if let Some(sh) = self.inner.take() {
                *self.slot.borrow_mut() = Some(sh);
            }
        }
    }

    #[wasm_bindgen]
    impl WebShellSession {
        #[wasm_bindgen(constructor)]
        pub fn new(fs_bridge: JsValue) -> Result<WebShellSession, JsError> {
            let ns = build_namespace(fs_bridge)?;
            let session = ShellSession::new(Arc::clone(&ns));
            Ok(Self {
                ns,
                session: Rc::new(RefCell::new(Some(session))),
            })
        }

        pub fn exec(
            &self,
            cwd: Option<String>,
            command: String,
            read_only: Option<bool>,
            allowed_roots: Option<Vec<String>>,
        ) -> js_sys::Promise {
            let slot = Rc::clone(&self.session);
            let ns = Arc::clone(&self.ns);
            let policy = if read_only.unwrap_or(false) {
                ShellFsPolicy::read_only()
            } else {
                ShellFsPolicy::read_write()
            };
            future_to_promise(async move {
                let parsed_cwd = match cwd {
                    Some(raw) => Some(
                        FsPath::parse(&raw)
                            .map_err(|e| JsValue::from(JsError::new(&e.to_string())))?,
                    ),
                    None => None,
                };

                if let Some(raw_roots) = allowed_roots {
                    if ns.is_invalidated() {
                        return Err(JsValue::from(JsError::new("fs session invalidated")));
                    }
                    let mut parsed_roots = Vec::with_capacity(raw_roots.len());
                    for raw in raw_roots {
                        let parsed = FsPath::parse(&raw)
                            .map_err(|e| JsValue::from(JsError::new(&e.to_string())))?;
                        if parsed.is_root() {
                            return Err(JsValue::from(JsError::new(
                                "shell allowed_roots cannot contain '/'",
                            )));
                        }
                        parsed_roots.push(parsed);
                    }
                    let scoped_ns = Arc::new(
                        ns.fork_scoped(&parsed_roots)
                            .map_err(|e| JsValue::from(JsError::new(&e.to_string())))?,
                    );
                    if let Some(ref cwd_path) = parsed_cwd {
                        let stat = scoped_ns
                            .stat(cwd_path)
                            .await
                            .map_err(|e| JsValue::from(JsError::new(&e.to_string())))?;
                        if stat.kind != FsNodeKind::Directory {
                            return Err(JsValue::from(JsError::new("cwd is not a directory")));
                        }
                    }
                    let mut scoped_shell = ShellSession::new(scoped_ns);
                    let out = scoped_shell
                        .execute_with_policy(parsed_cwd.as_ref(), &command, policy)
                        .await;
                    return encode_js_json(&JsExecResult {
                        stdout: out.stdout,
                        stderr: out.stderr,
                        exit_code: out.exit_code,
                        cwd: out.cwd.as_str().to_owned(),
                    })
                    .map_err(JsValue::from);
                }

                let taken = slot
                    .borrow_mut()
                    .take()
                    .ok_or_else(|| JsValue::from(JsError::new("shell session busy")))?;
                let mut guard = ShellSessionGuard {
                    slot: Rc::clone(&slot),
                    inner: Some(taken),
                };
                let Some(sh) = guard.inner.as_mut() else {
                    return Err(JsValue::from(JsError::new("shell session unavailable")));
                };
                let out = sh
                    .execute_with_policy(parsed_cwd.as_ref(), &command, policy)
                    .await;
                drop(guard);
                encode_js_json(&JsExecResult {
                    stdout: out.stdout,
                    stderr: out.stderr,
                    exit_code: out.exit_code,
                    cwd: out.cwd.as_str().to_owned(),
                })
                .map_err(JsValue::from)
            })
        }

        pub fn invalidate(&self) {
            self.ns.invalidate();
        }
    }

    enum TerminalSlot {
        Idle(Box<TerminalSession>),
        Running {
            pending_input: Vec<u8>,
        },
        Exited {
            exit_code: i32,
            transcript: Vec<space_shell::TerminalCommandRecord>,
            screen_text: String,
        },
    }

    struct TerminalSessionGuard {
        slot: Rc<RefCell<TerminalSlot>>,
        inner: Option<Box<TerminalSession>>,
        exited: Option<i32>,
    }

    impl Drop for TerminalSessionGuard {
        fn drop(&mut self) {
            if let Some(term) = self.inner.take() {
                let mut state = self.slot.borrow_mut();
                if let Some(exit_code) = self.exited {
                    let transcript = term.take_transcript();
                    let screen_text = term.screen_text();
                    *state = TerminalSlot::Exited {
                        exit_code,
                        transcript,
                        screen_text,
                    };
                } else {
                    if let TerminalSlot::Running { pending_input } = &mut *state
                        && !pending_input.is_empty()
                    {
                        let _ = term.send(pending_input);
                    }
                    *state = TerminalSlot::Idle(term);
                }
            }
        }
    }

    #[wasm_bindgen]
    pub struct WebTerminalSession {
        ns: Arc<Namespace>,
        slot: Rc<RefCell<TerminalSlot>>,
    }

    #[wasm_bindgen]
    impl WebTerminalSession {
        #[wasm_bindgen(constructor)]
        pub fn new(
            fs_bridge: JsValue,
            initial_cwd: Option<String>,
            rows: u16,
            cols: u16,
        ) -> Result<WebTerminalSession, JsError> {
            let dims = TerminalDimensions::try_from_u16(rows, cols)
                .ok_or_else(|| JsError::new("terminal rows and cols must be non-zero"))?;
            let ns = build_namespace(fs_bridge)?;
            let parsed_cwd = match initial_cwd {
                Some(raw) => Some(FsPath::parse(&raw).map_err(|e| JsError::new(&e.to_string()))?),
                None => None,
            };
            let term = TerminalSession::new(Arc::clone(&ns), parsed_cwd.as_ref(), dims);
            Ok(Self {
                ns,
                slot: Rc::new(RefCell::new(TerminalSlot::Idle(Box::new(term)))),
            })
        }

        pub fn send(&self, bytes: &[u8]) -> Result<usize, JsError> {
            if self.ns.is_invalidated() {
                return Ok(0);
            }
            let mut state = self.slot.borrow_mut();
            match &mut *state {
                TerminalSlot::Idle(term) => Ok(term.send(bytes)),
                TerminalSlot::Running { pending_input } => {
                    pending_input.extend_from_slice(bytes);
                    Ok(bytes.len())
                }
                TerminalSlot::Exited { .. } => Ok(0),
            }
        }

        #[wasm_bindgen(js_name = runUntilIdle)]
        pub fn run_until_idle(&self) -> js_sys::Promise {
            let slot = Rc::clone(&self.slot);
            future_to_promise(async move {
                let taken = {
                    let mut state = slot.borrow_mut();
                    match std::mem::replace(
                        &mut *state,
                        TerminalSlot::Running {
                            pending_input: Vec::new(),
                        },
                    ) {
                        TerminalSlot::Idle(term) => term,
                        TerminalSlot::Running { pending_input } => {
                            *state = TerminalSlot::Running { pending_input };
                            return Err(JsValue::from(JsError::new("terminal busy")));
                        }
                        TerminalSlot::Exited {
                            exit_code,
                            transcript,
                            screen_text,
                        } => {
                            *state = TerminalSlot::Exited {
                                exit_code,
                                transcript,
                                screen_text,
                            };
                            let obj = js_sys::Object::new();
                            js_sys::Reflect::set(&obj, &"status".into(), &"exited".into())?;
                            js_sys::Reflect::set(&obj, &"exitCode".into(), &exit_code.into())?;
                            let out_u8 = js_sys::Uint8Array::new_with_length(0);
                            js_sys::Reflect::set(&obj, &"output".into(), &out_u8.into())?;
                            return Ok(obj.into());
                        }
                    }
                };
                let mut guard = TerminalSessionGuard {
                    slot: Rc::clone(&slot),
                    inner: Some(taken),
                    exited: None,
                };

                let mut combined_output = Vec::new();
                let status = loop {
                    let Some(term) = guard.inner.as_mut() else {
                        return Err(JsValue::from(JsError::new("terminal session unavailable")));
                    };
                    let queued = match &mut *slot.borrow_mut() {
                        TerminalSlot::Running { pending_input } => std::mem::take(pending_input),
                        _ => Vec::new(),
                    };
                    if !queued.is_empty() {
                        let _ = term.send(&queued);
                    }
                    let res = term.run_until_idle().await;
                    combined_output.extend_from_slice(&res.output);
                    match res.status {
                        TerminalSessionStatus::Exited { exit_code } => {
                            guard.exited = Some(exit_code);
                            break res.status;
                        }
                        TerminalSessionStatus::Idle => {
                            let has_pending = matches!(
                                &*slot.borrow(),
                                TerminalSlot::Running { pending_input } if !pending_input.is_empty()
                            );
                            if !has_pending {
                                break res.status;
                            }
                        }
                    }
                };
                drop(guard);

                let obj = js_sys::Object::new();
                match status {
                    TerminalSessionStatus::Idle => {
                        js_sys::Reflect::set(&obj, &"status".into(), &"idle".into())?;
                        js_sys::Reflect::set(&obj, &"exitCode".into(), &JsValue::NULL)?;
                    }
                    TerminalSessionStatus::Exited { exit_code } => {
                        js_sys::Reflect::set(&obj, &"status".into(), &"exited".into())?;
                        js_sys::Reflect::set(&obj, &"exitCode".into(), &exit_code.into())?;
                    }
                }
                let out_u8 = js_sys::Uint8Array::from(combined_output.as_slice());
                js_sys::Reflect::set(&obj, &"output".into(), &out_u8.into())?;
                Ok(obj.into())
            })
        }

        #[wasm_bindgen(js_name = takeOutput)]
        pub fn take_output(&self) -> Result<js_sys::Uint8Array, JsError> {
            match &*self.slot.borrow() {
                TerminalSlot::Idle(term) => {
                    Ok(js_sys::Uint8Array::from(term.take_output().as_slice()))
                }
                TerminalSlot::Running { .. } => Err(JsError::new("terminal busy")),
                TerminalSlot::Exited { .. } => Ok(js_sys::Uint8Array::new_with_length(0)),
            }
        }

        #[wasm_bindgen(js_name = screenText)]
        pub fn screen_text(&self) -> Result<String, JsError> {
            match &*self.slot.borrow() {
                TerminalSlot::Idle(term) => Ok(term.screen_text()),
                TerminalSlot::Running { .. } => Err(JsError::new("terminal busy")),
                TerminalSlot::Exited { screen_text, .. } => Ok(screen_text.clone()),
            }
        }

        pub fn resize(&self, rows: u16, cols: u16) -> Result<(), JsError> {
            let dims = TerminalDimensions::try_from_u16(rows, cols)
                .ok_or_else(|| JsError::new("terminal rows and cols must be non-zero"))?;
            match &*self.slot.borrow() {
                TerminalSlot::Idle(term) => {
                    term.resize(dims);
                    Ok(())
                }
                TerminalSlot::Running { .. } => Err(JsError::new("terminal busy")),
                TerminalSlot::Exited { .. } => Ok(()),
            }
        }

        #[wasm_bindgen(js_name = takeTranscript)]
        pub fn take_transcript(&self) -> Result<JsValue, JsError> {
            let records = match &mut *self.slot.borrow_mut() {
                TerminalSlot::Idle(term) => term.take_transcript(),
                TerminalSlot::Running { .. } => return Err(JsError::new("terminal busy")),
                TerminalSlot::Exited { transcript, .. } => std::mem::take(transcript),
            };
            let list: Vec<JsTranscriptRecord> = records
                .into_iter()
                .map(|r| JsTranscriptRecord {
                    command: r.command,
                    output: r.output,
                    output_truncated: r.output_truncated,
                    exit_code: r.exit_code,
                })
                .collect();
            encode_js_json(&list)
        }

        pub fn invalidate(&self) {
            self.ns.invalidate();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use wasm_bindgen_test::wasm_bindgen_test;

        fn make_async_fs_bridge() -> JsValue {
            let factory = js_sys::Function::new_no_args(
                r#"
                const files = new Map();
                const dirs = new Set(["/"]);
                let readCalls = 0;
                const defer = (fn) => new Promise((resolve, reject) => {
                    Promise.resolve().then(() => {
                        try { resolve(fn()); } catch (e) { reject(e); }
                    });
                });
                const notFound = () => ({ code: "NotFound", message: "not found" });
                return {
                    getReadCalls() { return readCalls; },
                    stat(p) {
                        return defer(() => {
                            if (dirs.has(p)) return { kind: "Directory", size: 0, readonly: false };
                            if (files.has(p)) return { kind: "File", size: files.get(p).length, readonly: false };
                            throw notFound();
                        });
                    },
                    readdir(p) {
                        return defer(() => {
                            if (!dirs.has(p)) throw notFound();
                            const prefix = p === "/" ? "/" : p + "/";
                            const seen = new Set();
                            const out = [];
                            for (const d of dirs) {
                                if (d !== p && d.startsWith(prefix)) {
                                    const rest = d.slice(prefix.length);
                                    const name = rest.split("/")[0];
                                    if (name && !seen.has(name)) {
                                        seen.add(name);
                                        out.push({ name, kind: "Directory", size: 0, readonly: false });
                                    }
                                }
                            }
                            for (const [f, data] of files.entries()) {
                                if (f.startsWith(prefix)) {
                                    const rest = f.slice(prefix.length);
                                    if (!rest.includes("/")) {
                                        out.push({ name: rest, kind: "File", size: data.length, readonly: false });
                                    }
                                }
                            }
                            return out;
                        });
                    },
                    read(p) {
                        return defer(() => {
                            readCalls += 1;
                            if (!files.has(p)) throw notFound();
                            return new Uint8Array(files.get(p));
                        });
                    },
                    write(p, data) {
                        return defer(() => {
                            files.set(p, new Uint8Array(data));
                        });
                    },
                    mkdir(p) {
                        return defer(() => {
                            dirs.add(p);
                        });
                    },
                    remove(p) {
                        return defer(() => {
                            files.delete(p);
                            dirs.delete(p);
                        });
                    },
                    rename(from, to) {
                        return defer(() => {
                            if (files.has(from)) {
                                files.set(to, files.get(from));
                                files.delete(from);
                            }
                        });
                    }
                };
                "#,
            );
            factory.call0(&JsValue::NULL).expect("create async bridge")
        }

        #[wasm_bindgen_test]
        async fn web_terminal_runs_async_js_fs_without_restarting_and_queues_send() {
            let bridge = make_async_fs_bridge();
            let term = WebTerminalSession::new(bridge.clone(), None, 24, 80).unwrap();

            let init_val = JsFuture::from(term.run_until_idle()).await.unwrap();
            assert_eq!(
                js_sys::Reflect::get(&init_val, &"status".into())
                    .unwrap()
                    .as_string()
                    .as_deref(),
                Some("idle")
            );

            assert!(
                term.send(b"echo hello-async > /msg.txt && cat /msg.txt\r")
                    .unwrap()
                    > 0
            );
            let run_promise = term.run_until_idle();
            // Queue additional input while run_until_idle is suspended on async JS Promises.
            let queued_len = term.send(b"echo queued-ok\r").unwrap();
            assert_eq!(queued_len, b"echo queued-ok\r".len());

            let res = JsFuture::from(run_promise).await.unwrap();
            assert_eq!(
                js_sys::Reflect::get(&res, &"status".into())
                    .unwrap()
                    .as_string()
                    .as_deref(),
                Some("idle")
            );

            let get_reads = method(bridge.unchecked_ref(), "getReadCalls").unwrap();
            let read_calls = get_reads.call0(&bridge).unwrap().as_f64();
            assert_eq!(
                read_calls,
                Some(1.0),
                "async FS read must execute once without restarting"
            );

            let transcript = term.take_transcript().unwrap();
            let arr: js_sys::Array = transcript.dyn_into().unwrap();
            assert_eq!(arr.length(), 2);
            let first = arr.get(0);
            assert!(
                js_sys::Reflect::get(&first, &"output".into())
                    .unwrap()
                    .as_string()
                    .unwrap()
                    .contains("hello-async")
            );
            let second = arr.get(1);
            assert!(
                js_sys::Reflect::get(&second, &"output".into())
                    .unwrap()
                    .as_string()
                    .unwrap()
                    .contains("queued-ok")
            );
        }

        #[wasm_bindgen_test]
        fn js_fs_wire_rejects_missing_required_fields_and_maps_error_codes() {
            let missing_readonly = js_sys::JSON::parse(r#"{"kind":"File","size":12}"#).unwrap();
            assert!(decode_js_json::<JsFsStatWire>(&missing_readonly, "stat").is_err());

            let missing_size = js_sys::JSON::parse(r#"{"kind":"File","readonly":false}"#).unwrap();
            assert!(decode_js_json::<JsFsStatWire>(&missing_size, "stat").is_err());

            let bad_kind =
                js_sys::JSON::parse(r#"{"kind":"Symlink","size":0,"readonly":true}"#).unwrap();
            assert!(decode_js_json::<JsFsStatWire>(&bad_kind, "stat").is_err());

            let not_found =
                js_sys::JSON::parse(r#"{"code":"NotFound","message":"missing"}"#).unwrap();
            assert_eq!(map_js_fs_error(&not_found), FsError::NotFound);

            let invalid_input =
                js_sys::JSON::parse(r#"{"code":"InvalidInput","message":"bad arg"}"#).unwrap();
            assert_eq!(
                map_js_fs_error(&invalid_input),
                FsError::InvalidInput("bad arg".to_owned())
            );

            let unknown =
                js_sys::JSON::parse(r#"{"code":"FutureError","message":"opaque"}"#).unwrap();
            assert_eq!(
                map_js_fs_error(&unknown),
                FsError::Backend("opaque".to_owned())
            );
        }

        #[wasm_bindgen_test]
        async fn web_shell_allowed_roots_enforces_subtree_isolation_and_rejects_root() {
            let bridge = make_async_fs_bridge();
            let sh = WebShellSession::new(bridge).unwrap();

            // Seed two directories via unrestricted session.
            let seed = JsFuture::from(sh.exec(
                None,
                "mkdir -p /allowed /secret && echo ok > /allowed/a.txt && echo top > /secret/s.txt"
                    .to_owned(),
                Some(false),
                None,
            ))
            .await
            .unwrap();
            assert_eq!(
                js_sys::Reflect::get(&seed, &"exitCode".into())
                    .unwrap()
                    .as_f64(),
                Some(0.0)
            );

            // allowed_roots containing '/' must fail closed.
            let root_err = JsFuture::from(sh.exec(
                None,
                "ls /".to_owned(),
                Some(true),
                Some(vec!["/".to_owned()]),
            ))
            .await;
            assert!(root_err.is_err(), "allowed_roots containing '/' must fail");

            // Scoped execution can read inside /allowed and cannot read /secret.
            let ok_read = JsFuture::from(sh.exec(
                Some("/allowed".to_owned()),
                "cat /allowed/a.txt".to_owned(),
                Some(true),
                Some(vec!["/allowed".to_owned()]),
            ))
            .await
            .unwrap();
            assert_eq!(
                js_sys::Reflect::get(&ok_read, &"exitCode".into())
                    .unwrap()
                    .as_f64(),
                Some(0.0)
            );
            assert_eq!(
                js_sys::Reflect::get(&ok_read, &"stdout".into())
                    .unwrap()
                    .as_string()
                    .as_deref(),
                Some("ok\n")
            );

            let blocked_read = JsFuture::from(sh.exec(
                Some("/allowed".to_owned()),
                "cat /secret/s.txt".to_owned(),
                Some(true),
                Some(vec!["/allowed".to_owned()]),
            ))
            .await
            .unwrap();
            assert_ne!(
                js_sys::Reflect::get(&blocked_read, &"exitCode".into())
                    .unwrap()
                    .as_f64(),
                Some(0.0)
            );
        }
    }
}
