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
//! adding any bundle weight to the main `gui-bridge` WebAssembly binary.

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;

    use send_wrapper::SendWrapper;
    use serde::Serialize;
    use space_shell::{ShellFsPolicy, ShellSession, TerminalSession, TerminalStatusKind};
    use space_vfs::{
        Namespace, ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat,
        VfsWritePolicy,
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

    fn js_nonnegative_u64(raw: f64) -> u64 {
        if !raw.is_finite() || raw < 1.0 {
            return 0;
        }
        let bits = raw.to_bits();
        let exp = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
        let Some(shift) = exp.checked_sub(1023) else {
            return 0;
        };
        if shift >= 64 {
            return u64::MAX;
        }
        let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
        if shift >= 52 {
            mantissa << (shift - 52)
        } else {
            mantissa >> (52 - shift)
        }
    }

    fn method(obj: &js_sys::Object, name: &str) -> Option<js_sys::Function> {
        let val = js_sys::Reflect::get(obj, &JsValue::from_str(name)).ok()?;
        val.dyn_into::<js_sys::Function>().ok()
    }

    fn map_js_vfs_error(err: &JsValue) -> VfsError {
        let code = js_sys::Reflect::get(err, &JsValue::from_str("code"))
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default();
        let msg = js_sys::Reflect::get(err, &JsValue::from_str("message"))
            .ok()
            .and_then(|v| v.as_string())
            .or_else(|| err.as_string())
            .unwrap_or_else(|| "vfs bridge error".to_owned());
        match code.as_str() {
            "NotFound" => VfsError::NotFound,
            "ReadOnly" => VfsError::ReadOnly,
            "PermissionDenied" => VfsError::PermissionDenied,
            "AlreadyExists" => VfsError::AlreadyExists,
            "Conflict" => VfsError::Conflict,
            "Cancelled" => VfsError::Cancelled,
            "Unsupported" => VfsError::Unsupported,
            "NotADirectory" => VfsError::NotADirectory,
            "IsADirectory" => VfsError::IsADirectory,
            "InvalidPath" => VfsError::InvalidPath,
            "InvalidInput" => VfsError::InvalidInput(msg),
            "SessionInvalidated" => VfsError::SessionInvalidated,
            "MissingObject" => VfsError::MissingObject,
            _ => VfsError::Backend(msg),
        }
    }

    fn parse_node_kind(raw: &str) -> Result<VfsNodeKind, VfsError> {
        match raw {
            "Directory" | "directory" | "dir" => Ok(VfsNodeKind::Directory),
            "AppendLog" | "append_log" | "appendLog" => Ok(VfsNodeKind::AppendLog),
            "File" | "file" => Ok(VfsNodeKind::File),
            other => Err(VfsError::Backend(format!("unknown vfs kind '{other}'"))),
        }
    }

    fn parse_write_policy(obj: &JsValue) -> Option<VfsWritePolicy> {
        let raw = js_sys::Reflect::get(obj, &JsValue::from_str("write_policy"))
            .ok()
            .and_then(|v| v.as_string())
            .or_else(|| {
                js_sys::Reflect::get(obj, &JsValue::from_str("writePolicy"))
                    .ok()
                    .and_then(|v| v.as_string())
            })?;
        VfsWritePolicy::from_wire(&raw)
    }

    fn write_policy_wire(policy: VfsWritePolicy) -> std::borrow::Cow<'static, str> {
        policy.to_wire()
    }

    fn read_optional_string(obj: &JsValue, snake: &str, camel: &str) -> Option<String> {
        js_sys::Reflect::get(obj, &JsValue::from_str(snake))
            .ok()
            .and_then(|v| v.as_string())
            .or_else(|| {
                js_sys::Reflect::get(obj, &JsValue::from_str(camel))
                    .ok()
                    .and_then(|v| v.as_string())
            })
    }

    /// Bridges an authenticated host `pid`'s 9P `Namespace` JS callbacks into `VfsBackend`.
    struct JsNamespaceBackend {
        obj: SendWrapper<js_sys::Object>,
    }

    impl JsNamespaceBackend {
        fn new(value: JsValue) -> Result<Self, JsError> {
            let obj: js_sys::Object = value
                .dyn_into()
                .map_err(|_| JsError::new("vfsBridge must be an object"))?;
            for name in [
                "stat", "readdir", "read", "write", "mkdir", "remove", "rename",
            ] {
                if method(&obj, name).is_none() {
                    return Err(JsError::new(&format!(
                        "vfsBridge missing required method '{name}'"
                    )));
                }
            }
            Ok(Self {
                obj: SendWrapper::new(obj),
            })
        }

        async fn call_js(&self, name: &str, args: &[JsValue]) -> Result<JsValue, VfsError> {
            let func = method(&self.obj, name)
                .ok_or_else(|| VfsError::Backend(format!("vfsBridge.{name} unavailable")))?;
            let js_args = js_sys::Array::new();
            for arg in args {
                js_args.push(arg);
            }
            let ret = js_sys::Reflect::apply(&func, &self.obj, &js_args)
                .map_err(|e| map_js_vfs_error(&e))?;
            match ret.dyn_into::<js_sys::Promise>() {
                Ok(promise) => JsFuture::from(promise)
                    .await
                    .map_err(|e| map_js_vfs_error(&e)),
                Err(v) => Ok(v),
            }
        }
    }

    impl VfsBackend for JsNamespaceBackend {
        fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
            Box::pin(async move {
                let val = self
                    .call_js("stat", &[JsValue::from_str(path.as_str())])
                    .await?;
                let kind_raw = js_sys::Reflect::get(&val, &JsValue::from_str("kind"))
                    .ok()
                    .and_then(|v| v.as_string())
                    .unwrap_or_else(|| "File".to_owned());
                let size = js_nonnegative_u64(
                    js_sys::Reflect::get(&val, &JsValue::from_str("size"))
                        .ok()
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                );
                let readonly = js_sys::Reflect::get(&val, &JsValue::from_str("readonly"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(VfsStat {
                    path: path.clone(),
                    kind: parse_node_kind(&kind_raw)?,
                    size,
                    readonly,
                    version_hex: read_optional_string(&val, "version_hex", "versionHex"),
                    resource_hex: read_optional_string(&val, "resource_hex", "resourceHex"),
                    entry_hex: read_optional_string(&val, "entry_hex", "entryHex"),
                    write_policy: parse_write_policy(&val),
                    creator_user_hex: read_optional_string(
                        &val,
                        "creator_user_hex",
                        "creatorUserHex",
                    ),
                })
            })
        }

        fn readdir<'a>(
            &'a self,
            path: &'a VfsPath,
        ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
            Box::pin(async move {
                let val = self
                    .call_js("readdir", &[JsValue::from_str(path.as_str())])
                    .await?;
                let arr: js_sys::Array = val
                    .dyn_into()
                    .map_err(|_| VfsError::Backend("readdir did not return an array".into()))?;
                let mut out = Vec::with_capacity(usize::try_from(arr.length()).unwrap_or(0));
                for item in arr.iter() {
                    let name = js_sys::Reflect::get(&item, &JsValue::from_str("name"))
                        .ok()
                        .and_then(|v| v.as_string())
                        .ok_or_else(|| VfsError::Backend("readdir entry missing name".into()))?;
                    let kind_raw = js_sys::Reflect::get(&item, &JsValue::from_str("kind"))
                        .ok()
                        .and_then(|v| v.as_string())
                        .unwrap_or_else(|| "File".to_owned());
                    let size = js_nonnegative_u64(
                        js_sys::Reflect::get(&item, &JsValue::from_str("size"))
                            .ok()
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0),
                    );
                    let readonly = js_sys::Reflect::get(&item, &JsValue::from_str("readonly"))
                        .ok()
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    out.push(VfsDirEntry {
                        name,
                        kind: parse_node_kind(&kind_raw)?,
                        size,
                        readonly,
                        version_hex: read_optional_string(&item, "version_hex", "versionHex"),
                        resource_hex: read_optional_string(&item, "resource_hex", "resourceHex"),
                        entry_hex: read_optional_string(&item, "entry_hex", "entryHex"),
                        write_policy: parse_write_policy(&item),
                        creator_user_hex: read_optional_string(
                            &item,
                            "creator_user_hex",
                            "creatorUserHex",
                        ),
                    });
                }
                Ok(out)
            })
        }

        fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
            Box::pin(async move {
                let val = self
                    .call_js("read", &[JsValue::from_str(path.as_str())])
                    .await?;
                if let Ok(u8a) = val.clone().dyn_into::<js_sys::Uint8Array>() {
                    return Ok(u8a.to_vec());
                }
                if let Some(s) = val.as_string() {
                    return Ok(s.into_bytes());
                }
                Err(VfsError::Backend("read did not return Uint8Array".into()))
            })
        }

        fn write<'a>(
            &'a self,
            path: &'a VfsPath,
            data: &'a [u8],
        ) -> ScopedFuture<'a, Result<(), VfsError>> {
            Box::pin(async move {
                let bytes = js_sys::Uint8Array::from(data);
                let _ = self
                    .call_js("write", &[JsValue::from_str(path.as_str()), bytes.into()])
                    .await?;
                Ok(())
            })
        }

        fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
            Box::pin(async move {
                let _ = self
                    .call_js("mkdir", &[JsValue::from_str(path.as_str())])
                    .await?;
                Ok(())
            })
        }

        fn mkdir_with_policy<'a>(
            &'a self,
            path: &'a VfsPath,
            policy: VfsWritePolicy,
        ) -> ScopedFuture<'a, Result<(), VfsError>> {
            Box::pin(async move {
                let _ = self
                    .call_js(
                        "mkdirWithPolicy",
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
            path: &'a VfsPath,
            data: &'a [u8],
            policy: VfsWritePolicy,
        ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
            Box::pin(async move {
                let bytes = js_sys::Uint8Array::from(data);
                let val = self
                    .call_js(
                        "writeWithPolicy",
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

        fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
            Box::pin(async move {
                let _ = self
                    .call_js("remove", &[JsValue::from_str(path.as_str())])
                    .await?;
                Ok(())
            })
        }

        fn rename<'a>(
            &'a self,
            from: &'a VfsPath,
            to: &'a VfsPath,
        ) -> ScopedFuture<'a, Result<(), VfsError>> {
            Box::pin(async move {
                let _ = self
                    .call_js(
                        "rename",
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

    fn build_namespace(vfs_bridge: JsValue) -> Result<Arc<Namespace>, JsError> {
        let backend = Arc::new(JsNamespaceBackend::new(vfs_bridge)?);
        let ns = Arc::new(Namespace::new());
        ns.bind(VfsPath::root(), backend, true, "js-pid-ns")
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
        pub fn new(vfs_bridge: JsValue) -> Result<WebShellSession, JsError> {
            let ns = build_namespace(vfs_bridge)?;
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
        ) -> js_sys::Promise {
            let slot = Rc::clone(&self.session);
            let policy = if read_only.unwrap_or(false) {
                ShellFsPolicy::read_only()
            } else {
                ShellFsPolicy::read_write()
            };
            future_to_promise(async move {
                let parsed_cwd = match cwd {
                    Some(raw) => Some(
                        VfsPath::parse(&raw)
                            .map_err(|e| JsValue::from(JsError::new(&e.to_string())))?,
                    ),
                    None => None,
                };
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
                let obj = js_sys::Object::new();
                js_sys::Reflect::set(&obj, &"stdout".into(), &JsValue::from_str(&out.stdout))?;
                js_sys::Reflect::set(&obj, &"stderr".into(), &JsValue::from_str(&out.stderr))?;
                js_sys::Reflect::set(&obj, &"exitCode".into(), &JsValue::from(out.exit_code))?;
                js_sys::Reflect::set(&obj, &"cwd".into(), &JsValue::from_str(out.cwd.as_str()))?;
                Ok(obj.into())
            })
        }

        pub fn invalidate(&self) {
            self.ns.invalidate();
        }
    }

    struct TerminalSessionGuard {
        slot: Rc<RefCell<Option<TerminalSession>>>,
        inner: Option<TerminalSession>,
    }

    impl Drop for TerminalSessionGuard {
        fn drop(&mut self) {
            if let Some(term) = self.inner.take() {
                *self.slot.borrow_mut() = Some(term);
            }
        }
    }

    #[wasm_bindgen]
    pub struct WebTerminalSession {
        ns: Arc<Namespace>,
        term: Rc<RefCell<Option<TerminalSession>>>,
        pending_input: Rc<RefCell<Vec<u8>>>,
    }

    #[wasm_bindgen]
    impl WebTerminalSession {
        #[wasm_bindgen(constructor)]
        pub fn new(
            vfs_bridge: JsValue,
            initial_cwd: Option<String>,
            rows: u16,
            cols: u16,
        ) -> Result<WebTerminalSession, JsError> {
            let ns = build_namespace(vfs_bridge)?;
            let parsed_cwd = match initial_cwd {
                Some(raw) => Some(VfsPath::parse(&raw).map_err(|e| JsError::new(&e.to_string()))?),
                None => None,
            };
            let term = TerminalSession::new(Arc::clone(&ns), parsed_cwd.as_ref(), rows, cols);
            Ok(Self {
                ns,
                term: Rc::new(RefCell::new(Some(term))),
                pending_input: Rc::new(RefCell::new(Vec::new())),
            })
        }

        pub fn send(&self, bytes: &[u8]) -> Result<usize, JsError> {
            if self.ns.is_invalidated() {
                return Ok(0);
            }
            if let Some(term) = self.term.borrow().as_ref() {
                let queued = std::mem::take(&mut *self.pending_input.borrow_mut());
                if !queued.is_empty() {
                    let _ = term.send(&queued);
                }
                Ok(term.send(bytes))
            } else {
                self.pending_input.borrow_mut().extend_from_slice(bytes);
                Ok(bytes.len())
            }
        }

        #[wasm_bindgen(js_name = runUntilIdle)]
        pub fn run_until_idle(&self) -> js_sys::Promise {
            let slot = Rc::clone(&self.term);
            let pending_input = Rc::clone(&self.pending_input);
            future_to_promise(async move {
                let taken = slot
                    .borrow_mut()
                    .take()
                    .ok_or_else(|| JsValue::from(JsError::new("terminal busy")))?;
                let mut guard = TerminalSessionGuard {
                    slot: Rc::clone(&slot),
                    inner: Some(taken),
                };

                let mut combined_output = Vec::new();
                let (status, exit_code) = loop {
                    let Some(term) = guard.inner.as_mut() else {
                        return Err(JsValue::from(JsError::new("terminal session unavailable")));
                    };
                    let queued = std::mem::take(&mut *pending_input.borrow_mut());
                    if !queued.is_empty() {
                        let _ = term.send(&queued);
                    }
                    let res = term.run_until_idle().await;
                    combined_output.extend_from_slice(&res.output);
                    if res.status == TerminalStatusKind::Exited {
                        pending_input.borrow_mut().clear();
                        break (res.status, res.exit_code);
                    }
                    if pending_input.borrow().is_empty() {
                        break (res.status, res.exit_code);
                    }
                };
                drop(guard);

                let obj = js_sys::Object::new();
                let status_str = match status {
                    TerminalStatusKind::Idle => "idle",
                    TerminalStatusKind::Exited => "exited",
                };
                js_sys::Reflect::set(&obj, &"status".into(), &status_str.into())?;
                if let Some(code) = exit_code {
                    js_sys::Reflect::set(&obj, &"exitCode".into(), &code.into())?;
                } else {
                    js_sys::Reflect::set(&obj, &"exitCode".into(), &JsValue::NULL)?;
                }
                let out_u8 = js_sys::Uint8Array::from(combined_output.as_slice());
                js_sys::Reflect::set(&obj, &"output".into(), &out_u8.into())?;
                Ok(obj.into())
            })
        }

        #[wasm_bindgen(js_name = takeOutput)]
        pub fn take_output(&self) -> Result<js_sys::Uint8Array, JsError> {
            let guard = self.term.borrow();
            let term = guard
                .as_ref()
                .ok_or_else(|| JsError::new("terminal busy"))?;
            Ok(js_sys::Uint8Array::from(term.take_output().as_slice()))
        }

        #[wasm_bindgen(js_name = screenText)]
        pub fn screen_text(&self) -> Result<String, JsError> {
            let guard = self.term.borrow();
            let term = guard
                .as_ref()
                .ok_or_else(|| JsError::new("terminal busy"))?;
            Ok(term.screen_text())
        }

        pub fn resize(&self, rows: u16, cols: u16) -> Result<(), JsError> {
            let guard = self.term.borrow();
            let term = guard
                .as_ref()
                .ok_or_else(|| JsError::new("terminal busy"))?;
            term.resize(rows, cols);
            Ok(())
        }

        #[wasm_bindgen(js_name = takeTranscript)]
        pub fn take_transcript(&self) -> Result<JsValue, JsError> {
            let guard = self.term.borrow();
            let term = guard
                .as_ref()
                .ok_or_else(|| JsError::new("terminal busy"))?;
            let list: Vec<JsTranscriptRecord> = term
                .take_transcript()
                .into_iter()
                .map(|r| JsTranscriptRecord {
                    command: r.command,
                    output: r.output,
                    output_truncated: r.output_truncated,
                    exit_code: r.exit_code,
                })
                .collect();
            let json = serde_json::to_string(&list).map_err(|e| JsError::new(&e.to_string()))?;
            js_sys::JSON::parse(&json).map_err(|e| JsError::new(&format!("{e:?}")))
        }

        pub fn invalidate(&self) {
            self.ns.invalidate();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use wasm_bindgen_test::wasm_bindgen_test;

        fn make_async_vfs_bridge() -> JsValue {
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
        async fn web_terminal_runs_async_js_vfs_without_restarting_and_queues_send() {
            let bridge = make_async_vfs_bridge();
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
                "async VFS read must execute once without restarting"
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
    }
}
