//! Web (`wasm32`) Origin Private File System (OPFS) content-addressed blob chunk store.
//!
//! Layout inside `navigator.storage.getDirectory()`:
//!   `spacekernel-blobs/<escaped-namespace>/<aa>/<bb>/<64-lowercase-hex>`
//!
//! Write durability:
//! - In Dedicated Workers (the production bridge worker), uses `FileSystemFileHandle.createSyncAccessHandle()`
//!   with `truncate(0)` + `write(..., { at: 0 })` + `flush()` + guaranteed `close()`.
//! - On Window main thread (e.g. `wasm-bindgen-test`), uses `FileSystemFileHandle.createWritable()`,
//!   which writes to a browser-managed swap file and atomically commits on `close()`.
//! - If OPFS is unavailable or lacks a write API (e.g. restricted browsing mode), `try_open`
//!   returns `Ok(None)` so `WasmIdbRawStore` falls back cleanly to IndexedDB `blob_chunks`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use js_sys::{Array, ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array};
use node_substrate::hal::{BlobChunkId, BlobChunkPage, HalError};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

const OPFS_ROOT_DIR: &str = "spacekernel-blobs";
const OPFS_STAGING_DIR: &str = ".staging";
const MAX_NS_SEGMENT_LEN: usize = 240;
static OPFS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_staging_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp.")
}

fn js_error_name(err: &JsValue) -> Option<String> {
    Reflect::get(err, &JsValue::from_str("name"))
        .ok()
        .and_then(|v| v.as_string())
}

fn is_not_found(err: &JsValue) -> bool {
    js_error_name(err).as_deref() == Some("NotFoundError")
}

fn is_opfs_unavailable(err: &JsValue) -> bool {
    matches!(
        js_error_name(err).as_deref(),
        Some("SecurityError" | "NotAllowedError" | "NotSupportedError" | "TypeError")
    )
}

fn map_opfs_err(ctx: &str, err: JsValue) -> HalError {
    let name = js_error_name(&err);
    if name.as_deref() == Some("QuotaExceededError") {
        return HalError::DiskFull(format!("{ctx}: browser storage quota exceeded"));
    }
    let detail = name.unwrap_or_else(|| {
        err.as_string()
            .unwrap_or_else(|| "unknown OPFS error".into())
    });
    HalError::Store(format!("{ctx}: {detail}"))
}

fn encode_opfs_namespace(namespace: &str) -> Result<String, HalError> {
    let mut out = String::with_capacity(3 + namespace.len());
    out.push_str("ns_");
    for &b in namespace.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' {
            out.push(char::from(b));
        } else {
            out.push('_');
            out.push_str(&format!("{b:02x}"));
        }
    }
    if out.len() > MAX_NS_SEGMENT_LEN {
        return Err(HalError::Store(
            "storage namespace exceeds OPFS directory name limit".into(),
        ));
    }
    Ok(out)
}

fn is_two_hex_lower(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_chunk_filename(name: &str, aa: &str, bb: &str) -> Result<BlobChunkId, HalError> {
    let raw = name.as_bytes();
    if raw.len() != 64
        || !raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || raw.get(0..2) != Some(aa.as_bytes())
        || raw.get(2..4) != Some(bb.as_bytes())
    {
        return Err(HalError::Corrupt(format!(
            "misplaced or malformed OPFS blob entry '{aa}/{bb}/{name}'"
        )));
    }
    let bytes = hex::decode(name)
        .map_err(|_| HalError::Corrupt(format!("invalid hex OPFS blob name '{name}'")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| HalError::Corrupt(format!("invalid OPFS blob id length '{name}'")))?;
    Ok(BlobChunkId::from_bytes(arr))
}

fn js_size_to_u64(val: &JsValue) -> Result<u64, HalError> {
    let n = val
        .as_f64()
        .ok_or_else(|| HalError::Corrupt("expected numeric OPFS file size".into()))?;
    if !n.is_finite() || n < 0.0 || n.fract() != 0.0 {
        return Err(HalError::Corrupt("invalid numeric OPFS file size".into()));
    }
    format!("{n:.0}")
        .parse::<u64>()
        .map_err(|_| HalError::Corrupt("out-of-range OPFS file size".into()))
}

fn has_method(obj: &JsValue, name: &str) -> bool {
    Reflect::get(obj, &JsValue::from_str(name))
        .ok()
        .is_some_and(|v| v.is_instance_of::<Function>())
}

fn opfs_write_api_available() -> bool {
    let global = js_sys::global();
    let Ok(ctor) = Reflect::get(&global, &JsValue::from_str("FileSystemFileHandle")) else {
        return false;
    };
    if ctor.is_null() || ctor.is_undefined() {
        return false;
    }
    let Ok(proto) = Reflect::get(&ctor, &JsValue::from_str("prototype")) else {
        return false;
    };
    if proto.is_null() || proto.is_undefined() {
        return false;
    }
    has_method(&proto, "createSyncAccessHandle") || has_method(&proto, "createWritable")
}

async fn call_promise_method(
    target: &JsValue,
    method: &str,
    args: &[JsValue],
) -> Result<JsValue, JsValue> {
    let func_val = Reflect::get(target, &JsValue::from_str(method))?;
    let func = func_val
        .dyn_into::<Function>()
        .map_err(|_| JsValue::from_str("OPFS method is not callable"))?;
    let js_args = Array::new();
    for a in args {
        js_args.push(a);
    }
    let result = func.apply(target, &js_args)?;
    let promise = result
        .dyn_into::<Promise>()
        .map_err(|_| JsValue::from_str("OPFS method did not return Promise"))?;
    JsFuture::from(promise).await
}

async fn get_storage_root_dir() -> Result<Option<JsValue>, HalError> {
    let global = js_sys::global();
    let Ok(navigator) = Reflect::get(&global, &JsValue::from_str("navigator")) else {
        return Ok(None);
    };
    if navigator.is_null() || navigator.is_undefined() {
        return Ok(None);
    }
    let Ok(storage) = Reflect::get(&navigator, &JsValue::from_str("storage")) else {
        return Ok(None);
    };
    if storage.is_null() || storage.is_undefined() || !has_method(&storage, "getDirectory") {
        return Ok(None);
    }
    match call_promise_method(&storage, "getDirectory", &[]).await {
        Ok(dir) => Ok(Some(dir)),
        Err(err) if is_opfs_unavailable(&err) => Ok(None),
        Err(err) => Err(map_opfs_err("navigator.storage.getDirectory", err)),
    }
}

fn create_opt(create: bool) -> Result<JsValue, HalError> {
    let opts = Object::new();
    Reflect::set(
        &opts,
        &JsValue::from_str("create"),
        &JsValue::from_bool(create),
    )
    .map_err(|_| HalError::Store("OPFS options allocation failed".into()))?;
    Ok(opts.into())
}

async fn get_dir_handle(
    parent: &JsValue,
    name: &str,
    create: bool,
) -> Result<Option<JsValue>, HalError> {
    let opts = create_opt(create)?;
    match call_promise_method(
        parent,
        "getDirectoryHandle",
        &[JsValue::from_str(name), opts],
    )
    .await
    {
        Ok(dir) => Ok(Some(dir)),
        Err(err) if !create && is_not_found(&err) => Ok(None),
        Err(err) => Err(map_opfs_err("OPFS getDirectoryHandle", err)),
    }
}

async fn get_file_handle(
    parent: &JsValue,
    name: &str,
    create: bool,
) -> Result<Option<JsValue>, HalError> {
    let opts = create_opt(create)?;
    match call_promise_method(parent, "getFileHandle", &[JsValue::from_str(name), opts]).await {
        Ok(fh) => Ok(Some(fh)),
        Err(err) if !create && is_not_found(&err) => Ok(None),
        Err(err) => Err(map_opfs_err("OPFS getFileHandle", err)),
    }
}

async fn remove_entry_best_effort(parent: &JsValue, name: &str, recursive: bool) {
    let opts = Object::new();
    if Reflect::set(
        &opts,
        &JsValue::from_str("recursive"),
        &JsValue::from_bool(recursive),
    )
    .is_err()
    {
        return;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup of OPFS entry ignores missing or blocked paths"
    )]
    let _ = call_promise_method(
        parent,
        "removeEntry",
        &[JsValue::from_str(name), opts.into()],
    )
    .await;
}

async fn list_dir_entries(dir: &JsValue) -> Result<Vec<(String, JsValue)>, HalError> {
    let entries_fn = Reflect::get(dir, &JsValue::from_str("entries"))
        .and_then(|v| v.dyn_into::<Function>())
        .map_err(|_| HalError::Store("OPFS directory entries() unavailable".into()))?;
    let iter = entries_fn
        .call0(dir)
        .map_err(|e| map_opfs_err("OPFS directory entries()", e))?;
    let mut out = Vec::new();
    loop {
        let step = call_promise_method(&iter, "next", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS iterator next()", e))?;
        let done_val = Reflect::get(&step, &JsValue::from_str("done"))
            .map_err(|e| map_opfs_err("OPFS iterator done", e))?;
        let done = if done_val.is_undefined() {
            false
        } else {
            done_val
                .as_bool()
                .ok_or_else(|| HalError::Corrupt("non-boolean OPFS iterator done flag".into()))?
        };
        if done {
            break;
        }
        let pair_val = Reflect::get(&step, &JsValue::from_str("value"))
            .map_err(|e| map_opfs_err("OPFS iterator value", e))?;
        let pair = Array::from(&pair_val);
        let name = pair
            .get(0)
            .as_string()
            .ok_or_else(|| HalError::Corrupt("non-string OPFS directory entry name".into()))?;
        let handle = pair.get(1);
        out.push((name, handle));
    }
    Ok(out)
}

fn handle_kind(handle: &JsValue) -> Option<String> {
    Reflect::get(handle, &JsValue::from_str("kind"))
        .ok()
        .and_then(|v| v.as_string())
}

fn call_sync_method(target: &JsValue, method: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let func_val = Reflect::get(target, &JsValue::from_str(method))?;
    let func = func_val
        .dyn_into::<Function>()
        .map_err(|_| JsValue::from_str("OPFS sync method is not callable"))?;
    let js_args = Array::new();
    for a in args {
        js_args.push(a);
    }
    func.apply(target, &js_args)
}

async fn write_file_handle(
    parent_dir: &JsValue,
    name: &str,
    fh: &JsValue,
    bytes: &[u8],
    verify_sync_readback: bool,
) -> Result<(), HalError> {
    let data = Uint8Array::from(bytes);
    if has_method(fh, "createSyncAccessHandle") {
        let sah = call_promise_method(fh, "createSyncAccessHandle", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS createSyncAccessHandle", e))?;
        let write_result = (|| -> Result<(), HalError> {
            call_sync_method(&sah, "truncate", &[JsValue::from_f64(0.0)])
                .map_err(|e| map_opfs_err("OPFS sync truncate", e))?;
            if !bytes.is_empty() {
                let at_opts = Object::new();
                Reflect::set(&at_opts, &JsValue::from_str("at"), &JsValue::from_f64(0.0))
                    .map_err(|_| HalError::Store("OPFS sync write options failed".into()))?;
                let written = call_sync_method(&sah, "write", &[data.into(), at_opts.into()])
                    .map_err(|e| map_opfs_err("OPFS sync write", e))?;
                let written_len = js_size_to_u64(&written)?;
                if written_len != bytes.len() as u64 {
                    return Err(HalError::DiskFull(
                        "OPFS sync write returned short byte count".into(),
                    ));
                }
            }
            call_sync_method(&sah, "flush", &[]).map_err(|e| map_opfs_err("OPFS sync flush", e))?;
            if verify_sync_readback {
                let actual_size = call_sync_method(&sah, "getSize", &[])
                    .map_err(|e| map_opfs_err("OPFS sync getSize", e))?;
                if js_size_to_u64(&actual_size)? != bytes.len() as u64 {
                    return Err(HalError::Corrupt(
                        "OPFS sync write size verification mismatch".into(),
                    ));
                }
                if !bytes.is_empty() {
                    let len_u32 = u32::try_from(bytes.len())
                        .map_err(|_| HalError::Store("OPFS blob exceeds u32 length".into()))?;
                    let verify_buf = Uint8Array::new_with_length(len_u32);
                    let at_opts = Object::new();
                    Reflect::set(&at_opts, &JsValue::from_str("at"), &JsValue::from_f64(0.0))
                        .map_err(|_| HalError::Store("OPFS sync read options failed".into()))?;
                    let read_val = call_sync_method(
                        &sah,
                        "read",
                        &[verify_buf.clone().into(), at_opts.into()],
                    )
                    .map_err(|e| map_opfs_err("OPFS sync readback", e))?;
                    if js_size_to_u64(&read_val)? != bytes.len() as u64
                        || verify_buf.to_vec().as_slice() != bytes
                    {
                        return Err(HalError::Corrupt(
                            "OPFS sync write readback verification mismatch".into(),
                        ));
                    }
                }
            }
            Ok(())
        })();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "SyncAccessHandle.close() must always execute to release the exclusive OPFS handle"
        )]
        let _ = call_sync_method(&sah, "close", &[]);
        if let Err(err) = write_result {
            remove_entry_best_effort(parent_dir, name, false).await;
            return Err(err);
        }
        return Ok(());
    }

    if has_method(fh, "createWritable") {
        let writable = call_promise_method(fh, "createWritable", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS createWritable", e))?;
        if let Err(e) = call_promise_method(&writable, "write", &[data.into()]).await {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort abort of failed OPFS writable stream"
            )]
            let _ = call_promise_method(&writable, "abort", &[]).await;
            return Err(map_opfs_err("OPFS writable.write", e));
        }
        call_promise_method(&writable, "close", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS writable.close", e))?;
        return Ok(());
    }

    Err(HalError::Store(
        "OPFS file handle exposes neither createSyncAccessHandle nor createWritable".into(),
    ))
}

async fn sweep_staging_dir(staging_dir: &JsValue) {
    let Ok(entries) = list_dir_entries(staging_dir).await else {
        return;
    };
    for (name, _) in entries {
        if is_staging_temp_name(&name) {
            remove_entry_best_effort(staging_dir, &name, false).await;
        }
    }
}

pub(crate) struct OpfsBlobStore {
    ns_dir: JsValue,
    staging_dir: JsValue,
}

impl OpfsBlobStore {
    pub(crate) async fn try_open(namespace: &str) -> Result<Option<Self>, HalError> {
        if !opfs_write_api_available() {
            return Ok(None);
        }
        let Some(root) = get_storage_root_dir().await? else {
            return Ok(None);
        };
        let ns_seg = encode_opfs_namespace(namespace)?;
        let blobs_root = match call_promise_method(
            &root,
            "getDirectoryHandle",
            &[JsValue::from_str(OPFS_ROOT_DIR), create_opt(true)?],
        )
        .await
        {
            Ok(dir) => dir,
            Err(err) if is_opfs_unavailable(&err) => return Ok(None),
            Err(err) => return Err(map_opfs_err("OPFS open root blobs dir", err)),
        };
        let ns_dir = match call_promise_method(
            &blobs_root,
            "getDirectoryHandle",
            &[JsValue::from_str(&ns_seg), create_opt(true)?],
        )
        .await
        {
            Ok(dir) => dir,
            Err(err) if is_opfs_unavailable(&err) => return Ok(None),
            Err(err) => return Err(map_opfs_err("OPFS open namespace blobs dir", err)),
        };
        let staging_dir = match call_promise_method(
            &ns_dir,
            "getDirectoryHandle",
            &[JsValue::from_str(OPFS_STAGING_DIR), create_opt(true)?],
        )
        .await
        {
            Ok(dir) => dir,
            Err(err) if is_opfs_unavailable(&err) => return Ok(None),
            Err(err) => return Err(map_opfs_err("OPFS open staging dir", err)),
        };
        sweep_staging_dir(&staging_dir).await;
        Ok(Some(Self {
            ns_dir,
            staging_dir,
        }))
    }

    pub(crate) async fn destroy_namespace(namespace: &str) {
        let Ok(Some(root)) = get_storage_root_dir().await else {
            return;
        };
        let Ok(ns_seg) = encode_opfs_namespace(namespace) else {
            return;
        };
        let Ok(Some(blobs_root)) = get_dir_handle(&root, OPFS_ROOT_DIR, false).await else {
            return;
        };
        remove_entry_best_effort(&blobs_root, &ns_seg, true).await;
    }

    pub(crate) async fn put_chunks(&self, chunks: &[(BlobChunkId, Bytes)]) -> Result<(), HalError> {
        for (id, bytes) in chunks {
            let hex_id = hex::encode(id.as_bytes());
            let aa = &hex_id[0..2];
            let bb = &hex_id[2..4];
            let l1 = get_dir_handle(&self.ns_dir, aa, true)
                .await?
                .ok_or_else(|| HalError::Store("OPFS create l1 shard returned none".into()))?;
            let l2 = get_dir_handle(&l1, bb, true)
                .await?
                .ok_or_else(|| HalError::Store("OPFS create l2 shard returned none".into()))?;

            // Stage into `.staging/.<hex>.tmp.<seq>`, flush + close, then atomically `move(l2, hex_id)`
            // so a crash or quota failure mid-write can NEVER leave a 0-byte or torn blob at `<hex_id>`.
            let seq = OPFS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".{hex_id}.tmp.{seq}");
            let tmp_fh = get_file_handle(&self.staging_dir, &tmp_name, true)
                .await?
                .ok_or_else(|| {
                    HalError::Store("OPFS create staging handle returned none".into())
                })?;

            if has_method(&tmp_fh, "move") {
                if let Err(err) =
                    write_file_handle(&self.staging_dir, &tmp_name, &tmp_fh, bytes.as_ref(), false)
                        .await
                {
                    remove_entry_best_effort(&self.staging_dir, &tmp_name, false).await;
                    return Err(err);
                }
                match call_promise_method(
                    &tmp_fh,
                    "move",
                    &[l2.clone(), JsValue::from_str(&hex_id)],
                )
                .await
                {
                    Ok(_) => continue,
                    Err(err) if is_opfs_unavailable(&err) => {
                        // Some browsers only support single-argument same-directory `move(newName)`.
                        remove_entry_best_effort(&self.staging_dir, &tmp_name, false).await;
                        let local_tmp =
                            get_file_handle(&l2, &tmp_name, true)
                                .await?
                                .ok_or_else(|| {
                                    HalError::Store(
                                        "OPFS create local staging handle failed".into(),
                                    )
                                })?;
                        if let Err(werr) =
                            write_file_handle(&l2, &tmp_name, &local_tmp, bytes.as_ref(), false)
                                .await
                        {
                            remove_entry_best_effort(&l2, &tmp_name, false).await;
                            return Err(werr);
                        }
                        match call_promise_method(&local_tmp, "move", &[JsValue::from_str(&hex_id)])
                            .await
                        {
                            Ok(_) => continue,
                            Err(merr) if is_opfs_unavailable(&merr) => {
                                remove_entry_best_effort(&l2, &tmp_name, false).await;
                            }
                            Err(merr) => {
                                remove_entry_best_effort(&l2, &tmp_name, false).await;
                                return Err(map_opfs_err("OPFS local move", merr));
                            }
                        }
                    }
                    Err(err) => {
                        remove_entry_best_effort(&self.staging_dir, &tmp_name, false).await;
                        return Err(map_opfs_err("OPFS move staged blob", err));
                    }
                }
            } else {
                remove_entry_best_effort(&self.staging_dir, &tmp_name, false).await;
            }

            // Fallback when `FileSystemFileHandle.move()` is unavailable: write directly with
            // `createWritable` (browser-managed atomic swap) or readback-verified sync handle.
            let fh = get_file_handle(&l2, &hex_id, true)
                .await?
                .ok_or_else(|| HalError::Store("OPFS create blob handle returned none".into()))?;
            write_file_handle(&l2, &hex_id, &fh, bytes.as_ref(), true).await?;
        }
        Ok(())
    }

    pub(crate) async fn get_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, HalError> {
        let hex_id = hex::encode(id.as_bytes());
        let aa = &hex_id[0..2];
        let bb = &hex_id[2..4];
        let Some(l1) = get_dir_handle(&self.ns_dir, aa, false).await? else {
            return Ok(None);
        };
        let Some(l2) = get_dir_handle(&l1, bb, false).await? else {
            return Ok(None);
        };
        let Some(fh) = get_file_handle(&l2, &hex_id, false).await? else {
            return Ok(None);
        };
        let file = call_promise_method(&fh, "getFile", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS getFile", e))?;
        let ab = call_promise_method(&file, "arrayBuffer", &[])
            .await
            .map_err(|e| map_opfs_err("OPFS file.arrayBuffer", e))?;
        let arr_buf = ab
            .dyn_into::<ArrayBuffer>()
            .map_err(|_| HalError::Corrupt("OPFS arrayBuffer returned non-ArrayBuffer".into()))?;
        let view = Uint8Array::new(&arr_buf);
        Ok(Some(Bytes::from(view.to_vec())))
    }

    pub(crate) async fn has_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeSet<BlobChunkId>, HalError> {
        let mut present = BTreeSet::new();
        for &id in ids {
            let hex_id = hex::encode(id.as_bytes());
            let aa = &hex_id[0..2];
            let bb = &hex_id[2..4];
            let Some(l1) = get_dir_handle(&self.ns_dir, aa, false).await? else {
                continue;
            };
            let Some(l2) = get_dir_handle(&l1, bb, false).await? else {
                continue;
            };
            if get_file_handle(&l2, &hex_id, false).await?.is_some() {
                present.insert(id);
            }
        }
        Ok(present)
    }

    pub(crate) async fn chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeMap<BlobChunkId, u64>, HalError> {
        let mut out = BTreeMap::new();
        for &id in ids {
            let hex_id = hex::encode(id.as_bytes());
            let aa = &hex_id[0..2];
            let bb = &hex_id[2..4];
            let Some(l1) = get_dir_handle(&self.ns_dir, aa, false).await? else {
                continue;
            };
            let Some(l2) = get_dir_handle(&l1, bb, false).await? else {
                continue;
            };
            let Some(fh) = get_file_handle(&l2, &hex_id, false).await? else {
                continue;
            };
            let file = call_promise_method(&fh, "getFile", &[])
                .await
                .map_err(|e| map_opfs_err("OPFS stat getFile", e))?;
            let size_val = Reflect::get(&file, &JsValue::from_str("size"))
                .map_err(|e| map_opfs_err("OPFS file.size", e))?;
            out.insert(id, js_size_to_u64(&size_val)?);
        }
        Ok(out)
    }

    pub(crate) async fn delete_chunks(&self, ids: &[BlobChunkId]) -> Result<(), HalError> {
        for &id in ids {
            let hex_id = hex::encode(id.as_bytes());
            let aa = &hex_id[0..2];
            let bb = &hex_id[2..4];
            let Some(l1) = get_dir_handle(&self.ns_dir, aa, false).await? else {
                continue;
            };
            let Some(l2) = get_dir_handle(&l1, bb, false).await? else {
                continue;
            };
            let opts = Object::new();
            Reflect::set(
                &opts,
                &JsValue::from_str("recursive"),
                &JsValue::from_bool(false),
            )
            .map_err(|_| HalError::Store("OPFS removeEntry options failed".into()))?;
            match call_promise_method(
                &l2,
                "removeEntry",
                &[JsValue::from_str(&hex_id), opts.into()],
            )
            .await
            {
                Ok(_) => {}
                Err(err) if is_not_found(&err) => {}
                Err(err) => return Err(map_opfs_err("OPFS removeEntry", err)),
            }
        }
        Ok(())
    }

    pub(crate) async fn list_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> Result<BlobChunkPage, HalError> {
        let max = usize::try_from(limit.get()).unwrap_or(usize::MAX);
        let cursor_hex = cursor.map(|c| hex::encode(c.as_bytes()));
        let cursor_aa = cursor_hex.as_deref().map(|h| &h[0..2]);
        let cursor_bb = cursor_hex.as_deref().map(|h| &h[2..4]);

        let mut l1_entries = Vec::new();
        for (name, handle) in list_dir_entries(&self.ns_dir).await? {
            if name == OPFS_STAGING_DIR || is_staging_temp_name(&name) {
                continue;
            }
            if !is_two_hex_lower(&name) || handle_kind(&handle).as_deref() != Some("directory") {
                return Err(HalError::Corrupt(format!(
                    "unexpected OPFS l1 blob entry '{name}'"
                )));
            }
            if let Some(caa) = cursor_aa
                && name.as_str() < caa
            {
                continue;
            }
            l1_entries.push((name, handle));
        }
        l1_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut out = Vec::with_capacity(max.min(256));
        let mut has_more = false;

        'outer: for (aa, l1_handle) in l1_entries {
            let mut l2_entries = Vec::new();
            for (name, handle) in list_dir_entries(&l1_handle).await? {
                if is_staging_temp_name(&name) {
                    continue;
                }
                if !is_two_hex_lower(&name) || handle_kind(&handle).as_deref() != Some("directory")
                {
                    return Err(HalError::Corrupt(format!(
                        "unexpected OPFS l2 blob entry '{aa}/{name}'"
                    )));
                }
                if let (Some(caa), Some(cbb)) = (cursor_aa, cursor_bb)
                    && aa.as_str() == caa
                    && name.as_str() < cbb
                {
                    continue;
                }
                l2_entries.push((name, handle));
            }
            l2_entries.sort_by(|a, b| a.0.cmp(&b.0));

            for (bb, l2_handle) in l2_entries {
                let mut files: Vec<(BlobChunkId, JsValue)> = Vec::new();
                for (name, handle) in list_dir_entries(&l2_handle).await? {
                    if is_staging_temp_name(&name) {
                        continue;
                    }
                    if handle_kind(&handle).as_deref() != Some("file") {
                        return Err(HalError::Corrupt(format!(
                            "unexpected non-file OPFS blob entry '{aa}/{bb}/{name}'"
                        )));
                    }
                    let cid = parse_chunk_filename(&name, &aa, &bb)?;
                    files.push((cid, handle));
                }
                files.sort_by_key(|(id, _)| *id);

                for (cid, fh) in files {
                    if let Some(after) = cursor
                        && cid <= after
                    {
                        continue;
                    }
                    if out.len() < max {
                        let file = call_promise_method(&fh, "getFile", &[])
                            .await
                            .map_err(|e| map_opfs_err("OPFS stat getFile", e))?;
                        let size_val = Reflect::get(&file, &JsValue::from_str("size"))
                            .map_err(|e| map_opfs_err("OPFS file.size", e))?;
                        out.push((cid, js_size_to_u64(&size_val)?));
                    } else {
                        has_more = true;
                        break 'outer;
                    }
                }
            }
        }

        Ok(BlobChunkPage::new(out, has_more))
    }

    pub(crate) async fn list_all_sizes(&self) -> Result<Vec<(BlobChunkId, u64)>, HalError> {
        let mut all = Vec::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(1023);
        loop {
            let (entries, next) = self.list_page(cursor, page_limit).await?.into_parts();
            all.extend(entries);
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        Ok(all)
    }

    pub(crate) async fn list_all_ids(&self) -> Result<Vec<BlobChunkId>, HalError> {
        Ok(self
            .list_all_sizes()
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect())
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;

    #[wasm_bindgen_test]
    fn parse_chunk_filename_rejects_multibyte_utf8_without_panicking_and_enforces_lowercase_hex() {
        // 64 bytes where byte offsets 2..4 split a 3-byte UTF-8 character ('€' = E2 82 AC).
        let utf8_name = format!("aa€{}", "0".repeat(59));
        assert_eq!(utf8_name.len(), 64);
        assert!(matches!(
            parse_chunk_filename(&utf8_name, "aa", "bb"),
            Err(HalError::Corrupt(_))
        ));

        // Uppercase hex must be rejected to keep canonical lowercase shard paths unique.
        let upper = format!("aabb{}", "A".repeat(60));
        assert!(matches!(
            parse_chunk_filename(&upper, "aa", "bb"),
            Err(HalError::Corrupt(_))
        ));

        // Misplaced shard prefix must fail closed.
        let misplaced = format!("aacc{}", "0".repeat(60));
        assert!(matches!(
            parse_chunk_filename(&misplaced, "aa", "bb"),
            Err(HalError::Corrupt(_))
        ));

        // Canonical 64-byte lowercase hex matching shard prefix parses cleanly.
        let valid = format!("aabb{}", "0".repeat(60));
        let parsed = parse_chunk_filename(&valid, "aa", "bb").expect("valid chunk name");
        assert_eq!(parsed.as_bytes()[0], 0xaa);
        assert_eq!(parsed.as_bytes()[1], 0xbb);
    }

    #[wasm_bindgen_test]
    fn encode_opfs_namespace_escapes_special_chars_and_enforces_limit() {
        assert_eq!(
            encode_opfs_namespace("acct/1:a").expect("encode"),
            "ns_acct_2f1_3aa"
        );
        let huge = "a".repeat(MAX_NS_SEGMENT_LEN);
        assert!(encode_opfs_namespace(&huge).is_err());
    }
}
