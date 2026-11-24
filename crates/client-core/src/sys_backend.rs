use std::collections::BTreeMap;
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use std::collections::BTreeSet;
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use std::sync::Mutex as StdMutex;
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use space_apps::SysTree;
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use space_vfs::{ScopedFuture, VfsDirEntry, VfsNodeKind, VfsPath, VfsStat};
use space_vfs::{VfsBackend, VfsError};
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use sys_apps::SystemAssetMeta;
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
use tokio::sync::watch;

use crate::error::ClientError;

static SHARED_SYS_TREE: OnceLock<Result<Arc<SysTree>, String>> = OnceLock::new();

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Copy)]
struct LazyAssetMeta {
    size: u64,
    blake3: [u8; 32],
    embedded: Option<&'static [u8]>,
}

/// Async byte fetcher for external static system assets (`/sys-apps/...`).
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) trait SysAssetFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        rel_path: &'a str,
        blake3_hex_prefix: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>>;
}

/// Read-only `/sys` backend that answers `stat` / `readdir` synchronously from the
/// compiled-in `SystemAssetMeta` index and lazily fetches & BLAKE3-verifies
/// non-embedded asset payloads on demand.
#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
type InFlightResult = Option<Result<Arc<[u8]>, String>>;

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) struct LazySysBackend {
    dirs: BTreeSet<VfsPath>,
    files: BTreeMap<VfsPath, LazyAssetMeta>,
    cache: StdMutex<BTreeMap<VfsPath, Arc<[u8]>>>,
    in_flight: StdMutex<BTreeMap<VfsPath, (u64, watch::Receiver<InFlightResult>)>>,
    next_inflight_id: AtomicU64,
    fetcher: Arc<dyn SysAssetFetcher>,
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
struct InFlightGuard<'a> {
    in_flight: &'a StdMutex<BTreeMap<VfsPath, (u64, watch::Receiver<InFlightResult>)>>,
    path: &'a VfsPath,
    token: u64,
    tx: watch::Sender<InFlightResult>,
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.in_flight.lock()
            && guard
                .get(self.path)
                .is_some_and(|(id, _)| *id == self.token)
        {
            guard.remove(self.path);
        }
    }
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
fn blake3_hex_prefix(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in &digest[..8] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
impl LazySysBackend {
    pub(crate) fn from_index(
        index: &[SystemAssetMeta],
        embedded: &[(&str, &'static [u8])],
        fetcher: Arc<dyn SysAssetFetcher>,
    ) -> Result<Self, VfsError> {
        let mut embedded_map: BTreeMap<VfsPath, &'static [u8]> = BTreeMap::new();
        for (raw_path, bytes) in embedded {
            embedded_map.insert(VfsPath::parse(raw_path)?, *bytes);
        }

        let mut dirs = BTreeSet::new();
        dirs.insert(VfsPath::root());
        let mut files = BTreeMap::new();

        for item in index {
            let path = VfsPath::parse(item.path)?;
            let mut cur = path.parent();
            while let Some(dir) = cur {
                dirs.insert(dir.clone());
                cur = dir.parent();
            }
            files.insert(
                path.clone(),
                LazyAssetMeta {
                    size: item.size,
                    blake3: item.blake3,
                    embedded: embedded_map.get(&path).copied(),
                },
            );
        }

        Ok(Self {
            dirs,
            files,
            cache: StdMutex::new(BTreeMap::new()),
            in_flight: StdMutex::new(BTreeMap::new()),
            next_inflight_id: AtomicU64::new(1),
            fetcher,
        })
    }

    fn stat_sync(&self, path: &VfsPath) -> Result<VfsStat, VfsError> {
        if self.dirs.contains(path) {
            return Ok(VfsStat {
                path: path.clone(),
                kind: VfsNodeKind::Directory,
                size: 0,
                readonly: true,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            });
        }
        let meta = self.files.get(path).ok_or(VfsError::NotFound)?;
        Ok(VfsStat {
            path: path.clone(),
            kind: VfsNodeKind::File,
            size: meta.size,
            readonly: true,
            version_hex: None,
            resource_hex: None,
            entry_hex: None,
            write_policy: None,
            creator_user_hex: None,
        })
    }

    fn readdir_sync(&self, path: &VfsPath) -> Result<Vec<VfsDirEntry>, VfsError> {
        if self.files.contains_key(path) {
            return Err(VfsError::NotADirectory);
        }
        if !self.dirs.contains(path) {
            return Err(VfsError::NotFound);
        }
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        for dir in &self.dirs {
            if let Some(rel) = dir.strip_prefix(path)
                && !rel.is_root()
                && rel.segments().count() == 1
                && let Some(name) = rel.segments().next()
                && seen.insert(name.to_owned())
            {
                entries.push(VfsDirEntry {
                    name: name.to_owned(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
        }
        for (file, meta) in &self.files {
            if let Some(rel) = file.strip_prefix(path)
                && rel.segments().count() == 1
                && let Some(name) = rel.segments().next()
                && seen.insert(name.to_owned())
            {
                entries.push(VfsDirEntry {
                    name: name.to_owned(),
                    kind: VfsNodeKind::File,
                    size: meta.size,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn read_lazy(&self, path: &VfsPath) -> Result<Vec<u8>, VfsError> {
        if self.dirs.contains(path) {
            return Err(VfsError::IsADirectory);
        }
        let meta = self.files.get(path).copied().ok_or(VfsError::NotFound)?;
        if let Some(embedded) = meta.embedded {
            return Ok(embedded.to_vec());
        }

        loop {
            if let Ok(guard) = self.cache.lock()
                && let Some(cached) = guard.get(path)
            {
                return Ok(cached.as_ref().to_vec());
            }

            enum WaitOrFetch {
                Wait(watch::Receiver<InFlightResult>),
                Fetch(u64, watch::Sender<InFlightResult>),
            }

            let action = {
                let mut map = self
                    .in_flight
                    .lock()
                    .map_err(|_| VfsError::Backend("sys asset inflight lock poisoned".into()))?;
                if let Some((_, rx)) = map.get(path) {
                    WaitOrFetch::Wait(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    let token = self.next_inflight_id.fetch_add(1, Ordering::Relaxed);
                    map.insert(path.clone(), (token, rx));
                    WaitOrFetch::Fetch(token, tx)
                }
            };

            match action {
                WaitOrFetch::Wait(mut rx) => loop {
                    if let Some(outcome) = rx.borrow_and_update().clone() {
                        return match outcome {
                            Ok(bytes) => Ok(bytes.as_ref().to_vec()),
                            Err(msg) => Err(VfsError::Backend(msg)),
                        };
                    }
                    if rx.changed().await.is_err() {
                        if let Some(outcome) = rx.borrow().clone() {
                            return match outcome {
                                Ok(bytes) => Ok(bytes.as_ref().to_vec()),
                                Err(msg) => Err(VfsError::Backend(msg)),
                            };
                        }
                        break;
                    }
                },
                WaitOrFetch::Fetch(token, tx) => {
                    let guard = InFlightGuard {
                        in_flight: &self.in_flight,
                        path,
                        token,
                        tx,
                    };
                    let outcome: Result<Vec<u8>, VfsError> = async {
                        let prefix = blake3_hex_prefix(&meta.blake3);
                        let bytes = self.fetcher.fetch(path.as_str(), &prefix).await?;
                        let actual_len = u64::try_from(bytes.len()).map_err(|_| {
                            VfsError::Backend("fetched sys asset exceeds size limit".into())
                        })?;
                        if actual_len != meta.size
                            || *blake3::hash(&bytes).as_bytes() != meta.blake3
                        {
                            return Err(VfsError::Backend(format!(
                                "sys asset integrity mismatch for '{}'",
                                path.as_str()
                            )));
                        }
                        Ok(bytes)
                    }
                    .await;
                    match outcome {
                        Ok(bytes) => {
                            let arc = Arc::<[u8]>::from(bytes.as_slice());
                            if let Ok(mut cache_guard) = self.cache.lock() {
                                cache_guard.insert(path.clone(), Arc::clone(&arc));
                            }
                            let _ = guard.tx.send_replace(Some(Ok(arc)));
                            return Ok(bytes);
                        }
                        Err(err) => {
                            let _ = guard.tx.send_replace(Some(Err(err.to_string())));
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
impl VfsBackend for LazySysBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move { self.stat_sync(path) })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move { self.readdir_sync(path) })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move { self.read_lazy(path).await })
    }

    fn write<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
}

#[cfg(any(
    all(target_arch = "wasm32", feature = "web-lazy-sys-apps"),
    all(test, not(target_arch = "wasm32"))
))]
fn resolve_sys_asset_url(
    base_href: &str,
    rel_path: &str,
    version_prefix: &str,
) -> Result<String, VfsError> {
    if !rel_path.starts_with('/') {
        return Err(VfsError::InvalidPath);
    }
    let no_hash = base_href.split('#').next().unwrap_or(base_href);
    let no_query = no_hash.split('?').next().unwrap_or(no_hash);
    let base_dir = match no_query.rfind('/') {
        Some(idx) => {
            let scheme_end = no_query.find("://").map_or(0, |p| p + 3);
            if idx >= scheme_end {
                &no_query[..idx]
            } else {
                no_query
            }
        }
        None => no_query,
    };
    Ok(format!("{base_dir}/sys-apps{rel_path}?v={version_prefix}"))
}

#[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
struct WebFetchSysAssetFetcher;

#[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
impl SysAssetFetcher for WebFetchSysAssetFetcher {
    fn fetch<'a>(
        &'a self,
        rel_path: &'a str,
        blake3_hex_prefix: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            use wasm_bindgen::{JsCast, JsValue};

            let global = js_sys::global();
            let doc_base_uri = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
                .ok()
                .filter(|d| d.is_object())
                .and_then(|d| js_sys::Reflect::get(&d, &JsValue::from_str("baseURI")).ok())
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty());
            let base_href = match doc_base_uri {
                Some(uri) => uri,
                None => {
                    let loc = js_sys::Reflect::get(&global, &JsValue::from_str("location"))
                        .map_err(|_| VfsError::Backend("globalThis.location unavailable".into()))?;
                    js_sys::Reflect::get(&loc, &JsValue::from_str("href"))
                        .ok()
                        .and_then(|v| v.as_string())
                        .ok_or_else(|| VfsError::Backend("location.href unavailable".into()))?
                }
            };
            let url = resolve_sys_asset_url(&base_href, rel_path, blake3_hex_prefix)?;

            let fetch_fn = js_sys::Reflect::get(&global, &JsValue::from_str("fetch"))
                .map_err(|_| VfsError::Backend("globalThis.fetch unavailable".into()))?
                .dyn_into::<js_sys::Function>()
                .map_err(|_| VfsError::Backend("globalThis.fetch is not callable".into()))?;
            let fetch_promise = fetch_fn
                .call1(&global, &JsValue::from_str(&url))
                .map_err(|_| VfsError::Backend(format!("fetch('{url}') threw synchronously")))?
                .dyn_into::<js_sys::Promise>()
                .map_err(|_| VfsError::Backend("fetch did not return a Promise".into()))?;
            let resp = wasm_bindgen_futures::JsFuture::from(fetch_promise)
                .await
                .map_err(|_| VfsError::Backend(format!("fetch('{url}') failed")))?;
            let ok = js_sys::Reflect::get(&resp, &JsValue::from_str("ok"))
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !ok {
                let status = js_sys::Reflect::get(&resp, &JsValue::from_str("status"))
                    .ok()
                    .and_then(|v| v.as_f64());
                return Err(VfsError::Backend(format!(
                    "fetch('{url}') returned HTTP status {status:?}"
                )));
            }
            if !rel_path.ends_with(".html")
                && !rel_path.ends_with(".htm")
                && let Ok(headers) = js_sys::Reflect::get(&resp, &JsValue::from_str("headers"))
                && headers.is_object()
                && let Ok(get_val) = js_sys::Reflect::get(&headers, &JsValue::from_str("get"))
                && let Ok(get_fn) = get_val.dyn_into::<js_sys::Function>()
                && let Ok(ct_val) = get_fn.call1(&headers, &JsValue::from_str("content-type"))
                && let Some(ct) = ct_val.as_string()
                && ct.to_ascii_lowercase().starts_with("text/html")
            {
                return Err(VfsError::Backend(format!(
                    "fetch('{url}') returned text/html (SPA fallback or missing /sys-apps asset)"
                )));
            }
            let ab_fn = js_sys::Reflect::get(&resp, &JsValue::from_str("arrayBuffer"))
                .map_err(|_| VfsError::Backend("Response.arrayBuffer missing".into()))?
                .dyn_into::<js_sys::Function>()
                .map_err(|_| VfsError::Backend("Response.arrayBuffer is not callable".into()))?;
            let ab_promise = ab_fn
                .call0(&resp)
                .map_err(|_| VfsError::Backend("Response.arrayBuffer() threw".into()))?
                .dyn_into::<js_sys::Promise>()
                .map_err(|_| VfsError::Backend("arrayBuffer() did not return a Promise".into()))?;
            let buf = wasm_bindgen_futures::JsFuture::from(ab_promise)
                .await
                .map_err(|_| VfsError::Backend("Response.arrayBuffer() rejected".into()))?;
            Ok(js_sys::Uint8Array::new(&buf).to_vec())
        })
    }
}

fn init_shared_sys_tree() -> Result<Arc<SysTree>, VfsError> {
    let mut precomputed = BTreeMap::new();
    for app in sys_apps::system_app_index() {
        precomputed.insert(app.app_id.to_owned(), app.tree_hash_hex.to_owned());
    }

    #[cfg(all(target_arch = "wasm32", feature = "web-lazy-sys-apps"))]
    let backend: Arc<dyn VfsBackend> = Arc::new(LazySysBackend::from_index(
        sys_apps::system_asset_index(),
        sys_apps::system_assets(),
        Arc::new(WebFetchSysAssetFetcher),
    )?);

    #[cfg(not(all(target_arch = "wasm32", feature = "web-lazy-sys-apps")))]
    let backend: Arc<dyn VfsBackend> = Arc::new(space_vfs::StaticTreeBackend::from_assets(
        sys_apps::system_assets(),
    )?);

    Ok(Arc::new(SysTree::new(backend, precomputed)))
}

/// Process-wide singleton `SysTree` shared across all open accounts/nodes.
pub(crate) fn shared_sys_tree() -> Result<Arc<SysTree>, ClientError> {
    match SHARED_SYS_TREE.get_or_init(|| init_shared_sys_tree().map_err(|e| e.to_string())) {
        Ok(tree) => Ok(Arc::clone(tree)),
        Err(msg) => Err(ClientError::internal(format!("init sys assets: {msg}"))),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(not(feature = "web-lazy-sys-apps"))]
    use space_apps::compute_app_tree_hash;
    #[cfg(not(feature = "web-lazy-sys-apps"))]
    use space_vfs::StaticTreeBackend;
    use tokio::sync::Mutex;

    use super::*;

    #[test]
    fn resolve_sys_asset_url_handles_worker_queries_and_subpaths() {
        assert_eq!(
            resolve_sys_asset_url(
                "http://127.0.0.1:8080/gui_bridge_worker.js",
                "/apps/com.noosalt.terminal/assets/main.js",
                "deadbeef"
            )
            .unwrap(),
            "http://127.0.0.1:8080/sys-apps/apps/com.noosalt.terminal/assets/main.js?v=deadbeef"
        );
        assert_eq!(
            resolve_sys_asset_url(
                "https://app.example.com/sub/index.html?profile=a#top",
                "/sdk/noosalt.js",
                "01234567"
            )
            .unwrap(),
            "https://app.example.com/sub/sys-apps/sdk/noosalt.js?v=01234567"
        );
        assert_eq!(
            resolve_sys_asset_url("https://app.example.com/", "/sdk/noosalt.js", "01234567")
                .unwrap(),
            "https://app.example.com/sys-apps/sdk/noosalt.js?v=01234567"
        );
        assert_eq!(
            resolve_sys_asset_url(
                "https://app.example.com/sub/",
                "/sdk/noosalt.js",
                "01234567"
            )
            .unwrap(),
            "https://app.example.com/sub/sys-apps/sdk/noosalt.js?v=01234567"
        );
    }

    #[cfg(not(feature = "web-lazy-sys-apps"))]
    #[tokio::test(flavor = "current_thread")]
    async fn precomputed_system_app_hashes_match_compute_app_tree_hash() {
        let static_tree = StaticTreeBackend::from_assets(sys_apps::system_assets()).unwrap();
        let app_index = sys_apps::system_app_index();
        assert_eq!(app_index.len(), 7);
        for app in app_index {
            let app_root = VfsPath::parse("/apps")
                .unwrap()
                .join_segment(app.app_id)
                .unwrap();
            let runtime_hash = hex::encode(
                compute_app_tree_hash(&static_tree, &app_root)
                    .await
                    .unwrap(),
            );
            assert_eq!(
                app.tree_hash_hex, runtime_hash,
                "precomputed build hash mismatch for {}",
                app.app_id
            );
        }
    }

    struct SpyFetcher {
        calls: AtomicUsize,
        fetched_paths: StdMutex<Vec<String>>,
        payloads: BTreeMap<String, Vec<u8>>,
        gate: Option<Arc<Mutex<()>>>,
    }

    impl SysAssetFetcher for SpyFetcher {
        fn fetch<'a>(
            &'a self,
            rel_path: &'a str,
            _blake3_hex_prefix: &'a str,
        ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut log) = self.fetched_paths.lock() {
                    log.push(rel_path.to_owned());
                }
                if let Some(ref gate) = self.gate {
                    let _g = gate.lock().await;
                }
                self.payloads
                    .get(rel_path)
                    .cloned()
                    .ok_or(VfsError::NotFound)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lazy_sys_backend_fetches_on_demand_caches_deduplicates_and_rejects_tamper() {
        static EMBEDDED_MANIFEST: &[u8] = br#"{"id":"com.noosalt.demo"}"#;
        let term_js = b"console.log('terminal bundle');".to_vec();
        let other_js = b"console.log('other bundle');".to_vec();
        let tampered_js = b"console.log('tamperedXXXXXX');".to_vec();

        let index = [
            SystemAssetMeta {
                path: "/apps/com.noosalt.demo/manifest.json",
                size: EMBEDDED_MANIFEST.len() as u64,
                blake3: *blake3::hash(EMBEDDED_MANIFEST).as_bytes(),
            },
            SystemAssetMeta {
                path: "/apps/com.noosalt.terminal/assets/main.js",
                size: term_js.len() as u64,
                blake3: *blake3::hash(&term_js).as_bytes(),
            },
            SystemAssetMeta {
                path: "/apps/com.noosalt.other/assets/main.js",
                size: other_js.len() as u64,
                blake3: *blake3::hash(&other_js).as_bytes(),
            },
            SystemAssetMeta {
                path: "/apps/com.noosalt.bad/assets/main.js",
                size: tampered_js.len() as u64,
                blake3: [0xaa; 32],
            },
        ];
        let embedded = [("/apps/com.noosalt.demo/manifest.json", EMBEDDED_MANIFEST)];

        let gate = Arc::new(Mutex::new(()));
        let mut payloads = BTreeMap::new();
        payloads.insert(
            "/apps/com.noosalt.terminal/assets/main.js".to_owned(),
            term_js.clone(),
        );
        payloads.insert(
            "/apps/com.noosalt.other/assets/main.js".to_owned(),
            other_js.clone(),
        );
        payloads.insert(
            "/apps/com.noosalt.bad/assets/main.js".to_owned(),
            tampered_js.clone(),
        );

        let fetcher = Arc::new(SpyFetcher {
            calls: AtomicUsize::new(0),
            fetched_paths: StdMutex::new(Vec::new()),
            payloads,
            gate: Some(Arc::clone(&gate)),
        });
        let backend = Arc::new(
            LazySysBackend::from_index(&index, &embedded, Arc::clone(&fetcher) as _).unwrap(),
        );

        // stat, readdir, and reading embedded manifest perform zero fetches.
        assert_eq!(
            backend
                .stat(&VfsPath::parse("/apps/com.noosalt.terminal/assets/main.js").unwrap())
                .await
                .unwrap()
                .size,
            term_js.len() as u64
        );
        assert!(
            backend
                .readdir(&VfsPath::parse("/apps").unwrap())
                .await
                .unwrap()
                .iter()
                .any(|e| e.name == "com.noosalt.terminal")
        );
        assert_eq!(
            backend
                .read(&VfsPath::parse("/apps/com.noosalt.demo/manifest.json").unwrap())
                .await
                .unwrap(),
            EMBEDDED_MANIFEST
        );
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);

        // Two concurrent reads for the same non-embedded file deduplicate to 1 fetch.
        let gate_guard = gate.lock().await;
        let b1 = Arc::clone(&backend);
        let b2 = Arc::clone(&backend);
        let p_term = VfsPath::parse("/apps/com.noosalt.terminal/assets/main.js").unwrap();
        let p_term2 = p_term.clone();
        let h1 = tokio::spawn(async move { b1.read(&p_term).await });
        let h2 = tokio::spawn(async move { b2.read(&p_term2).await });
        tokio::task::yield_now().await;
        drop(gate_guard);
        assert_eq!(h1.await.unwrap().unwrap(), term_js);
        assert_eq!(h2.await.unwrap().unwrap(), term_js);
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);

        // Cached second read performs zero extra fetches, and never touched other apps.
        assert_eq!(
            backend
                .read(&VfsPath::parse("/apps/com.noosalt.terminal/assets/main.js").unwrap())
                .await
                .unwrap(),
            term_js
        );
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        assert!(
            !fetcher
                .fetched_paths
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("other"))
        );

        // Concurrent failing/tampered reads share one attempt; a subsequent sequential read retries.
        let bad_path = VfsPath::parse("/apps/com.noosalt.bad/assets/main.js").unwrap();
        let gate_guard = gate.lock().await;
        let b1 = Arc::clone(&backend);
        let b2 = Arc::clone(&backend);
        let p_bad1 = bad_path.clone();
        let p_bad2 = bad_path.clone();
        let f1 = tokio::spawn(async move { b1.read(&p_bad1).await });
        let f2 = tokio::spawn(async move { b2.read(&p_bad2).await });
        tokio::task::yield_now().await;
        drop(gate_guard);
        assert!(f1.await.unwrap().is_err());
        assert!(f2.await.unwrap().is_err());
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);

        assert!(backend.read(&bad_path).await.is_err());
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 3);
    }
}
