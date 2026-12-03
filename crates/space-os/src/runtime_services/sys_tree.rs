use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use space_fs::{
    FsBackend, FsDirEntry, FsError, FsNodeKind, FsPath, FsStat, ScopedFuture, StaticTreeBackend,
};
use tokio::sync::watch;

use super::manifest::compute_app_tree_hash;

static BUILTIN_TREE_HASH_CACHE: std::sync::OnceLock<StdMutex<BTreeMap<(u64, String), String>>> =
    std::sync::OnceLock::new();
static NEXT_SYS_TREE_ID: AtomicU64 = AtomicU64::new(1);

/// Lightweight asset metadata entry for lazy-loaded `/sys` trees (injected by `node-bootstrap`).
#[derive(Clone, Copy, Debug)]
pub struct SysAssetMeta {
    pub path: &'static str,
    pub size: u64,
    pub blake3: [u8; 32],
}

/// Scoped future returned by [`SysAssetFetcher`] (`+ Send` on native, single-threaded on wasm32).
pub type SysAssetFuture<'a> = ScopedFuture<'a, Result<Vec<u8>, String>>;

/// Async byte fetcher for external static system assets (`/sys-apps/...`).
pub trait SysAssetFetcher: Send + Sync {
    fn fetch<'a>(&'a self, rel_path: &'a str, blake3_hex_prefix: &'a str) -> SysAssetFuture<'a>;
}

/// System application bundle handle pairing a `FsBackend` (`/apps`, `/sdk`)
/// with optional build-time precomputed BLAKE3 tree hashes.
pub struct SysTree {
    instance_id: u64,
    backend: Arc<dyn FsBackend>,
    precomputed_tree_hashes: BTreeMap<String, String>,
}

impl SysTree {
    pub fn new(
        backend: Arc<dyn FsBackend>,
        precomputed_tree_hashes: BTreeMap<String, String>,
    ) -> Self {
        Self {
            instance_id: NEXT_SYS_TREE_ID.fetch_add(1, Ordering::Relaxed),
            backend,
            precomputed_tree_hashes,
        }
    }

    pub fn from_static(static_tree: Arc<StaticTreeBackend>) -> Self {
        Self::new(static_tree, BTreeMap::new())
    }

    pub fn from_embedded(
        assets: &'static [(&'static str, &'static [u8])],
        precomputed: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Result<Self, FsError> {
        let backend = Arc::new(StaticTreeBackend::from_assets(assets)?);
        let pre = precomputed
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ok(Self::new(backend, pre))
    }

    pub fn from_lazy(
        index: impl IntoIterator<Item = (&'static str, u64, [u8; 32])>,
        embedded: &'static [(&'static str, &'static [u8])],
        fetcher: Arc<dyn SysAssetFetcher>,
        precomputed: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Result<Self, FsError> {
        let metas: Vec<SysAssetMeta> = index
            .into_iter()
            .map(|(path, size, blake3)| SysAssetMeta { path, size, blake3 })
            .collect();
        let backend = Arc::new(LazySysBackend::from_index(&metas, embedded, fetcher)?);
        let pre = precomputed
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ok(Self::new(backend, pre))
    }

    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    pub fn backend(&self) -> &Arc<dyn FsBackend> {
        &self.backend
    }

    pub async fn tree_hash_hex(&self, app_id: &str, app_root: &FsPath) -> Result<String, FsError> {
        if let Some(pre) = self.precomputed_tree_hashes.get(app_id) {
            return Ok(pre.clone());
        }
        let key = (self.instance_id, app_id.to_owned());
        let cache = BUILTIN_TREE_HASH_CACHE.get_or_init(|| StdMutex::new(BTreeMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(cached) = guard.get(&key)
        {
            return Ok(cached.clone());
        }
        let hash_hex = hex::encode(compute_app_tree_hash(&*self.backend, app_root).await?);
        if let Ok(mut guard) = cache.lock() {
            guard.insert(key, hash_hex.clone());
        }
        Ok(hash_hex)
    }
}

#[derive(Clone, Copy)]
struct LazyAssetMeta {
    size: u64,
    blake3: [u8; 32],
    embedded: Option<&'static [u8]>,
}

/// Unified directory/file tree node making dual dir+file collisions at one `FsPath` unrepresentable.
#[derive(Clone, Copy)]
enum LazyNode {
    Directory,
    File(LazyAssetMeta),
}

#[derive(Clone)]
enum InFlightState {
    Pending,
    Ready(Result<Arc<[u8]>, String>),
}

/// Read-only `/sys` backend that answers `stat` / `readdir` synchronously from the
/// compiled-in `SysAssetMeta` index and lazily fetches & BLAKE3-verifies
/// non-embedded asset payloads on demand.
pub struct LazySysBackend {
    nodes: BTreeMap<FsPath, LazyNode>,
    cache: StdMutex<BTreeMap<FsPath, Arc<[u8]>>>,
    in_flight: StdMutex<BTreeMap<FsPath, (u64, watch::Receiver<InFlightState>)>>,
    next_inflight_id: AtomicU64,
    fetcher: Arc<dyn SysAssetFetcher>,
}

struct InFlightGuard<'a> {
    in_flight: &'a StdMutex<BTreeMap<FsPath, (u64, watch::Receiver<InFlightState>)>>,
    path: &'a FsPath,
    token: u64,
    tx: watch::Sender<InFlightState>,
}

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

fn blake3_hex_prefix(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in &digest[..8] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

impl LazySysBackend {
    pub fn from_index(
        index: &[SysAssetMeta],
        embedded: &[(&str, &'static [u8])],
        fetcher: Arc<dyn SysAssetFetcher>,
    ) -> Result<Self, FsError> {
        let mut embedded_map: BTreeMap<FsPath, &'static [u8]> = BTreeMap::new();
        for (raw_path, bytes) in embedded {
            embedded_map.insert(FsPath::parse(raw_path)?, *bytes);
        }

        let mut nodes: BTreeMap<FsPath, LazyNode> = BTreeMap::new();
        nodes.insert(FsPath::root(), LazyNode::Directory);

        for item in index {
            let path = FsPath::parse(item.path)?;
            if path.is_root() {
                return Err(FsError::InvalidPath);
            }
            let mut cur = path.parent();
            while let Some(dir) = cur {
                if let Some(LazyNode::File(_)) = nodes.get(&dir) {
                    return Err(FsError::InvalidPath);
                }
                nodes.entry(dir.clone()).or_insert(LazyNode::Directory);
                cur = dir.parent();
            }
            if matches!(nodes.get(&path), Some(LazyNode::Directory)) {
                return Err(FsError::InvalidPath);
            }
            nodes.insert(
                path.clone(),
                LazyNode::File(LazyAssetMeta {
                    size: item.size,
                    blake3: item.blake3,
                    embedded: embedded_map.get(&path).copied(),
                }),
            );
        }

        Ok(Self {
            nodes,
            cache: StdMutex::new(BTreeMap::new()),
            in_flight: StdMutex::new(BTreeMap::new()),
            next_inflight_id: AtomicU64::new(1),
            fetcher,
        })
    }

    fn stat_sync(&self, path: &FsPath) -> Result<FsStat, FsError> {
        match self.nodes.get(path).copied().ok_or(FsError::NotFound)? {
            LazyNode::Directory => Ok(FsStat {
                path: path.clone(),
                kind: FsNodeKind::Directory,
                size: 0,
                readonly: true,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            }),
            LazyNode::File(meta) => Ok(FsStat {
                path: path.clone(),
                kind: FsNodeKind::File,
                size: meta.size,
                readonly: true,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            }),
        }
    }

    fn readdir_sync(&self, path: &FsPath) -> Result<Vec<FsDirEntry>, FsError> {
        match self.nodes.get(path).copied().ok_or(FsError::NotFound)? {
            LazyNode::File(_) => return Err(FsError::NotADirectory),
            LazyNode::Directory => {}
        }
        let mut entries = Vec::new();
        for (node_path, &node) in &self.nodes {
            if let Some(rel) = node_path.strip_prefix(path)
                && !rel.is_root()
                && rel.segments().count() == 1
                && let Some(name) = rel.file_segment()
            {
                let (kind, size) = match node {
                    LazyNode::Directory => (FsNodeKind::Directory, 0),
                    LazyNode::File(meta) => (FsNodeKind::File, meta.size),
                };
                entries.push(FsDirEntry {
                    name,
                    kind,
                    size,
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

    async fn read_lazy(&self, path: &FsPath) -> Result<Vec<u8>, FsError> {
        let meta = match self.nodes.get(path).copied().ok_or(FsError::NotFound)? {
            LazyNode::Directory => return Err(FsError::IsADirectory),
            LazyNode::File(meta) => meta,
        };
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
                Wait(watch::Receiver<InFlightState>),
                Fetch(u64, watch::Sender<InFlightState>),
            }

            let action = {
                let mut map = self
                    .in_flight
                    .lock()
                    .map_err(|_| FsError::Backend("sys asset inflight lock poisoned".into()))?;
                if let Some((_, rx)) = map.get(path) {
                    WaitOrFetch::Wait(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(InFlightState::Pending);
                    let token = self.next_inflight_id.fetch_add(1, Ordering::Relaxed);
                    map.insert(path.clone(), (token, rx));
                    WaitOrFetch::Fetch(token, tx)
                }
            };

            match action {
                WaitOrFetch::Wait(mut rx) => loop {
                    if let InFlightState::Ready(outcome) = rx.borrow_and_update().clone() {
                        return match outcome {
                            Ok(bytes) => Ok(bytes.as_ref().to_vec()),
                            Err(msg) => Err(FsError::Backend(msg)),
                        };
                    }
                    if rx.changed().await.is_err() {
                        if let InFlightState::Ready(outcome) = rx.borrow().clone() {
                            return match outcome {
                                Ok(bytes) => Ok(bytes.as_ref().to_vec()),
                                Err(msg) => Err(FsError::Backend(msg)),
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
                    let outcome: Result<Vec<u8>, FsError> = async {
                        let prefix = blake3_hex_prefix(&meta.blake3);
                        let bytes = self
                            .fetcher
                            .fetch(path.as_str(), &prefix)
                            .await
                            .map_err(FsError::Backend)?;
                        let actual_len = u64::try_from(bytes.len()).map_err(|_| {
                            FsError::Backend("fetched sys asset exceeds size limit".into())
                        })?;
                        if actual_len != meta.size
                            || *blake3::hash(&bytes).as_bytes() != meta.blake3
                        {
                            return Err(FsError::Backend(format!(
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
                            let _ = guard.tx.send_replace(InFlightState::Ready(Ok(arc)));
                            return Ok(bytes);
                        }
                        Err(err) => {
                            let _ = guard
                                .tx
                                .send_replace(InFlightState::Ready(Err(err.to_string())));
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

impl FsBackend for LazySysBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move { self.stat_sync(path) })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move { self.readdir_sync(path) })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move { self.read_lazy(path).await })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<space_fs::FsReadChunk, FsError>> {
        Box::pin(async move {
            let bytes = self.read_lazy(path).await?;
            let total = bytes.len() as u64;
            let (start, end, eof) = space_fs::clamp_byte_range(total, offset, len);
            let start_idx = usize::try_from(start).unwrap_or(bytes.len());
            let end_idx = usize::try_from(end).unwrap_or(bytes.len());
            space_fs::FsReadChunk::new(bytes[start_idx..end_idx].to_vec(), total, eof)
        })
    }

    fn write<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
}
