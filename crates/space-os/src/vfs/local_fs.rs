//! Encrypted device-local VFS backend (`/local` and `/var`) stored via L3 `FabricFacade`
//! local AEAD-sealed KV (`KvNamespace::Fabric(8)`). Strictly isolated from `runtime_services`.

use std::collections::BTreeMap;
use std::sync::Arc;

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct LocalEntryMeta {
    kind: VfsNodeKind,
    size: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct LocalIndexDoc {
    schema_version: u64,
    entries: BTreeMap<String, LocalEntryMeta>,
}

/// Encrypted device-local VFS backend backing `/local` (package registry, local bindings)
/// and per-`(SpaceId, AppId)` `/var` partitions across both Native (SQLite) and Web (IndexedDB).
pub struct LocalFsBackend {
    fabric: Arc<dyn FabricFacade>,
    key_prefix: String,
    write_guard: Mutex<()>,
}

impl LocalFsBackend {
    pub fn new(fabric: Arc<dyn FabricFacade>, key_prefix: impl Into<String>) -> Self {
        Self {
            fabric,
            key_prefix: key_prefix.into(),
            write_guard: Mutex::new(()),
        }
    }

    pub fn for_user_local(fabric: Arc<dyn FabricFacade>) -> Self {
        Self::new(fabric, "noosalt-localfs-v1")
    }

    pub fn for_app_local(fabric: Arc<dyn FabricFacade>, app_id: impl AsRef<str>) -> Self {
        Self::new(fabric, format!("noosalt-app-local-v1:{}", app_id.as_ref()))
    }

    pub fn for_app_var(
        fabric: Arc<dyn FabricFacade>,
        space: SpaceId,
        app_id: impl AsRef<str>,
    ) -> Self {
        Self::for_app_var_scoped(fabric, space, None, app_id)
    }

    pub fn for_app_var_scoped(
        fabric: Arc<dyn FabricFacade>,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: impl AsRef<str>,
    ) -> Self {
        let key_prefix = match source_space_hex {
            Some(src) => format!(
                "noosalt-var-v1:{}:{src}:{}",
                hex::encode(space.as_bytes()),
                app_id.as_ref()
            ),
            None => format!(
                "noosalt-var-v1:{}:{}",
                hex::encode(space.as_bytes()),
                app_id.as_ref()
            ),
        };
        Self::new(fabric, key_prefix)
    }

    fn index_record_key(&self) -> Vec<u8> {
        format!("{}:index", self.key_prefix).into_bytes()
    }

    fn entry_record_key(&self, path: &VfsPath) -> Vec<u8> {
        format!("{}:entry:{}", self.key_prefix, path.as_str()).into_bytes()
    }

    async fn load_index(&self) -> Result<LocalIndexDoc, VfsError> {
        let key = self.index_record_key();
        let raw = self
            .fabric
            .local_kv_get(&key)
            .await
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        let Some(bytes) = raw else {
            return Ok(LocalIndexDoc {
                schema_version: 1,
                entries: BTreeMap::new(),
            });
        };
        serde_json::from_slice(&bytes).map_err(|e| VfsError::Backend(e.to_string()))
    }

    async fn save_index(&self, doc: &LocalIndexDoc) -> Result<(), VfsError> {
        let bytes = serde_json::to_vec(doc).map_err(|e| VfsError::Backend(e.to_string()))?;
        let key = self.index_record_key();
        self.fabric
            .local_kv_put(&key, &bytes)
            .await
            .map_err(|e| VfsError::Backend(e.to_string()))
    }

    /// Create `dir` and any missing parent directories atomically under `write_guard`.
    pub async fn ensure_dir_all(&self, dir: &VfsPath) -> Result<(), VfsError> {
        if dir.is_root() {
            return Ok(());
        }
        let _guard = self.write_guard.lock().await;
        let mut index = self.load_index().await?;
        let mut cur = VfsPath::root();
        let mut changed = false;
        for seg in dir.segments() {
            cur = cur.join_segment(seg)?;
            match index.entries.get(cur.as_str()) {
                Some(meta) if meta.kind == VfsNodeKind::Directory => {}
                Some(_) => return Err(VfsError::NotADirectory),
                None => {
                    index.entries.insert(
                        cur.as_str().to_owned(),
                        LocalEntryMeta {
                            kind: VfsNodeKind::Directory,
                            size: 0,
                        },
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.save_index(&index).await?;
        }
        Ok(())
    }

    /// Recursively delete `path` (file or directory subtree). Succeeds if `path` does not exist.
    pub async fn remove_tree(&self, path: &VfsPath) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::PermissionDenied);
        }
        let _guard = self.write_guard.lock().await;
        let mut index = self.load_index().await?;
        let keys_to_remove: Vec<(String, VfsNodeKind)> = index
            .entries
            .iter()
            .filter_map(|(k, meta)| {
                let kp = VfsPath::parse(k).ok()?;
                if kp.strip_prefix(path).is_some() {
                    Some((k.clone(), meta.kind))
                } else {
                    None
                }
            })
            .collect();
        if keys_to_remove.is_empty() {
            return Ok(());
        }
        for (raw_key, kind) in keys_to_remove {
            if kind != VfsNodeKind::Directory
                && let Ok(entry_path) = VfsPath::parse(&raw_key)
            {
                let key = self.entry_record_key(&entry_path);
                self.fabric
                    .local_kv_delete(&key)
                    .await
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
            }
            index.entries.remove(&raw_key);
        }
        self.save_index(&index).await
    }
}

impl VfsBackend for LocalFsBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Ok(VfsStat {
                    path: VfsPath::root(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
            let index = self.load_index().await?;
            let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: meta.kind,
                size: meta.size,
                readonly: false,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let index = self.load_index().await?;
            if !path.is_root() {
                let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
                if meta.kind != VfsNodeKind::Directory {
                    return Err(VfsError::NotADirectory);
                }
            }
            let mut out = Vec::new();
            for (raw_child, meta) in &index.entries {
                if let Ok(child_path) = VfsPath::parse(raw_child)
                    && let Some(rel) = child_path.strip_prefix(path)
                    && !rel.is_root()
                    && rel.segments().count() == 1
                    && let Some(name) = rel.segments().next()
                {
                    out.push(VfsDirEntry {
                        name: name.to_owned(),
                        kind: meta.kind,
                        size: meta.size,
                        readonly: false,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    });
                }
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            let index = self.load_index().await?;
            let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
            if meta.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            let key = self.entry_record_key(path);
            let raw = self
                .fabric
                .local_kv_get(&key)
                .await
                .map_err(|e| VfsError::Backend(e.to_string()))?;
            raw.ok_or(VfsError::NotFound)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            let _guard = self.write_guard.lock().await;
            let mut index = self.load_index().await?;
            if let Some(parent) = path.parent()
                && !parent.is_root()
            {
                match index.entries.get(parent.as_str()) {
                    Some(meta) if meta.kind == VfsNodeKind::Directory => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if let Some(existing) = index.entries.get(path.as_str())
                && existing.kind == VfsNodeKind::Directory
            {
                return Err(VfsError::IsADirectory);
            }
            let key = self.entry_record_key(path);
            self.fabric
                .local_kv_put(&key, data)
                .await
                .map_err(|e| VfsError::Backend(e.to_string()))?;
            index.entries.insert(
                path.as_str().to_owned(),
                LocalEntryMeta {
                    kind: VfsNodeKind::File,
                    size: data.len() as u64,
                },
            );
            self.save_index(&index).await
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::AlreadyExists);
            }
            let _guard = self.write_guard.lock().await;
            let mut index = self.load_index().await?;
            if let Some(parent) = path.parent()
                && !parent.is_root()
            {
                match index.entries.get(parent.as_str()) {
                    Some(meta) if meta.kind == VfsNodeKind::Directory => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if index.entries.contains_key(path.as_str()) {
                return Err(VfsError::AlreadyExists);
            }
            index.entries.insert(
                path.as_str().to_owned(),
                LocalEntryMeta {
                    kind: VfsNodeKind::Directory,
                    size: 0,
                },
            );
            self.save_index(&index).await
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            let _guard = self.write_guard.lock().await;
            let mut index = self.load_index().await?;
            let meta = index
                .entries
                .get(path.as_str())
                .cloned()
                .ok_or(VfsError::NotFound)?;
            if meta.kind == VfsNodeKind::Directory {
                let has_child = index.entries.keys().any(|k| {
                    k != path.as_str()
                        && VfsPath::parse(k)
                            .ok()
                            .is_some_and(|kp| kp.strip_prefix(path).is_some())
                });
                if has_child {
                    return Err(VfsError::InvalidInput("directory not empty".into()));
                }
            } else {
                let key = self.entry_record_key(path);
                self.fabric
                    .local_kv_delete(&key)
                    .await
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
            }
            index.entries.remove(path.as_str());
            self.save_index(&index).await
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if from.is_root() || to.is_root() {
                return Err(VfsError::InvalidPath);
            }
            if from == to {
                return Ok(());
            }
            if to.strip_prefix(from).is_some() {
                return Err(VfsError::InvalidPath);
            }
            let _guard = self.write_guard.lock().await;
            let mut index = self.load_index().await?;
            if let Some(parent) = to.parent()
                && !parent.is_root()
            {
                match index.entries.get(parent.as_str()) {
                    Some(meta) if meta.kind == VfsNodeKind::Directory => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if !index.entries.contains_key(from.as_str()) {
                return Err(VfsError::NotFound);
            }
            let moving: Vec<(VfsPath, VfsPath, LocalEntryMeta)> = index
                .entries
                .iter()
                .filter_map(|(k, meta)| {
                    let old_p = VfsPath::parse(k).ok()?;
                    let rel = old_p.strip_prefix(from)?;
                    let new_p = if rel.is_root() {
                        to.clone()
                    } else {
                        to.join(rel.as_str().trim_start_matches('/')).ok()?
                    };
                    Some((old_p, new_p, meta.clone()))
                })
                .collect();
            for (old_p, new_p, meta) in &moving {
                if meta.kind != VfsNodeKind::Directory {
                    let old_key = self.entry_record_key(old_p);
                    if let Some(bytes) = self
                        .fabric
                        .local_kv_get(&old_key)
                        .await
                        .map_err(|e| VfsError::Backend(e.to_string()))?
                    {
                        let new_key = self.entry_record_key(new_p);
                        self.fabric
                            .local_kv_put(&new_key, &bytes)
                            .await
                            .map_err(|e| VfsError::Backend(e.to_string()))?;
                    }
                    self.fabric
                        .local_kv_delete(&old_key)
                        .await
                        .map_err(|e| VfsError::Backend(e.to_string()))?;
                }
                index.entries.remove(old_p.as_str());
            }
            for (_, new_p, meta) in moving {
                index.entries.insert(new_p.as_str().to_owned(), meta);
            }
            self.save_index(&index).await
        })
    }
}
