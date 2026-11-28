//! Encrypted device-local VFS backend (`/local` and `/var`) stored via L3 `FabricFacade`
//! local AEAD-sealed KV (`NS_SEALED_LOCAL_KV`). Strictly isolated from `runtime_services`.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use peer_fabric::{AccessDomainId, FabricFacade, SpaceId, UserId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use space_vfs::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsReadChunk, VfsStat,
};
use tokio::sync::Mutex;

use crate::vfs::{VersionedJson, map_fabric_err};

/// Closed node metadata for local VFS entries: makes non-zero directory sizes and
/// unsupported `AppendLog` entries unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum LocalEntryMeta {
    Directory,
    File { size: u64 },
}

impl LocalEntryMeta {
    const fn kind(self) -> VfsNodeKind {
        match self {
            Self::Directory => VfsNodeKind::Directory,
            Self::File { .. } => VfsNodeKind::File,
        }
    }

    const fn size(self) -> u64 {
        match self {
            Self::Directory => 0,
            Self::File { size } => size,
        }
    }

    const fn is_dir(self) -> bool {
        matches!(self, Self::Directory)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct LocalIndexDoc {
    entries: BTreeMap<VfsPath, LocalEntryMeta>,
}

/// Typed storage partition key preventing cross-partition `:` delimiter collisions
/// and isolating unit `/var` strictly by `(Actor, ContextDomain, PackageRef, UnitId)`.
#[derive(Clone, Debug, Eq, PartialEq)]
enum LocalFsPartition {
    UserLocal,
    UnitVar {
        actor: UserId,
        context_domain: AccessDomainId,
        source_domain: Option<AccessDomainId>,
        package_id: String,
        unit_id: String,
    },
    PackageSharedVar {
        actor: UserId,
        context_domain: AccessDomainId,
        source_domain: Option<AccessDomainId>,
        package_id: String,
    },
    Custom(String),
}

impl LocalFsPartition {
    fn key_prefix(&self) -> String {
        match self {
            Self::UserLocal => "spacekernel-localfs-v1".to_owned(),
            Self::UnitVar {
                actor,
                context_domain,
                source_domain: Some(src),
                package_id,
                unit_id,
            } => format!(
                "spacekernel-var-v1:{}:{}:origin:{}:{package_id}:{unit_id}",
                hex::encode(actor.as_bytes()),
                hex::encode(context_domain.as_bytes()),
                hex::encode(src.as_bytes()),
            ),
            Self::UnitVar {
                actor,
                context_domain,
                source_domain: None,
                package_id,
                unit_id,
            } => format!(
                "spacekernel-var-v1:{}:{}:builtin:{package_id}:{unit_id}",
                hex::encode(actor.as_bytes()),
                hex::encode(context_domain.as_bytes()),
            ),
            Self::PackageSharedVar {
                actor,
                context_domain,
                source_domain: Some(src),
                package_id,
            } => format!(
                "spacekernel-shared-var-v1:{}:{}:origin:{}:{package_id}",
                hex::encode(actor.as_bytes()),
                hex::encode(context_domain.as_bytes()),
                hex::encode(src.as_bytes()),
            ),
            Self::PackageSharedVar {
                actor,
                context_domain,
                source_domain: None,
                package_id,
            } => format!(
                "spacekernel-shared-var-v1:{}:{}:builtin:{package_id}",
                hex::encode(actor.as_bytes()),
                hex::encode(context_domain.as_bytes()),
            ),
            Self::Custom(prefix) => prefix.clone(),
        }
    }
}

/// Encrypted device-local VFS backend backing `/local` (package registry, local bindings)
/// and per-`(Actor, ContextDomain, PackageRef, UnitId)` `/var` partitions across Native and Web.
pub struct LocalFsBackend {
    fabric: Arc<dyn FabricFacade>,
    key_prefix: String,
    write_guard: Mutex<()>,
}

impl LocalFsBackend {
    fn from_partition(fabric: Arc<dyn FabricFacade>, partition: LocalFsPartition) -> Self {
        Self {
            fabric,
            key_prefix: partition.key_prefix(),
            write_guard: Mutex::new(()),
        }
    }

    pub fn new(fabric: Arc<dyn FabricFacade>, key_prefix: impl Into<String>) -> Self {
        Self::from_partition(fabric, LocalFsPartition::Custom(key_prefix.into()))
    }

    pub fn for_user_local(fabric: Arc<dyn FabricFacade>) -> Self {
        Self::from_partition(fabric, LocalFsPartition::UserLocal)
    }

    pub fn for_unit_var(
        fabric: Arc<dyn FabricFacade>,
        actor: UserId,
        context_domain: AccessDomainId,
        source_domain: Option<AccessDomainId>,
        package_id: impl AsRef<str>,
        unit_id: impl AsRef<str>,
    ) -> Self {
        Self::from_partition(
            fabric,
            LocalFsPartition::UnitVar {
                actor,
                context_domain,
                source_domain,
                package_id: package_id.as_ref().to_owned(),
                unit_id: unit_id.as_ref().to_owned(),
            },
        )
    }

    pub fn for_package_shared_var(
        fabric: Arc<dyn FabricFacade>,
        actor: UserId,
        context_domain: AccessDomainId,
        source_domain: Option<AccessDomainId>,
        package_id: impl AsRef<str>,
    ) -> Self {
        Self::from_partition(
            fabric,
            LocalFsPartition::PackageSharedVar {
                actor,
                context_domain,
                source_domain,
                package_id: package_id.as_ref().to_owned(),
            },
        )
    }

    pub fn for_app_var_scoped(
        fabric: Arc<dyn FabricFacade>,
        actor: UserId,
        space: SpaceId,
        source_space: Option<SpaceId>,
        app_id: impl AsRef<str>,
        unit_id: impl AsRef<str>,
    ) -> Self {
        Self::for_unit_var(
            fabric,
            actor,
            space.default_domain(),
            source_space.map(SpaceId::default_domain),
            app_id,
            unit_id,
        )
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
            .map_err(map_fabric_err)?;
        let Some(bytes) = raw else {
            return Ok(LocalIndexDoc::default());
        };
        let doc: LocalIndexDoc = VersionedJson::decode_v1(&bytes, "corrupt local fs index")?;
        if doc.entries.contains_key(&VfsPath::root()) {
            return Err(VfsError::Backend(
                "corrupt local fs index contains root entry".into(),
            ));
        }
        Ok(doc)
    }

    async fn save_index(&self, doc: &LocalIndexDoc) -> Result<(), VfsError> {
        let bytes = VersionedJson::encode_v1(doc)?;
        let key = self.index_record_key();
        self.fabric
            .local_kv_put(&key, &bytes)
            .await
            .map_err(map_fabric_err)
    }

    /// Reads a version-gated JSON document from this local VFS, returning `T::default()` if absent
    /// and propagating [`VfsError::VersionTooNew`] when written by a newer runtime.
    pub async fn read_versioned_json<T: DeserializeOwned + Default>(
        &self,
        path: &VfsPath,
        context: &str,
    ) -> Result<T, VfsError> {
        match self.read(path).await {
            Ok(bytes) => VersionedJson::decode_v1(&bytes, context),
            Err(VfsError::NotFound) => Ok(T::default()),
            Err(err) => Err(err),
        }
    }

    /// Encodes and writes a version-gated JSON document (`schema_version = 1`), creating parent
    /// directories as needed.
    pub async fn write_versioned_json<T: Serialize>(
        &self,
        path: &VfsPath,
        doc: &T,
    ) -> Result<(), VfsError> {
        if let Some(parent) = path.parent() {
            self.ensure_dir_all(&parent).await?;
        }
        let bytes = VersionedJson::encode_v1(doc)?;
        self.write(path, &bytes).await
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
            match index.entries.get(&cur) {
                Some(meta) if meta.is_dir() => {}
                Some(_) => return Err(VfsError::NotADirectory),
                None => {
                    index.entries.insert(cur.clone(), LocalEntryMeta::Directory);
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
        let prefix_str = path.as_str();
        let mut keys_to_remove: Vec<(VfsPath, LocalEntryMeta)> = Vec::new();
        for (kp, &meta) in index
            .entries
            .range((Bound::Included(path.clone()), Bound::Unbounded))
        {
            let s = kp.as_str();
            if !s.starts_with(prefix_str) {
                break;
            }
            if let Some(&next_b) = s.as_bytes().get(prefix_str.len())
                && next_b > b'/'
            {
                break;
            }
            if kp.strip_prefix(path).is_some() {
                keys_to_remove.push((kp.clone(), meta));
            }
        }
        if keys_to_remove.is_empty() {
            return Ok(());
        }
        for (entry_path, meta) in keys_to_remove {
            if !meta.is_dir() {
                let key = self.entry_record_key(&entry_path);
                self.fabric
                    .local_kv_delete(&key)
                    .await
                    .map_err(map_fabric_err)?;
            }
            index.entries.remove(&entry_path);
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
            let meta = index.entries.get(path).copied().ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: meta.kind(),
                size: meta.size(),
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
                let meta = index.entries.get(path).copied().ok_or(VfsError::NotFound)?;
                if !meta.is_dir() {
                    return Err(VfsError::NotADirectory);
                }
            }
            let mut out = Vec::new();
            let prefix_str = path.as_str();
            let iter = if path.is_root() {
                index.entries.range(..)
            } else {
                index
                    .entries
                    .range((Bound::Excluded(path.clone()), Bound::Unbounded))
            };
            for (child_path, &meta) in iter {
                if !path.is_root() {
                    let s = child_path.as_str();
                    if !s.starts_with(prefix_str) {
                        break;
                    }
                    if let Some(&next_b) = s.as_bytes().get(prefix_str.len())
                        && next_b > b'/'
                    {
                        break;
                    }
                }
                if let Some(rel) = child_path.strip_prefix(path)
                    && !rel.is_root()
                    && rel.segments().count() == 1
                    && let Some(name) = rel.file_segment()
                {
                    out.push(VfsDirEntry {
                        name,
                        kind: meta.kind(),
                        size: meta.size(),
                        readonly: false,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    });
                }
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            let index = self.load_index().await?;
            let meta = index.entries.get(path).copied().ok_or(VfsError::NotFound)?;
            if meta.is_dir() {
                return Err(VfsError::IsADirectory);
            }
            let key = self.entry_record_key(path);
            let raw = self
                .fabric
                .local_kv_get(&key)
                .await
                .map_err(map_fabric_err)?;
            raw.ok_or(VfsError::NotFound)
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            let bytes = self.read(path).await?;
            let total_size = bytes.len() as u64;
            let start = usize::try_from(offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = if len == 0 {
                bytes.len()
            } else {
                start
                    .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                    .min(bytes.len())
            };
            VfsReadChunk::new(bytes[start..end].to_vec(), total_size, end >= bytes.len())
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
                match index.entries.get(&parent) {
                    Some(meta) if meta.is_dir() => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            let next_meta = LocalEntryMeta::File {
                size: data.len() as u64,
            };
            let prev_meta = index.entries.get(path).copied();
            if let Some(existing) = prev_meta
                && existing.is_dir()
            {
                return Err(VfsError::IsADirectory);
            }
            let key = self.entry_record_key(path);
            self.fabric
                .local_kv_put(&key, data)
                .await
                .map_err(map_fabric_err)?;
            if prev_meta == Some(next_meta) {
                return Ok(());
            }
            index.entries.insert(path.clone(), next_meta);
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
                match index.entries.get(&parent) {
                    Some(meta) if meta.is_dir() => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if index.entries.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            index
                .entries
                .insert(path.clone(), LocalEntryMeta::Directory);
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
            let meta = index.entries.get(path).copied().ok_or(VfsError::NotFound)?;
            if meta.is_dir() {
                let has_child = index
                    .entries
                    .keys()
                    .any(|kp| kp != path && kp.strip_prefix(path).is_some());
                if has_child {
                    return Err(VfsError::InvalidInput("directory not empty".into()));
                }
            } else {
                let key = self.entry_record_key(path);
                self.fabric
                    .local_kv_delete(&key)
                    .await
                    .map_err(map_fabric_err)?;
            }
            index.entries.remove(path);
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
                match index.entries.get(&parent) {
                    Some(meta) if meta.is_dir() => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if !index.entries.contains_key(from) {
                return Err(VfsError::NotFound);
            }
            let moving: Vec<(VfsPath, VfsPath, LocalEntryMeta)> = index
                .entries
                .iter()
                .filter_map(|(old_p, &meta)| {
                    let rel = old_p.strip_prefix(from)?;
                    let new_p = to.join_path(&rel);
                    Some((old_p.clone(), new_p, meta))
                })
                .collect();
            for (old_p, new_p, meta) in &moving {
                if !meta.is_dir() {
                    let old_key = self.entry_record_key(old_p);
                    if let Some(bytes) = self
                        .fabric
                        .local_kv_get(&old_key)
                        .await
                        .map_err(map_fabric_err)?
                    {
                        let new_key = self.entry_record_key(new_p);
                        self.fabric
                            .local_kv_put(&new_key, &bytes)
                            .await
                            .map_err(map_fabric_err)?;
                    }
                    self.fabric
                        .local_kv_delete(&old_key)
                        .await
                        .map_err(map_fabric_err)?;
                }
                index.entries.remove(old_p);
            }
            for (_, new_p, meta) in moving {
                index.entries.insert(new_p, meta);
            }
            self.save_index(&index).await
        })
    }
}
