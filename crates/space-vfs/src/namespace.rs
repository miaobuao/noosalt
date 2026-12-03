use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::{
    ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion,
    VfsLogEvent, VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection, VfsLogReadPage, VfsNodeKind,
    VfsPath, VfsReadChunk, VfsSegment, VfsStat, VfsWritePolicy, VfsWriteStream,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HandleId(NonZeroU64);

impl HandleId {
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountInfo {
    pub mount_point: VfsPath,
    pub writable: bool,
    pub label: String,
}

#[derive(Clone)]
struct MountEntry {
    backend: Arc<dyn VfsBackend>,
    writable: bool,
    label: String,
    generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsHandleMeta {
    pub path: VfsPath,
    pub size: u64,
    pub version_hex: Option<String>,
    pub writable: bool,
}

#[derive(Clone)]
struct OpenHandle {
    path: VfsPath,
    mount_point: VfsPath,
    mount_generation: u64,
    writable: bool,
    pinned_version_hex: Option<String>,
    pinned_size: u64,
}

enum ResolvedTarget {
    Mounted {
        mount_point: VfsPath,
        rel_path: VfsPath,
        backend: Arc<dyn VfsBackend>,
        writable: bool,
    },
    SynthesizedAncestor,
}

/// Per-session Plan 9 capability namespace. Unmounted directories remain
/// invisible (`NotFound`), mounted subtrees synthesize read-only ancestors on
/// demand, and calling `invalidate()` terminates every further operation.
pub struct Namespace {
    invalidated: AtomicBool,
    mounts: RwLock<BTreeMap<VfsPath, MountEntry>>,
    handles: Mutex<BTreeMap<HandleId, OpenHandle>>,
    next_handle: AtomicU64,
    next_mount_generation: AtomicU64,
    mount_revocation_epoch: AtomicU64,
}

/// Pure handle-generation & mount-binding validator used by [`Namespace::verify_handle_mount`]
/// and verified symbolically for all `u64` mount generations.
pub const fn verify_mount_generation_state(
    invalidated: bool,
    same_mount_point: bool,
    current_generation: Option<u64>,
    expected_generation: u64,
    current_writable: bool,
    require_writable: bool,
) -> Result<(), VfsError> {
    if invalidated {
        return Err(VfsError::SessionInvalidated);
    }
    let Some(cur_gen) = current_generation else {
        return Err(VfsError::NotFound);
    };
    if !same_mount_point || cur_gen != expected_generation {
        return Err(VfsError::NotFound);
    }
    if require_writable && !current_writable {
        return Err(VfsError::ReadOnly);
    }
    Ok(())
}

impl Default for Namespace {
    fn default() -> Self {
        Self::new()
    }
}

impl Namespace {
    pub fn new() -> Self {
        Self {
            invalidated: AtomicBool::new(false),
            mounts: RwLock::new(BTreeMap::new()),
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            next_mount_generation: AtomicU64::new(1),
            mount_revocation_epoch: AtomicU64::new(1),
        }
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.mounts.write() {
            guard.clear();
        }
        self.mount_revocation_epoch.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut handles) = self.handles.lock() {
            handles.clear();
        }
    }

    pub fn is_invalidated(&self) -> bool {
        self.invalidated.load(Ordering::SeqCst)
    }

    /// Plan 9 `rfork(RFNAMEG)`: create an independent child namespace cloned from
    /// this namespace's current mount table, with a fresh handle table. Subsequent
    /// `bind`/`unbind` or `invalidate` calls on the child do not mutate the parent.
    pub fn fork(&self) -> Result<Self, VfsError> {
        self.ensure_valid()?;
        let mut next_gen = 1u64;
        let snapshot: BTreeMap<VfsPath, MountEntry> = self
            .mounts
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?
            .iter()
            .map(|(mp, entry)| {
                next_gen = next_gen.max(entry.generation.saturating_add(1));
                (mp.clone(), entry.clone())
            })
            .collect();
        Ok(Self {
            invalidated: AtomicBool::new(false),
            mounts: RwLock::new(snapshot),
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            next_mount_generation: AtomicU64::new(next_gen),
            mount_revocation_epoch: AtomicU64::new(1),
        })
    }

    /// Creates a strictly narrowed child namespace exposing ONLY subtrees rooted at
    /// `allowed_roots`. Mounts outside `allowed_roots` are omitted completely (`NotFound`),
    /// and an allowed root pointing strictly inside a parent mount is sliced through
    /// [`SubtreeBackend`] so sibling directories (such as private app configuration or
    /// credential files) cannot be enumerated or traversed.
    pub fn fork_scoped(&self, allowed_roots: &[VfsPath]) -> Result<Self, VfsError> {
        self.ensure_valid()?;
        let mounts = self
            .mounts
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        let mut scoped: BTreeMap<VfsPath, MountEntry> = BTreeMap::new();

        for root in allowed_roots {
            // 1. Include every existing mount sitting at or strictly beneath `root`.
            for (mp, entry) in mounts.iter() {
                if mp.strip_prefix(root).is_some() {
                    scoped.insert(mp.clone(), entry.clone());
                }
            }
            // 2. If `root` sits strictly inside an existing mount (longest-prefix match),
            //    expose only that sliced subtree at `root`.
            if !scoped.contains_key(root) {
                let mut best: Option<(&VfsPath, &MountEntry, VfsPath)> = None;
                for (mp, entry) in mounts.iter() {
                    if let Some(rel) = root.strip_prefix(mp)
                        && !rel.is_root()
                    {
                        let replace = best.as_ref().is_none_or(|(prev_mp, _, _)| {
                            mp.as_str().len() >= prev_mp.as_str().len()
                        });
                        if replace {
                            best = Some((mp, entry, rel));
                        }
                    }
                }
                if let Some((_, entry, rel)) = best {
                    let sliced: Arc<dyn VfsBackend> =
                        Arc::new(SubtreeBackend::new(Arc::clone(&entry.backend), rel));
                    let stored: Arc<dyn VfsBackend> = if entry.writable {
                        sliced
                    } else {
                        Arc::new(ReadOnlyBackend::new(sliced))
                    };
                    scoped.insert(
                        root.clone(),
                        MountEntry {
                            backend: stored,
                            writable: entry.writable,
                            label: entry.label.clone(),
                            generation: entry.generation,
                        },
                    );
                }
            }
        }

        let next_gen = scoped
            .values()
            .map(|e| e.generation.saturating_add(1))
            .max()
            .unwrap_or(1);
        Ok(Self {
            invalidated: AtomicBool::new(false),
            mounts: RwLock::new(scoped),
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            next_mount_generation: AtomicU64::new(next_gen),
            mount_revocation_epoch: AtomicU64::new(1),
        })
    }

    pub fn mount_revocation_epoch(&self) -> u64 {
        self.mount_revocation_epoch.load(Ordering::SeqCst)
    }

    /// Returns `(mount_point, mount_generation, writable)` for the longest-prefix mount currently
    /// covering `path`, or `None` if the namespace is invalidated or `path` is unmounted.
    ///
    /// Because each `bind()` assigns a strictly monotonic per-mount `generation`, mounting an
    /// unrelated sibling path preserves existing mount generations while unbinding, downgrading,
    /// replacing, or shadowing a path changes its `(mount_point, generation, writable)` tuple.
    pub fn mount_generation_at(&self, path: &VfsPath) -> Option<(VfsPath, u64, bool)> {
        if self.is_invalidated() {
            return None;
        }
        let mounts = self.mounts.read().ok()?;
        let mut best: Option<(&VfsPath, &MountEntry)> = None;
        for (mp, entry) in mounts.iter() {
            if path.strip_prefix(mp).is_some() {
                let replace = best
                    .as_ref()
                    .is_none_or(|(prev_mp, _)| mp.as_str().len() >= prev_mp.as_str().len());
                if replace {
                    best = Some((mp, entry));
                }
            }
        }
        best.map(|(mp, entry)| (mp.clone(), entry.generation, entry.writable))
    }

    fn ensure_valid(&self) -> Result<(), VfsError> {
        if self.is_invalidated() {
            Err(VfsError::SessionInvalidated)
        } else {
            Ok(())
        }
    }

    pub fn bind(
        &self,
        mount_point: VfsPath,
        backend: Arc<dyn VfsBackend>,
        writable: bool,
        label: impl Into<String>,
    ) -> Result<(), VfsError> {
        self.ensure_valid()?;
        let stored_backend: Arc<dyn VfsBackend> = if writable {
            backend
        } else {
            Arc::new(ReadOnlyBackend::new(backend))
        };
        let mut mounts = self
            .mounts
            .write()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        let generation = self.next_mount_generation.fetch_add(1, Ordering::SeqCst);
        let replaced = mounts
            .insert(
                mount_point.clone(),
                MountEntry {
                    backend: stored_backend,
                    writable,
                    label: label.into(),
                    generation,
                },
            )
            .is_some();
        drop(mounts);
        self.mount_revocation_epoch.fetch_add(1, Ordering::SeqCst);
        if replaced {
            let mut handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            handles.retain(|_, h| h.mount_point != mount_point);
        }
        Ok(())
    }

    pub fn unbind(&self, mount_point: &VfsPath) -> Result<bool, VfsError> {
        self.ensure_valid()?;
        let removed = {
            let mut mounts = self
                .mounts
                .write()
                .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
            mounts.remove(mount_point).is_some()
        };
        if removed {
            self.mount_revocation_epoch.fetch_add(1, Ordering::SeqCst);
            let mut handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            handles.retain(|_, h| &h.mount_point != mount_point);
        }
        Ok(removed)
    }

    pub fn active_handle_mounts(&self) -> Result<BTreeSet<VfsPath>, VfsError> {
        self.ensure_valid()?;
        let handles = self
            .handles
            .lock()
            .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
        Ok(handles.values().map(|h| h.mount_point.clone()).collect())
    }

    pub fn mounts(&self) -> Result<Vec<MountInfo>, VfsError> {
        self.ensure_valid()?;
        let mounts = self
            .mounts
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        Ok(mounts
            .iter()
            .map(|(mp, entry)| MountInfo {
                mount_point: mp.clone(),
                writable: entry.writable,
                label: entry.label.clone(),
            })
            .collect())
    }

    fn resolve(&self, path: &VfsPath) -> Result<ResolvedTarget, VfsError> {
        self.ensure_valid()?;
        let mounts = self
            .mounts
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;

        // Longest-prefix match over mounted roots.
        let mut best: Option<(&VfsPath, &MountEntry, VfsPath)> = None;
        for (mp, entry) in mounts.iter() {
            if let Some(rel) = path.strip_prefix(mp) {
                let replace = best
                    .as_ref()
                    .is_none_or(|(prev_mp, _, _)| mp.as_str().len() >= prev_mp.as_str().len());
                if replace {
                    best = Some((mp, entry, rel));
                }
            }
        }
        if let Some((mp, entry, rel_path)) = best {
            return Ok(ResolvedTarget::Mounted {
                mount_point: mp.clone(),
                rel_path,
                backend: Arc::clone(&entry.backend),
                writable: entry.writable,
            });
        }

        // Synthesize read-only ancestor directory only if at least one mount sits strictly under `path`.
        if path.is_root() && !mounts.is_empty() {
            return Ok(ResolvedTarget::SynthesizedAncestor);
        }
        for mp in mounts.keys() {
            if let Some(rel) = mp.strip_prefix(path)
                && !rel.is_root()
            {
                return Ok(ResolvedTarget::SynthesizedAncestor);
            }
        }
        Err(VfsError::NotFound)
    }

    fn descendant_mount_children(&self, path: &VfsPath) -> Result<Vec<VfsDirEntry>, VfsError> {
        let mounts = self
            .mounts
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        let mut child_names: BTreeMap<VfsSegment, bool> = BTreeMap::new();
        for (mp, entry) in mounts.iter() {
            if let Some(rel) = mp.strip_prefix(path)
                && let Some(first) = rel.segments().next()
                && let Ok(seg) = VfsSegment::parse(first)
            {
                let writable_child = child_names.get(&seg).copied().unwrap_or(false)
                    || (rel.segments().count() == 1 && entry.writable);
                child_names.insert(seg, writable_child);
            }
        }
        Ok(child_names
            .into_iter()
            .map(|(name, writable)| VfsDirEntry {
                name,
                kind: VfsNodeKind::Directory,
                size: 0,
                readonly: !writable,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            })
            .collect())
    }

    pub async fn stat(&self, path: &VfsPath) -> Result<VfsStat, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Ok(VfsStat {
                path: path.clone(),
                kind: VfsNodeKind::Directory,
                size: 0,
                readonly: true,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            }),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                let mut st = backend.stat(&rel_path).await?;
                st.path = path.clone();
                if !writable {
                    st.readonly = true;
                }
                Ok(st)
            }
        }
    }

    pub async fn readdir(&self, path: &VfsPath) -> Result<Vec<VfsDirEntry>, VfsError> {
        let extra_mounts = self.descendant_mount_children(path)?;
        let mut items = match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => return Ok(extra_mounts),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                let mut list = backend.readdir(&rel_path).await?;
                if !writable {
                    for entry in &mut list {
                        entry.readonly = true;
                    }
                }
                list
            }
        };
        if !extra_mounts.is_empty() {
            let mut existing: BTreeSet<VfsSegment> = items.iter().map(|e| e.name.clone()).collect();
            for m in extra_mounts {
                if existing.insert(m.name.clone()) {
                    items.push(m);
                }
            }
            items.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(items)
    }

    pub async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.read(&rel_path).await,
        }
    }

    pub async fn read_range(
        &self,
        path: &VfsPath,
        offset: u64,
        len: u64,
    ) -> Result<VfsReadChunk, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.read_range(&rel_path, offset, len).await,
        }
    }

    pub async fn write(&self, path: &VfsPath, data: &[u8]) -> Result<(), VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.write(&rel_path, data).await
            }
        }
    }

    pub async fn begin_write_stream(
        &self,
        path: &VfsPath,
        expected_version_hex: Option<&str>,
    ) -> Result<Option<Box<dyn VfsWriteStream>>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend
                    .begin_write_stream(&rel_path, expected_version_hex)
                    .await
            }
        }
    }

    pub async fn write_cas(
        &self,
        path: &VfsPath,
        data: &[u8],
        expected_version_hex: Option<&str>,
    ) -> Result<Option<String>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend
                    .write_cas(&rel_path, data, expected_version_hex)
                    .await
            }
        }
    }

    pub async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.mkdir(&rel_path).await
            }
        }
    }

    pub async fn mkdir_with_policy(
        &self,
        path: &VfsPath,
        policy: VfsWritePolicy,
    ) -> Result<(), VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.mkdir_with_policy(&rel_path, policy).await
            }
        }
    }

    pub async fn write_with_policy(
        &self,
        path: &VfsPath,
        data: &[u8],
        policy: VfsWritePolicy,
    ) -> Result<Option<String>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.write_with_policy(&rel_path, data, policy).await
            }
        }
    }

    pub async fn file_history(&self, path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.file_history(&rel_path).await,
        }
    }

    pub async fn read_tips(&self, path: &VfsPath) -> Result<Vec<VfsFileTip>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.read_tips(&rel_path).await,
        }
    }

    pub async fn read_version(
        &self,
        path: &VfsPath,
        version_hex: &str,
    ) -> Result<Vec<u8>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.read_version(&rel_path, version_hex).await,
        }
    }

    pub async fn read_version_range(
        &self,
        path: &VfsPath,
        version_hex: &str,
        offset: u64,
        len: u64,
    ) -> Result<VfsReadChunk, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => {
                backend
                    .read_version_range(&rel_path, version_hex, offset, len)
                    .await
            }
        }
    }

    pub async fn merge_write(
        &self,
        path: &VfsPath,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend
                    .merge_write(&rel_path, parent_version_hexes, data)
                    .await
            }
        }
    }

    pub async fn create_log(&self, path: &VfsPath, flags: VfsLogFlags) -> Result<(), VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.create_log(&rel_path, flags).await
            }
        }
    }

    pub async fn append_log(&self, path: &VfsPath, body: &[u8]) -> Result<VfsLogEvent, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.append_log(&rel_path, body).await
            }
        }
    }

    pub async fn mutate_log(
        &self,
        path: &VfsPath,
        owner_hex: &str,
        nonce_hex: &str,
        parent_record_hexes: &[String],
        op: VfsLogMutationOp,
    ) -> Result<String, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend
                    .mutate_log(&rel_path, owner_hex, nonce_hex, parent_record_hexes, op)
                    .await
            }
        }
    }

    pub async fn read_log(
        &self,
        path: &VfsPath,
        cursor: Option<&str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> Result<VfsLogReadPage, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
            ResolvedTarget::Mounted {
                rel_path, backend, ..
            } => backend.read_log(&rel_path, cursor, limit, direction).await,
        }
    }

    pub async fn remove(&self, path: &VfsPath) -> Result<(), VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::ReadOnly),
            ResolvedTarget::Mounted {
                rel_path,
                backend,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                backend.remove(&rel_path).await
            }
        }
    }

    pub async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        let src = self.resolve(from)?;
        let dst = self.resolve(to)?;
        match (src, dst) {
            (
                ResolvedTarget::Mounted {
                    mount_point: src_mp,
                    rel_path: src_rel,
                    backend: src_backend,
                    writable: src_writable,
                },
                ResolvedTarget::Mounted {
                    mount_point: dst_mp,
                    rel_path: dst_rel,
                    backend: dst_backend,
                    writable: dst_writable,
                },
            ) => {
                if !src_writable || !dst_writable {
                    return Err(VfsError::ReadOnly);
                }
                if src_mp == dst_mp {
                    return src_backend.rename(&src_rel, &dst_rel).await;
                }
                let stat = src_backend.stat(&src_rel).await?;
                if stat.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                let bytes = src_backend.read(&src_rel).await?;
                dst_backend.write(&dst_rel, &bytes).await?;
                src_backend.remove(&src_rel).await
            }
            _ => Err(VfsError::ReadOnly),
        }
    }

    fn verify_handle_mount(
        &self,
        path: &VfsPath,
        mount_point: &VfsPath,
        mount_generation: u64,
        require_writable: bool,
    ) -> Result<(), VfsError> {
        let cur = self.mount_generation_at(path);
        let (same_mp, cur_gen, cur_writable) = match cur {
            Some((mp, g, w)) => (&mp == mount_point, Some(g), w),
            None => (false, None, false),
        };
        verify_mount_generation_state(
            self.is_invalidated(),
            same_mp,
            cur_gen,
            mount_generation,
            cur_writable,
            require_writable,
        )
    }

    pub async fn open(&self, path: &VfsPath, writable: bool) -> Result<HandleId, VfsError> {
        self.ensure_valid()?;
        let (mount_point, mount_generation, mount_writable) =
            self.mount_generation_at(path).ok_or(VfsError::NotFound)?;
        if writable && !mount_writable {
            return Err(VfsError::ReadOnly);
        }
        let st = self.stat(path).await?;
        if st.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        if writable && st.readonly {
            return Err(VfsError::ReadOnly);
        }
        // Re-verify the exact mount generation remained bound across the async stat call.
        self.verify_handle_mount(path, &mount_point, mount_generation, writable)?;
        let raw_id = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let id = HandleId::new(raw_id)
            .ok_or_else(|| VfsError::Backend("handle id counter exhausted".into()))?;
        let mut handles = self
            .handles
            .lock()
            .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
        handles.insert(
            id,
            OpenHandle {
                path: path.clone(),
                mount_point,
                mount_generation,
                writable,
                pinned_version_hex: if writable { None } else { st.version_hex },
                pinned_size: st.size,
            },
        );
        Ok(id)
    }

    pub fn handle_meta(&self, handle: HandleId) -> Result<VfsHandleMeta, VfsError> {
        self.ensure_valid()?;
        let entry = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            handles.get(&handle).cloned().ok_or(VfsError::NotFound)?
        };
        self.verify_handle_mount(
            &entry.path,
            &entry.mount_point,
            entry.mount_generation,
            false,
        )?;
        Ok(VfsHandleMeta {
            path: entry.path,
            size: entry.pinned_size,
            version_hex: entry.pinned_version_hex,
            writable: entry.writable,
        })
    }

    pub async fn read_handle(&self, handle: HandleId) -> Result<Vec<u8>, VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, mount_generation, pinned_version_hex) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.mount_generation,
                entry.pinned_version_hex.clone(),
            )
        };
        self.verify_handle_mount(&path, &mount_point, mount_generation, false)?;
        if let Some(version_hex) = pinned_version_hex {
            match self.read_version(&path, &version_hex).await {
                Ok(bytes) => return Ok(bytes),
                Err(VfsError::Unsupported) => {}
                Err(err) => return Err(err),
            }
        }
        self.read(&path).await
    }

    pub async fn read_handle_range(
        &self,
        handle: HandleId,
        offset: u64,
        len: u64,
    ) -> Result<VfsReadChunk, VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, mount_generation, pinned_version_hex) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.mount_generation,
                entry.pinned_version_hex.clone(),
            )
        };
        self.verify_handle_mount(&path, &mount_point, mount_generation, false)?;
        if let Some(version_hex) = pinned_version_hex {
            match self
                .read_version_range(&path, &version_hex, offset, len)
                .await
            {
                Ok(chunk) => return Ok(chunk),
                Err(VfsError::Unsupported) => {}
                Err(err) => return Err(err),
            }
        }
        self.read_range(&path, offset, len).await
    }

    pub async fn write_handle(&self, handle: HandleId, data: &[u8]) -> Result<(), VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, mount_generation, writable) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.mount_generation,
                entry.writable,
            )
        };
        if !writable {
            return Err(VfsError::ReadOnly);
        }
        self.verify_handle_mount(&path, &mount_point, mount_generation, true)?;
        self.write(&path, data).await
    }

    pub async fn write_handle_cas(
        &self,
        handle: HandleId,
        data: &[u8],
        expected_version_hex: Option<&str>,
    ) -> Result<Option<String>, VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, mount_generation, writable) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.mount_generation,
                entry.writable,
            )
        };
        if !writable {
            return Err(VfsError::ReadOnly);
        }
        self.verify_handle_mount(&path, &mount_point, mount_generation, true)?;
        self.write_cas(&path, data, expected_version_hex).await
    }

    pub fn close_handle(&self, handle: HandleId) -> Result<(), VfsError> {
        self.ensure_valid()?;
        let mut handles = self
            .handles
            .lock()
            .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
        handles
            .remove(&handle)
            .map(|_| ())
            .ok_or(VfsError::NotFound)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::MemoryBackend;

    #[test]
    fn unbind_evicts_open_handles_and_rejects_subsequent_io() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let ns = Namespace::new();
            let dir1 = VfsPath::parse("/d1").unwrap();
            let file = VfsPath::parse("/d1/note.txt").unwrap();
            let mem = Arc::new(MemoryBackend::new());
            mem.write(&VfsPath::parse("/note.txt").unwrap(), b"hello")
                .await
                .unwrap();

            ns.bind(dir1.clone(), mem.clone(), true, "d1").unwrap();
            let handle = ns.open(&file, true).await.unwrap();
            assert_eq!(
                ns.active_handle_mounts().unwrap(),
                BTreeSet::from([dir1.clone()])
            );
            assert_eq!(ns.read_handle(handle).await.unwrap(), b"hello");

            assert!(ns.unbind(&dir1).unwrap());
            assert!(ns.active_handle_mounts().unwrap().is_empty());
            assert_eq!(ns.read_handle(handle).await.err(), Some(VfsError::NotFound));
            assert_eq!(
                ns.write_handle(handle, b"stale").await.err(),
                Some(VfsError::NotFound)
            );
        });
    }

    #[test]
    fn fork_clones_mount_table_independently_like_plan9_rfork() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let parent = Namespace::new();
            let space_mem = Arc::new(MemoryBackend::new());
            let home_mem = Arc::new(MemoryBackend::new());
            space_mem
                .write(&VfsPath::parse("/readme.md").unwrap(), b"hello")
                .await
                .unwrap();
            home_mem
                .write(&VfsPath::parse("/secret.jsonl").unwrap(), b"private")
                .await
                .unwrap();

            parent
                .bind(
                    VfsPath::parse("/ctx/a").unwrap(),
                    space_mem,
                    true,
                    "space:a",
                )
                .unwrap();
            parent
                .bind(VfsPath::parse("/home").unwrap(), home_mem, true, "home")
                .unwrap();

            let child = parent.fork().unwrap();
            assert!(child.unbind(&VfsPath::parse("/home").unwrap()).unwrap());

            // Child can no longer see /home, while parent retains full access.
            assert_eq!(
                child
                    .read(&VfsPath::parse("/home/secret.jsonl").unwrap())
                    .await,
                Err(VfsError::NotFound)
            );
            assert_eq!(
                child
                    .read(&VfsPath::parse("/ctx/a/readme.md").unwrap())
                    .await
                    .unwrap(),
                b"hello"
            );
            assert_eq!(
                parent
                    .read(&VfsPath::parse("/home/secret.jsonl").unwrap())
                    .await
                    .unwrap(),
                b"private"
            );

            // Invalidating child does not invalidate parent.
            child.invalidate();
            assert_eq!(
                child
                    .read(&VfsPath::parse("/ctx/a/readme.md").unwrap())
                    .await,
                Err(VfsError::SessionInvalidated)
            );
            assert_eq!(
                parent
                    .read(&VfsPath::parse("/ctx/a/readme.md").unwrap())
                    .await
                    .unwrap(),
                b"hello"
            );
        });
    }

    #[test]
    fn fork_scoped_isolates_subtrees_and_hides_sibling_secrets() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let parent = Namespace::new();
            let home_mem = Arc::new(MemoryBackend::new());
            let open_mem = Arc::new(MemoryBackend::new());
            let var_mem = Arc::new(MemoryBackend::new());

            for dir in ["/config", "/sessions", "/scratch"] {
                home_mem.mkdir(&VfsPath::parse(dir).unwrap()).await.unwrap();
            }
            for dir in ["/config", "/scratch"] {
                var_mem.mkdir(&VfsPath::parse(dir).unwrap()).await.unwrap();
            }

            home_mem
                .write(
                    &VfsPath::parse("/config/providers.json").unwrap(),
                    b"{\"apiKey\":\"sk-top-secret\"}",
                )
                .await
                .unwrap();
            home_mem
                .write(
                    &VfsPath::parse("/sessions/s1.jsonl").unwrap(),
                    b"private-history",
                )
                .await
                .unwrap();
            home_mem
                .write(&VfsPath::parse("/scratch/note.txt").unwrap(), b"scratch-ok")
                .await
                .unwrap();
            open_mem
                .write(&VfsPath::parse("/readme.md").unwrap(), b"open-ok")
                .await
                .unwrap();
            var_mem
                .write(
                    &VfsPath::parse("/config/mcp.json").unwrap(),
                    b"bearer-secret",
                )
                .await
                .unwrap();
            var_mem
                .write(&VfsPath::parse("/scratch/tmp.txt").unwrap(), b"var-ok")
                .await
                .unwrap();

            parent
                .bind(
                    VfsPath::parse("/spaces/personal/data/.config/agent").unwrap(),
                    home_mem,
                    true,
                    "home",
                )
                .unwrap();
            parent
                .bind(
                    VfsPath::parse("/open/ws1").unwrap(),
                    open_mem,
                    true,
                    "handle:ws1",
                )
                .unwrap();
            parent
                .bind(VfsPath::parse("/var").unwrap(), var_mem, true, "var")
                .unwrap();

            let allowed = vec![
                VfsPath::parse("/open").unwrap(),
                VfsPath::parse("/var/scratch").unwrap(),
                VfsPath::parse("/spaces/personal/data/.config/agent/scratch").unwrap(),
            ];
            let scoped = parent.fork_scoped(&allowed).unwrap();

            // Allowed roots remain readable and writable.
            assert_eq!(
                scoped
                    .read(&VfsPath::parse("/open/ws1/readme.md").unwrap())
                    .await
                    .unwrap(),
                b"open-ok"
            );
            assert_eq!(
                scoped
                    .read(&VfsPath::parse("/var/scratch/tmp.txt").unwrap())
                    .await
                    .unwrap(),
                b"var-ok"
            );
            assert_eq!(
                scoped
                    .read(
                        &VfsPath::parse("/spaces/personal/data/.config/agent/scratch/note.txt")
                            .unwrap()
                    )
                    .await
                    .unwrap(),
                b"scratch-ok"
            );
            scoped
                .write(
                    &VfsPath::parse("/spaces/personal/data/.config/agent/scratch/out.txt").unwrap(),
                    b"written",
                )
                .await
                .unwrap();

            // Sibling secret paths are completely absent from the scoped namespace.
            for hidden in [
                "/spaces/personal/data/.config/agent/config/providers.json",
                "/spaces/personal/data/.config/agent/config",
                "/spaces/personal/data/.config/agent/sessions/s1.jsonl",
                "/var/config/mcp.json",
                "/var/config",
            ] {
                let p = VfsPath::parse(hidden).unwrap();
                assert_eq!(scoped.stat(&p).await.err(), Some(VfsError::NotFound));
                assert_eq!(scoped.read(&p).await.err(), Some(VfsError::NotFound));
            }

            // Virtual ancestor directory listings expose ONLY the explicitly scoped subtrees.
            let agent_entries = scoped
                .readdir(&VfsPath::parse("/spaces/personal/data/.config/agent").unwrap())
                .await
                .unwrap();
            let agent_names: Vec<&str> = agent_entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(agent_names, vec!["scratch"]);

            let var_entries = scoped
                .readdir(&VfsPath::parse("/var").unwrap())
                .await
                .unwrap();
            let var_names: Vec<&str> = var_entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(var_names, vec!["scratch"]);

            // Invalidated parent refuses scoped forks.
            parent.invalidate();
            assert_eq!(
                parent.fork_scoped(&allowed).err(),
                Some(VfsError::SessionInvalidated)
            );
        });
    }
}
