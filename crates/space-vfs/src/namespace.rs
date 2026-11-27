use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::{
    ReadOnlyBackend, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion, VfsLogEvent,
    VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath,
    VfsReadChunk, VfsSegment, VfsStat, VfsWritePolicy,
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
}

#[derive(Clone)]
struct OpenHandle {
    path: VfsPath,
    mount_point: VfsPath,
    writable: bool,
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

enum NamespaceBacking {
    Owned {
        invalidated: AtomicBool,
        mounts: RwLock<BTreeMap<VfsPath, MountEntry>>,
    },
    MaskedView {
        parent: Arc<Namespace>,
        hidden_roots: BTreeSet<VfsPath>,
        invalidated: AtomicBool,
    },
}

/// Per-session Plan 9 capability namespace. Unmounted directories remain
/// invisible (`NotFound`), mounted subtrees synthesize read-only ancestors on
/// demand, and calling `invalidate()` terminates every further operation.
pub struct Namespace {
    backing: NamespaceBacking,
    handles: Mutex<BTreeMap<HandleId, OpenHandle>>,
    next_handle: AtomicU64,
    mount_revocation_epoch: AtomicU64,
}

impl Default for Namespace {
    fn default() -> Self {
        Self::new()
    }
}

impl Namespace {
    pub fn new() -> Self {
        Self {
            backing: NamespaceBacking::Owned {
                invalidated: AtomicBool::new(false),
                mounts: RwLock::new(BTreeMap::new()),
            },
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            mount_revocation_epoch: AtomicU64::new(1),
        }
    }

    /// Create a live, read-through filtered view over `parent` that hides any
    /// paths under `hidden_roots` (`NotFound`), while dynamically reflecting
    /// parent `bind`/`unbind`/`invalidate` mutations in real time.
    pub fn masked_view(
        parent: Arc<Namespace>,
        hidden_roots: impl IntoIterator<Item = VfsPath>,
    ) -> Result<Self, VfsError> {
        parent.ensure_valid()?;
        let hidden_roots: BTreeSet<VfsPath> = hidden_roots.into_iter().collect();
        Ok(Self {
            backing: NamespaceBacking::MaskedView {
                parent,
                hidden_roots,
                invalidated: AtomicBool::new(false),
            },
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            mount_revocation_epoch: AtomicU64::new(1),
        })
    }

    fn is_hidden(&self, path: &VfsPath) -> bool {
        match &self.backing {
            NamespaceBacking::Owned { .. } => false,
            NamespaceBacking::MaskedView {
                parent,
                hidden_roots,
                ..
            } => {
                hidden_roots.iter().any(|h| path.strip_prefix(h).is_some())
                    || parent.is_hidden(path)
            }
        }
    }

    fn root_mounts(&self) -> &RwLock<BTreeMap<VfsPath, MountEntry>> {
        let mut cur = self;
        loop {
            match &cur.backing {
                NamespaceBacking::Owned { mounts, .. } => return mounts,
                NamespaceBacking::MaskedView { parent, .. } => cur = parent,
            }
        }
    }

    pub fn invalidate(&self) {
        match &self.backing {
            NamespaceBacking::Owned {
                invalidated,
                mounts,
            } => {
                invalidated.store(true, Ordering::SeqCst);
                if let Ok(mut guard) = mounts.write() {
                    guard.clear();
                }
            }
            NamespaceBacking::MaskedView { invalidated, .. } => {
                invalidated.store(true, Ordering::SeqCst);
            }
        }
        self.mount_revocation_epoch.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut handles) = self.handles.lock() {
            handles.clear();
        }
    }

    pub fn is_invalidated(&self) -> bool {
        match &self.backing {
            NamespaceBacking::Owned { invalidated, .. } => invalidated.load(Ordering::SeqCst),
            NamespaceBacking::MaskedView {
                parent,
                invalidated,
                ..
            } => invalidated.load(Ordering::SeqCst) || parent.is_invalidated(),
        }
    }

    fn collect_hidden_roots(&self, out: &mut BTreeSet<VfsPath>) {
        if let NamespaceBacking::MaskedView {
            parent,
            hidden_roots,
            ..
        } = &self.backing
        {
            out.extend(hidden_roots.iter().cloned());
            parent.collect_hidden_roots(out);
        }
    }

    /// Plan 9 `rfork(RFNAMEG)`: create an independent child namespace cloned from
    /// this namespace's current mount table, with a fresh handle table. Subsequent
    /// `bind`/`unbind` or `invalidate` calls on the child do not mutate the parent.
    /// Any active `MaskedView` `hidden_roots` are preserved so masked subpaths under
    /// broader surviving mounts can never be re-exposed by forking.
    pub fn fork(&self) -> Result<Self, VfsError> {
        self.ensure_valid()?;
        let snapshot: BTreeMap<VfsPath, MountEntry> = self
            .root_mounts()
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?
            .iter()
            .filter(|(mp, _)| !self.is_hidden(mp))
            .map(|(mp, entry)| (mp.clone(), entry.clone()))
            .collect();
        let owned = Self {
            backing: NamespaceBacking::Owned {
                invalidated: AtomicBool::new(false),
                mounts: RwLock::new(snapshot),
            },
            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),
            mount_revocation_epoch: AtomicU64::new(1),
        };
        let mut hidden_roots = BTreeSet::new();
        self.collect_hidden_roots(&mut hidden_roots);
        if hidden_roots.is_empty() {
            Ok(owned)
        } else {
            Self::masked_view(Arc::new(owned), hidden_roots)
        }
    }

    pub fn mount_revocation_epoch(&self) -> u64 {
        let local = self.mount_revocation_epoch.load(Ordering::SeqCst);
        match &self.backing {
            NamespaceBacking::Owned { .. } => local,
            NamespaceBacking::MaskedView { parent, .. } => {
                local.wrapping_add(parent.mount_revocation_epoch())
            }
        }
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
        let NamespaceBacking::Owned { mounts, .. } = &self.backing else {
            return Err(VfsError::ReadOnly);
        };
        let stored_backend: Arc<dyn VfsBackend> = if writable {
            backend
        } else {
            Arc::new(ReadOnlyBackend::new(backend))
        };
        let mut mounts = mounts
            .write()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        let replaced = mounts
            .insert(
                mount_point.clone(),
                MountEntry {
                    backend: stored_backend,
                    writable,
                    label: label.into(),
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
        let NamespaceBacking::Owned { mounts, .. } = &self.backing else {
            return Err(VfsError::ReadOnly);
        };
        let removed = {
            let mut mounts = mounts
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
            .root_mounts()
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        Ok(mounts
            .iter()
            .filter(|(mp, _)| !self.is_hidden(mp))
            .map(|(mp, entry)| MountInfo {
                mount_point: mp.clone(),
                writable: entry.writable,
                label: entry.label.clone(),
            })
            .collect())
    }

    fn resolve(&self, path: &VfsPath) -> Result<ResolvedTarget, VfsError> {
        self.ensure_valid()?;
        if self.is_hidden(path) {
            return Err(VfsError::NotFound);
        }
        let mounts = self
            .root_mounts()
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;

        // Longest-prefix match over visible mounted roots.
        let mut best: Option<(&VfsPath, &MountEntry, VfsPath)> = None;
        for (mp, entry) in mounts.iter().filter(|(mp, _)| !self.is_hidden(mp)) {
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

        // Synthesize read-only ancestor directory only if at least one visible mount sits strictly under `path`.
        if path.is_root() && mounts.keys().any(|mp| !self.is_hidden(mp)) {
            return Ok(ResolvedTarget::SynthesizedAncestor);
        }
        for mp in mounts.keys().filter(|mp| !self.is_hidden(mp)) {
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
            .root_mounts()
            .read()
            .map_err(|_| VfsError::Backend("namespace lock poisoned".into()))?;
        let mut child_names: BTreeMap<VfsSegment, bool> = BTreeMap::new();
        for (mp, entry) in mounts.iter().filter(|(mp, _)| !self.is_hidden(mp)) {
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
        items.retain(|entry| !self.is_hidden(&path.join_validated_segment(&entry.name)));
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

    fn resolve_mount_point(&self, path: &VfsPath) -> Result<VfsPath, VfsError> {
        match self.resolve(path)? {
            ResolvedTarget::Mounted { mount_point, .. } => Ok(mount_point),
            ResolvedTarget::SynthesizedAncestor => Err(VfsError::IsADirectory),
        }
    }

    pub async fn open(&self, path: &VfsPath, writable: bool) -> Result<HandleId, VfsError> {
        let mount_point = self.resolve_mount_point(path)?;
        let st = self.stat(path).await?;
        if writable && st.readonly {
            return Err(VfsError::ReadOnly);
        }
        // Re-verify the mount remained bound at the same mount point across the async stat call.
        let current_mount = self.resolve_mount_point(path).map_err(|e| match e {
            VfsError::IsADirectory => VfsError::NotFound,
            other => other,
        })?;
        if current_mount != mount_point {
            return Err(VfsError::NotFound);
        }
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
                writable,
            },
        );
        Ok(id)
    }

    pub async fn read_handle(&self, handle: HandleId) -> Result<Vec<u8>, VfsError> {
        self.ensure_valid()?;
        let (path, mount_point) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (entry.path.clone(), entry.mount_point.clone())
        };
        if self.resolve_mount_point(&path).ok().as_ref() != Some(&mount_point) {
            return Err(VfsError::NotFound);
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
        let (path, mount_point) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (entry.path.clone(), entry.mount_point.clone())
        };
        if self.resolve_mount_point(&path).ok().as_ref() != Some(&mount_point) {
            return Err(VfsError::NotFound);
        }
        self.read_range(&path, offset, len).await
    }

    pub async fn write_handle(&self, handle: HandleId, data: &[u8]) -> Result<(), VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, writable) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.writable,
            )
        };
        if !writable {
            return Err(VfsError::ReadOnly);
        }
        if self.resolve_mount_point(&path).ok().as_ref() != Some(&mount_point) {
            return Err(VfsError::NotFound);
        }
        self.write(&path, data).await
    }

    pub async fn write_handle_cas(
        &self,
        handle: HandleId,
        data: &[u8],
        expected_version_hex: Option<&str>,
    ) -> Result<Option<String>, VfsError> {
        self.ensure_valid()?;
        let (path, mount_point, writable) = {
            let handles = self
                .handles
                .lock()
                .map_err(|_| VfsError::Backend("handle table poisoned".into()))?;
            let entry = handles.get(&handle).ok_or(VfsError::NotFound)?;
            (
                entry.path.clone(),
                entry.mount_point.clone(),
                entry.writable,
            )
        };
        if !writable {
            return Err(VfsError::ReadOnly);
        }
        if self.resolve_mount_point(&path).ok().as_ref() != Some(&mount_point) {
            return Err(VfsError::NotFound);
        }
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
    fn masked_view_hides_private_roots_and_reflects_live_parent_changes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let parent = Arc::new(Namespace::new());
            let ctx_a = Arc::new(MemoryBackend::new());
            let ctx_b = Arc::new(MemoryBackend::new());
            let ctx_c = Arc::new(MemoryBackend::new());
            let var_mem = Arc::new(MemoryBackend::new());
            let home_mem = Arc::new(MemoryBackend::new());

            ctx_a
                .write(&VfsPath::parse("/a.txt").unwrap(), b"alpha")
                .await
                .unwrap();
            ctx_b
                .write(&VfsPath::parse("/b.txt").unwrap(), b"beta")
                .await
                .unwrap();
            ctx_c
                .write(&VfsPath::parse("/c.txt").unwrap(), b"gamma")
                .await
                .unwrap();
            var_mem
                .write(&VfsPath::parse("/secret.json").unwrap(), b"var-secret")
                .await
                .unwrap();
            home_mem
                .write(&VfsPath::parse("/providers.json").unwrap(), b"home-secret")
                .await
                .unwrap();

            parent
                .bind(VfsPath::parse("/ctx/a").unwrap(), ctx_a, true, "ctx-a")
                .unwrap();
            parent
                .bind(VfsPath::parse("/ctx/b").unwrap(), ctx_b, true, "ctx-b")
                .unwrap();
            parent
                .bind(VfsPath::parse("/var").unwrap(), var_mem, true, "var")
                .unwrap();
            parent
                .bind(VfsPath::parse("/home").unwrap(), home_mem, true, "home")
                .unwrap();

            let view = Arc::new(
                Namespace::masked_view(
                    Arc::clone(&parent),
                    [
                        VfsPath::parse("/var").unwrap(),
                        VfsPath::parse("/home").unwrap(),
                    ],
                )
                .unwrap(),
            );

            // Private roots hidden from stat, read, readdir("/"), and mounts().
            assert_eq!(
                view.read(&VfsPath::parse("/var/secret.json").unwrap())
                    .await,
                Err(VfsError::NotFound)
            );
            assert_eq!(
                view.stat(&VfsPath::parse("/home/providers.json").unwrap())
                    .await,
                Err(VfsError::NotFound)
            );
            assert_eq!(
                view.stat(&VfsPath::parse("/home").unwrap()).await,
                Err(VfsError::NotFound)
            );
            let root_names: Vec<String> = view
                .readdir(&VfsPath::root())
                .await
                .unwrap()
                .into_iter()
                .map(|e| e.name.into_string())
                .collect();
            assert_eq!(root_names, vec!["ctx".to_owned()]);
            let mount_paths: Vec<String> = view
                .mounts()
                .unwrap()
                .into_iter()
                .map(|m| m.mount_point.as_str().to_owned())
                .collect();
            assert_eq!(mount_paths, vec!["/ctx/a".to_owned(), "/ctx/b".to_owned()]);

            // Masked view cannot mutate mount table directly.
            assert_eq!(
                view.unbind(&VfsPath::parse("/ctx/a").unwrap()),
                Err(VfsError::ReadOnly)
            );

            // Live parent unbind immediately revokes read & open handle access on masked view.
            let h_b = view
                .open(&VfsPath::parse("/ctx/b/b.txt").unwrap(), false)
                .await
                .unwrap();
            assert_eq!(view.read_handle(h_b).await.unwrap(), b"beta");
            assert!(parent.unbind(&VfsPath::parse("/ctx/b").unwrap()).unwrap());
            assert_eq!(
                view.read(&VfsPath::parse("/ctx/b/b.txt").unwrap()).await,
                Err(VfsError::NotFound)
            );
            assert_eq!(view.read_handle(h_b).await, Err(VfsError::NotFound));

            // Live parent bind immediately appears in masked view.
            parent
                .bind(VfsPath::parse("/ctx/c").unwrap(), ctx_c, false, "ctx-c")
                .unwrap();
            assert_eq!(
                view.read(&VfsPath::parse("/ctx/c/c.txt").unwrap())
                    .await
                    .unwrap(),
                b"gamma"
            );

            // Live parent invalidation immediately invalidates masked view.
            parent.invalidate();
            assert!(view.is_invalidated());
            assert_eq!(
                view.read(&VfsPath::parse("/ctx/a/a.txt").unwrap()).await,
                Err(VfsError::SessionInvalidated)
            );
        });
    }
}
