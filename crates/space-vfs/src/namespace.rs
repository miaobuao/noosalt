use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::{
    ReadOnlyBackend, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsReadChunk,
    VfsStat, VfsWritePolicy,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct HandleId(pub u64);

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

/// Per-session Plan 9 capability namespace. Unmounted directories remain
/// invisible (`NotFound`), mounted subtrees synthesize read-only ancestors on
/// demand, and calling `invalidate()` terminates every further operation.
pub struct Namespace {
    invalidated: AtomicBool,
    mounts: RwLock<BTreeMap<VfsPath, MountEntry>>,
    handles: Mutex<BTreeMap<HandleId, OpenHandle>>,
    next_handle: AtomicU64,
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
        }
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::SeqCst);
        if let Ok(mut mounts) = self.mounts.write() {
            mounts.clear();
        }
        if let Ok(mut handles) = self.handles.lock() {
            handles.clear();
        }
    }

    pub fn is_invalidated(&self) -> bool {
        self.invalidated.load(Ordering::SeqCst)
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
        let mut child_names: BTreeMap<String, bool> = BTreeMap::new();
        for (mp, entry) in mounts.iter() {
            if let Some(rel) = mp.strip_prefix(path)
                && let Some(first) = rel.segments().next()
            {
                let writable_child = child_names.get(first).copied().unwrap_or(false)
                    || (rel.segments().count() == 1 && entry.writable);
                child_names.insert(first.to_owned(), writable_child);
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
            let mut existing: BTreeSet<String> = items.iter().map(|e| e.name.clone()).collect();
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
        let id = HandleId(self.next_handle.fetch_add(1, Ordering::Relaxed));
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
}
