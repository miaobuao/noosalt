use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat};

static NEXT_STATIC_TREE_ID: AtomicU64 = AtomicU64::new(1);

/// Immutable read-only VFS backend serving an externally injected tree of
/// static byte slices (such as embedded system assets mounted at `/sys`).
pub struct StaticTreeBackend {
    instance_id: u64,
    files: BTreeMap<VfsPath, &'static [u8]>,
    dirs: BTreeSet<VfsPath>,
}

impl StaticTreeBackend {
    /// Construct a read-only tree from `(canonical_path, bytes)` asset pairs.
    pub fn from_assets(assets: &[(&str, &'static [u8])]) -> Result<Self, VfsError> {
        let mut files = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        dirs.insert(VfsPath::root());
        for (raw_path, content) in assets {
            let path = VfsPath::parse(raw_path)?;
            let mut cur = path.parent();
            while let Some(dir) = cur {
                dirs.insert(dir.clone());
                cur = dir.parent();
            }
            files.insert(path, *content);
        }
        Ok(Self {
            instance_id: NEXT_STATIC_TREE_ID.fetch_add(1, Ordering::Relaxed),
            files,
            dirs,
        })
    }

    /// Unique monotonic identifier for this immutable static tree instance.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Look up a static asset by `/sys/...` or tree-relative `/...` path.
    pub fn read_static(&self, path: &VfsPath) -> Option<&'static [u8]> {
        if let Some(bytes) = self.files.get(path) {
            return Some(bytes);
        }
        if let Ok(sys_prefix) = VfsPath::parse("/sys")
            && let Some(rel) = path.strip_prefix(&sys_prefix)
        {
            return self.files.get(&rel).copied();
        }
        None
    }

    /// Read all files strictly inside `root_dir`, sorted lexicographically by
    /// relative path within `root_dir`.
    pub fn list_subdirectories(&self, dir: &VfsPath) -> Result<Vec<String>, VfsError> {
        let entries = self.readdir_sync(dir)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.kind == VfsNodeKind::Directory)
            .map(|e| e.name)
            .collect())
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
        for (file, bytes) in &self.files {
            if let Some(rel) = file.strip_prefix(path)
                && rel.segments().count() == 1
                && let Some(name) = rel.segments().next()
                && seen.insert(name.to_owned())
            {
                entries.push(VfsDirEntry {
                    name: name.to_owned(),
                    kind: VfsNodeKind::File,
                    size: bytes.len() as u64,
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
}

impl VfsBackend for StaticTreeBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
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
            let bytes = self.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: VfsNodeKind::File,
                size: bytes.len() as u64,
                readonly: true,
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
        Box::pin(async move { self.readdir_sync(path) })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if self.dirs.contains(path) {
                return Err(VfsError::IsADirectory);
            }
            let bytes = self.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(bytes.to_vec())
        })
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
