use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsReadChunk,
    VfsSegment, VfsStat, clamp_byte_range,
};

static NEXT_STATIC_TREE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum StaticNode {
    Dir,
    File(&'static [u8]),
}

/// Immutable read-only VFS backend serving an externally injected tree of
/// static byte slices (such as embedded system assets mounted at `/sys`).
/// A single `nodes` table makes file/directory path collisions unrepresentable.
pub struct StaticTreeBackend {
    instance_id: u64,
    nodes: BTreeMap<VfsPath, StaticNode>,
}

impl StaticTreeBackend {
    /// Construct a read-only tree from `(canonical_path, bytes)` asset pairs.
    /// Rejects root files, file/directory path collisions, and duplicate asset paths.
    pub fn from_assets(assets: &[(&str, &'static [u8])]) -> Result<Self, VfsError> {
        let mut nodes = BTreeMap::new();
        nodes.insert(VfsPath::root(), StaticNode::Dir);
        for (raw_path, content) in assets {
            let path = VfsPath::parse(raw_path)?;
            if path.is_root() {
                return Err(VfsError::InvalidPath);
            }
            let mut cur = path.parent();
            while let Some(dir) = cur {
                match nodes.get(&dir) {
                    Some(StaticNode::Dir) => {}
                    Some(StaticNode::File(_)) => return Err(VfsError::NotADirectory),
                    None => {
                        nodes.insert(dir.clone(), StaticNode::Dir);
                    }
                }
                cur = dir.parent();
            }
            if nodes.contains_key(&path) {
                return Err(VfsError::AlreadyExists);
            }
            nodes.insert(path, StaticNode::File(content));
        }
        Ok(Self {
            instance_id: NEXT_STATIC_TREE_ID.fetch_add(1, Ordering::Relaxed),
            nodes,
        })
    }

    /// Unique monotonic identifier for this immutable static tree instance.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    fn file_bytes(&self, path: &VfsPath) -> Option<&'static [u8]> {
        match self.nodes.get(path) {
            Some(StaticNode::File(bytes)) => Some(*bytes),
            _ => None,
        }
    }

    /// Look up a static asset by `/sys/...` or tree-relative `/...` path.
    pub fn read_static(&self, path: &VfsPath) -> Option<&'static [u8]> {
        if let Some(bytes) = self.file_bytes(path) {
            return Some(bytes);
        }
        if let Ok(sys_prefix) = VfsPath::parse("/sys")
            && let Some(rel) = path.strip_prefix(&sys_prefix)
        {
            return self.file_bytes(&rel);
        }
        None
    }

    /// Read all direct subdirectories inside `dir`, sorted lexicographically.
    pub fn list_subdirectories(&self, dir: &VfsPath) -> Result<Vec<String>, VfsError> {
        let entries = self.readdir_sync(dir)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.kind == VfsNodeKind::Directory)
            .map(|e| e.name.into_string())
            .collect())
    }

    fn readdir_sync(&self, path: &VfsPath) -> Result<Vec<VfsDirEntry>, VfsError> {
        match self.nodes.get(path) {
            Some(StaticNode::Dir) => {}
            Some(StaticNode::File(_)) => return Err(VfsError::NotADirectory),
            None => return Err(VfsError::NotFound),
        }
        let mut entries = Vec::new();
        for (candidate, node) in &self.nodes {
            if let Some(rel) = candidate.strip_prefix(path)
                && !rel.is_root()
                && rel.segments().count() == 1
                && let Some(name) = rel.segments().next()
                && let Ok(seg) = VfsSegment::parse(name)
            {
                let (kind, size) = match node {
                    StaticNode::Dir => (VfsNodeKind::Directory, 0),
                    StaticNode::File(bytes) => (VfsNodeKind::File, bytes.len() as u64),
                };
                entries.push(VfsDirEntry {
                    name: seg,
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
}

impl VfsBackend for StaticTreeBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            let (kind, size) = match self.nodes.get(path) {
                Some(StaticNode::Dir) => (VfsNodeKind::Directory, 0),
                Some(StaticNode::File(bytes)) => (VfsNodeKind::File, bytes.len() as u64),
                None => return Err(VfsError::NotFound),
            };
            Ok(VfsStat {
                path: path.clone(),
                kind,
                size,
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
            match self.nodes.get(path) {
                Some(StaticNode::Dir) => Err(VfsError::IsADirectory),
                Some(StaticNode::File(bytes)) => Ok(bytes.to_vec()),
                None => Err(VfsError::NotFound),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            match self.nodes.get(path) {
                Some(StaticNode::Dir) => Err(VfsError::IsADirectory),
                Some(StaticNode::File(bytes)) => {
                    let total_size = bytes.len() as u64;
                    let (start, end, eof) = clamp_byte_range(total_size, offset, len);
                    let s = usize::try_from(start).unwrap_or(bytes.len());
                    let e = usize::try_from(end).unwrap_or(bytes.len());
                    VfsReadChunk::new(bytes[s..e].to_vec(), total_size, eof)
                }
                None => Err(VfsError::NotFound),
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_assets_rejects_root_file_collisions_and_duplicates() {
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/", b"x" as &[u8])]).err(),
            Some(VfsError::InvalidPath)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a", b"file" as &[u8]), ("/a/b", b"child")]).err(),
            Some(VfsError::NotADirectory)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a/b", b"child" as &[u8]), ("/a", b"file")]).err(),
            Some(VfsError::AlreadyExists)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a", b"1" as &[u8]), ("/a", b"2")]).err(),
            Some(VfsError::AlreadyExists)
        );
    }
}
