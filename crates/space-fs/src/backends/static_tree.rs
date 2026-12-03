use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    FsBackend, FsDirEntry, FsError, FsNodeKind, FsPath, FsReadChunk, FsSegment, FsStat,
    ScopedFuture, clamp_byte_range,
};

static NEXT_STATIC_TREE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum StaticNode {
    Dir,
    File(&'static [u8]),
}

/// Immutable read-only FS backend serving an externally injected tree of
/// static byte slices (such as embedded system assets mounted at `/sys`).
/// A single `nodes` table makes file/directory path collisions unrepresentable.
pub struct StaticTreeBackend {
    instance_id: u64,
    nodes: BTreeMap<FsPath, StaticNode>,
}

impl StaticTreeBackend {
    /// Construct a read-only tree from `(canonical_path, bytes)` asset pairs.
    /// Rejects root files, file/directory path collisions, and duplicate asset paths.
    pub fn from_assets(assets: &[(&str, &'static [u8])]) -> Result<Self, FsError> {
        let mut nodes = BTreeMap::new();
        nodes.insert(FsPath::root(), StaticNode::Dir);
        for (raw_path, content) in assets {
            let path = FsPath::parse(raw_path)?;
            if path.is_root() {
                return Err(FsError::InvalidPath);
            }
            let mut cur = path.parent();
            while let Some(dir) = cur {
                match nodes.get(&dir) {
                    Some(StaticNode::Dir) => {}
                    Some(StaticNode::File(_)) => return Err(FsError::NotADirectory),
                    None => {
                        nodes.insert(dir.clone(), StaticNode::Dir);
                    }
                }
                cur = dir.parent();
            }
            if nodes.contains_key(&path) {
                return Err(FsError::AlreadyExists);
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

    fn file_bytes(&self, path: &FsPath) -> Option<&'static [u8]> {
        match self.nodes.get(path) {
            Some(StaticNode::File(bytes)) => Some(*bytes),
            _ => None,
        }
    }

    /// Look up a static asset by `/sys/...` or tree-relative `/...` path.
    pub fn read_static(&self, path: &FsPath) -> Option<&'static [u8]> {
        if let Some(bytes) = self.file_bytes(path) {
            return Some(bytes);
        }
        if let Ok(sys_prefix) = FsPath::parse("/sys")
            && let Some(rel) = path.strip_prefix(&sys_prefix)
        {
            return self.file_bytes(&rel);
        }
        None
    }

    /// Read all direct subdirectories inside `dir`, sorted lexicographically.
    pub fn list_subdirectories(&self, dir: &FsPath) -> Result<Vec<String>, FsError> {
        let entries = self.readdir_sync(dir)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.kind == FsNodeKind::Directory)
            .map(|e| e.name.into_string())
            .collect())
    }

    fn readdir_sync(&self, path: &FsPath) -> Result<Vec<FsDirEntry>, FsError> {
        match self.nodes.get(path) {
            Some(StaticNode::Dir) => {}
            Some(StaticNode::File(_)) => return Err(FsError::NotADirectory),
            None => return Err(FsError::NotFound),
        }
        let mut entries = Vec::new();
        for (candidate, node) in &self.nodes {
            if let Some(rel) = candidate.strip_prefix(path)
                && !rel.is_root()
                && rel.segments().count() == 1
                && let Some(name) = rel.segments().next()
                && let Ok(seg) = FsSegment::parse(name)
            {
                let (kind, size) = match node {
                    StaticNode::Dir => (FsNodeKind::Directory, 0),
                    StaticNode::File(bytes) => (FsNodeKind::File, bytes.len() as u64),
                };
                entries.push(FsDirEntry {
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

impl FsBackend for StaticTreeBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            let (kind, size) = match self.nodes.get(path) {
                Some(StaticNode::Dir) => (FsNodeKind::Directory, 0),
                Some(StaticNode::File(bytes)) => (FsNodeKind::File, bytes.len() as u64),
                None => return Err(FsError::NotFound),
            };
            Ok(FsStat {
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
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move { self.readdir_sync(path) })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            match self.nodes.get(path) {
                Some(StaticNode::Dir) => Err(FsError::IsADirectory),
                Some(StaticNode::File(bytes)) => Ok(bytes.to_vec()),
                None => Err(FsError::NotFound),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            match self.nodes.get(path) {
                Some(StaticNode::Dir) => Err(FsError::IsADirectory),
                Some(StaticNode::File(bytes)) => {
                    let total_size = bytes.len() as u64;
                    let (start, end, eof) = clamp_byte_range(total_size, offset, len);
                    let s = usize::try_from(start).unwrap_or(bytes.len());
                    let e = usize::try_from(end).unwrap_or(bytes.len());
                    FsReadChunk::new(bytes[s..e].to_vec(), total_size, eof)
                }
                None => Err(FsError::NotFound),
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_assets_rejects_root_file_collisions_and_duplicates() {
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/", b"x" as &[u8])]).err(),
            Some(FsError::InvalidPath)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a", b"file" as &[u8]), ("/a/b", b"child")]).err(),
            Some(FsError::NotADirectory)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a/b", b"child" as &[u8]), ("/a", b"file")]).err(),
            Some(FsError::AlreadyExists)
        );
        assert_eq!(
            StaticTreeBackend::from_assets(&[("/a", b"1" as &[u8]), ("/a", b"2")]).err(),
            Some(FsError::AlreadyExists)
        );
    }
}
