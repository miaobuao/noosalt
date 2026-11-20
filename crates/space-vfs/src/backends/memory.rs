use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use net_transport::ScopedFuture;

use crate::{VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat};

#[derive(Clone, Debug)]
enum MemNode {
    Dir,
    File(Vec<u8>),
}

/// Thread-safe in-memory VFS backend for `/out` sandboxed builds and tests.
pub struct MemoryBackend {
    nodes: RwLock<BTreeMap<VfsPath, MemNode>>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    pub fn new() -> Self {
        let mut map = BTreeMap::new();
        map.insert(VfsPath::root(), MemNode::Dir);
        Self {
            nodes: RwLock::new(map),
        }
    }

    pub fn export_files(&self) -> Result<BTreeMap<String, Vec<u8>>, VfsError> {
        let nodes = self
            .nodes
            .read()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let mut out = BTreeMap::new();
        for (path, node) in nodes.iter() {
            if let MemNode::File(bytes) = node {
                let rel = path.as_str().trim_start_matches('/').to_owned();
                out.insert(rel, bytes.clone());
            }
        }
        Ok(out)
    }

    fn node_kind(path: &VfsPath, node: &MemNode) -> VfsNodeKind {
        match node {
            MemNode::Dir => VfsNodeKind::Directory,
            MemNode::File(_) if path.as_str().ends_with(".noocrdt") => VfsNodeKind::CrdtDoc,
            MemNode::File(_) => VfsNodeKind::File,
        }
    }
}

impl VfsBackend for MemoryBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            let nodes = self
                .nodes
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get(path).ok_or(VfsError::NotFound)?;
            let size = match node {
                MemNode::Dir => 0,
                MemNode::File(b) => b.len() as u64,
            };
            Ok(VfsStat {
                path: path.clone(),
                kind: Self::node_kind(path, node),
                size,
                readonly: false,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let nodes = self
                .nodes
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get(path).ok_or(VfsError::NotFound)?;
            if !matches!(node, MemNode::Dir) {
                return Err(VfsError::NotADirectory);
            }
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for (candidate, child) in nodes.iter() {
                if let Some(rel) = candidate.strip_prefix(path)
                    && let Some(first) = rel.segments().next()
                    && rel.segments().count() == 1
                    && seen.insert(first.to_owned())
                {
                    let size = match child {
                        MemNode::Dir => 0,
                        MemNode::File(b) => b.len() as u64,
                    };
                    out.push(VfsDirEntry {
                        name: first.to_owned(),
                        kind: Self::node_kind(candidate, child),
                        size,
                        readonly: false,
                        resource_hex: None,
                        entry_hex: None,
                    });
                }
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let nodes = self
                .nodes
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get(path).ok_or(VfsError::NotFound)?;
            match node {
                MemNode::Dir => Err(VfsError::IsADirectory),
                MemNode::File(bytes) => Ok(bytes.clone()),
            }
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
            let parent = path.parent().ok_or(VfsError::InvalidPath)?;
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            match nodes.get(&parent) {
                Some(MemNode::Dir) => {}
                Some(MemNode::File(_)) => return Err(VfsError::NotADirectory),
                None => return Err(VfsError::NotFound),
            }
            if matches!(nodes.get(path), Some(MemNode::Dir)) {
                return Err(VfsError::IsADirectory);
            }
            nodes.insert(path.clone(), MemNode::File(data.to_vec()));
            Ok(())
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::AlreadyExists);
            }
            let parent = path.parent().ok_or(VfsError::InvalidPath)?;
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            match nodes.get(&parent) {
                Some(MemNode::Dir) => {}
                Some(MemNode::File(_)) => return Err(VfsError::NotADirectory),
                None => return Err(VfsError::NotFound),
            }
            if nodes.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            nodes.insert(path.clone(), MemNode::Dir);
            Ok(())
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get(path).ok_or(VfsError::NotFound)?;
            if matches!(node, MemNode::Dir)
                && nodes
                    .keys()
                    .any(|k| k != path && k.strip_prefix(path).is_some())
            {
                return Err(VfsError::InvalidInput("directory not empty".into()));
            }
            nodes.remove(path);
            Ok(())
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
            let to_parent = to.parent().ok_or(VfsError::InvalidPath)?;
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            if !matches!(nodes.get(&to_parent), Some(MemNode::Dir)) {
                return Err(VfsError::NotFound);
            }
            let _ = nodes.get(from).ok_or(VfsError::NotFound)?;
            if to.strip_prefix(from).is_some() {
                return Err(VfsError::InvalidPath);
            }
            let moving: Vec<(VfsPath, MemNode)> = nodes
                .iter()
                .filter_map(|(k, v)| k.strip_prefix(from).map(|rel| (rel, v.clone())))
                .collect();
            for (rel, _) in &moving {
                let old_path = if rel.is_root() {
                    from.clone()
                } else {
                    from.join(rel.as_str().trim_start_matches('/'))?
                };
                nodes.remove(&old_path);
            }
            for (rel, val) in moving {
                let new_path = if rel.is_root() {
                    to.clone()
                } else {
                    to.join(rel.as_str().trim_start_matches('/'))?
                };
                nodes.insert(new_path, val);
            }
            Ok(())
        })
    }
}
