use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat, VfsWritePolicy,
};

#[derive(Clone, Debug)]
enum MemNode {
    Dir {
        write_policy: VfsWritePolicy,
    },
    File {
        bytes: Vec<u8>,
        write_policy: VfsWritePolicy,
    },
}

impl MemNode {
    fn write_policy(&self) -> VfsWritePolicy {
        match self {
            Self::Dir { write_policy } | Self::File { write_policy, .. } => *write_policy,
        }
    }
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
        map.insert(
            VfsPath::root(),
            MemNode::Dir {
                write_policy: VfsWritePolicy::DomainEditors,
            },
        );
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
            if let MemNode::File { bytes, .. } = node {
                let rel = path.as_str().trim_start_matches('/').to_owned();
                out.insert(rel, bytes.clone());
            }
        }
        Ok(out)
    }

    fn node_kind(path: &VfsPath, node: &MemNode) -> VfsNodeKind {
        match node {
            MemNode::Dir { .. } => VfsNodeKind::Directory,
            MemNode::File { .. } if path.as_str().ends_with(".noocrdt") => VfsNodeKind::CrdtDoc,
            MemNode::File { .. } => VfsNodeKind::File,
        }
    }

    fn mkdir_inner(&self, path: &VfsPath, policy: Option<VfsWritePolicy>) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::AlreadyExists);
        }
        let parent = path.parent().ok_or(VfsError::InvalidPath)?;
        let mut nodes = self
            .nodes
            .write()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let parent_policy = match nodes.get(&parent) {
            Some(MemNode::Dir { write_policy }) => *write_policy,
            Some(MemNode::File { .. }) => return Err(VfsError::NotADirectory),
            None => return Err(VfsError::NotFound),
        };
        if nodes.contains_key(path) {
            return Err(VfsError::AlreadyExists);
        }
        nodes.insert(
            path.clone(),
            MemNode::Dir {
                write_policy: policy.unwrap_or(parent_policy),
            },
        );
        Ok(())
    }

    fn write_inner(
        &self,
        path: &VfsPath,
        data: &[u8],
        policy: Option<VfsWritePolicy>,
    ) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::IsADirectory);
        }
        let parent = path.parent().ok_or(VfsError::InvalidPath)?;
        let mut nodes = self
            .nodes
            .write()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let parent_policy = match nodes.get(&parent) {
            Some(MemNode::Dir { write_policy }) => *write_policy,
            Some(MemNode::File { .. }) => return Err(VfsError::NotADirectory),
            None => return Err(VfsError::NotFound),
        };
        let write_policy = match nodes.get(path) {
            Some(MemNode::Dir { .. }) => return Err(VfsError::IsADirectory),
            Some(MemNode::File { write_policy, .. }) => {
                if let Some(requested) = policy
                    && requested != *write_policy
                {
                    return Err(VfsError::PermissionDenied);
                }
                *write_policy
            }
            None => policy.unwrap_or(parent_policy),
        };
        nodes.insert(
            path.clone(),
            MemNode::File {
                bytes: data.to_vec(),
                write_policy,
            },
        );
        Ok(())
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
                MemNode::Dir { .. } => 0,
                MemNode::File { bytes, .. } => bytes.len() as u64,
            };
            Ok(VfsStat {
                path: path.clone(),
                kind: Self::node_kind(path, node),
                size,
                readonly: false,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: Some(node.write_policy()),
                creator_user_hex: None,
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
            if !matches!(node, MemNode::Dir { .. }) {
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
                        MemNode::Dir { .. } => 0,
                        MemNode::File { bytes, .. } => bytes.len() as u64,
                    };
                    out.push(VfsDirEntry {
                        name: first.to_owned(),
                        kind: Self::node_kind(candidate, child),
                        size,
                        readonly: false,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: Some(child.write_policy()),
                        creator_user_hex: None,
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
                MemNode::Dir { .. } => Err(VfsError::IsADirectory),
                MemNode::File { bytes, .. } => Ok(bytes.clone()),
            }
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.write_inner(path, data, None) })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.mkdir_inner(path, None) })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.mkdir_inner(path, Some(policy)) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            self.write_inner(path, data, Some(policy))?;
            Ok(None)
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
            if matches!(node, MemNode::Dir { .. })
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
            if !matches!(nodes.get(&to_parent), Some(MemNode::Dir { .. })) {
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
