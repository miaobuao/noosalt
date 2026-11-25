use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsLogEvent, VfsLogMutationOp,
    VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath, VfsStat, VfsWritePolicy,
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
    AppendLog {
        events: Vec<VfsLogEvent>,
        write_policy: VfsWritePolicy,
    },
}

impl MemNode {
    fn write_policy(&self) -> VfsWritePolicy {
        match self {
            Self::Dir { write_policy }
            | Self::File { write_policy, .. }
            | Self::AppendLog { write_policy, .. } => *write_policy,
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

    fn node_kind(node: &MemNode) -> VfsNodeKind {
        match node {
            MemNode::Dir { .. } => VfsNodeKind::Directory,
            MemNode::File { .. } => VfsNodeKind::File,
            MemNode::AppendLog { .. } => VfsNodeKind::AppendLog,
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
            Some(MemNode::File { .. } | MemNode::AppendLog { .. }) => {
                return Err(VfsError::NotADirectory);
            }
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
            Some(MemNode::File { .. } | MemNode::AppendLog { .. }) => {
                return Err(VfsError::NotADirectory);
            }
            None => return Err(VfsError::NotFound),
        };
        let write_policy = match nodes.get(path) {
            Some(MemNode::Dir { .. }) => return Err(VfsError::IsADirectory),
            Some(MemNode::AppendLog { .. }) => return Err(VfsError::Unsupported),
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
                MemNode::AppendLog { events, .. } => events.len() as u64,
            };
            Ok(VfsStat {
                path: path.clone(),
                kind: Self::node_kind(node),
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
                        MemNode::AppendLog { events, .. } => events.len() as u64,
                    };
                    out.push(VfsDirEntry {
                        name: first.to_owned(),
                        kind: Self::node_kind(child),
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
                MemNode::AppendLog { .. } => Err(VfsError::Unsupported),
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

    fn create_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _flags: u8,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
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
                Some(_) => return Err(VfsError::NotADirectory),
                None => return Err(VfsError::NotFound),
            };
            if nodes.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            nodes.insert(
                path.clone(),
                MemNode::AppendLog {
                    events: Vec::new(),
                    write_policy: parent_policy,
                },
            );
            Ok(())
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a VfsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        Box::pin(async move {
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get_mut(path).ok_or(VfsError::NotFound)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(VfsError::Unsupported);
            };
            let seq = events.len() as u64;
            let nonce_hex = format!("{seq:064x}");
            let ev = VfsLogEvent {
                subkey_owner_hex: "00".repeat(32),
                subkey_nonce_hex: nonce_hex.clone(),
                subkey_id_hex: nonce_hex.clone(),
                author_user_hex: "00".repeat(32),
                storage_epoch: 0,
                latest_record_hex: nonce_hex.clone(),
                active_record_hexes: vec![nonce_hex],
                body: Some(body.to_vec()),
                redacted: false,
                has_conflict: false,
            };
            events.push(ev.clone());
            Ok(ev)
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _owner_hex: &'a str,
        nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        Box::pin(async move {
            let mut nodes = self
                .nodes
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get_mut(path).ok_or(VfsError::NotFound)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(VfsError::Unsupported);
            };
            let ev = events
                .iter_mut()
                .find(|e| e.subkey_nonce_hex == nonce_hex || e.subkey_id_hex == nonce_hex)
                .ok_or(VfsError::NotFound)?;
            match op {
                VfsLogMutationOp::Edit(new_body) => {
                    if !ev.redacted {
                        ev.body = Some(new_body);
                    }
                }
                VfsLogMutationOp::Redact => {
                    ev.redacted = true;
                    ev.body = None;
                }
            }
            Ok(ev.latest_record_hex.clone())
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a VfsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        Box::pin(async move {
            let nodes = self
                .nodes
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = nodes.get(path).ok_or(VfsError::NotFound)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(VfsError::Unsupported);
            };
            let lim = usize::try_from(limit).unwrap_or(usize::MAX).max(1);
            let mut ordered: Vec<VfsLogEvent> = events.clone();
            if direction == VfsLogReadDirection::Backward {
                ordered.reverse();
            }
            let start = match cursor {
                Some(c) => ordered
                    .iter()
                    .position(|e| e.subkey_id_hex == c || e.latest_record_hex == c)
                    .map_or(0, |idx| idx + 1),
                None => 0,
            };
            let slice: Vec<VfsLogEvent> = ordered.into_iter().skip(start).take(lim + 1).collect();
            let has_more = slice.len() > lim;
            let page_events: Vec<VfsLogEvent> = slice.into_iter().take(lim).collect();
            let next_cursor = if has_more {
                page_events.last().map(|e| e.subkey_id_hex.clone())
            } else {
                None
            };
            Ok(VfsLogReadPage {
                events: page_events,
                next_cursor,
            })
        })
    }
}
