use std::collections::BTreeMap;
use std::sync::RwLock;

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsLogEvent, VfsLogEventContent, VfsLogFlags,
    VfsLogMutationOp, VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath, VfsReadChunk,
    VfsSegment, VfsStat, VfsWritePolicy,
};

#[derive(Clone, Debug)]
struct MemDir {
    write_policy: VfsWritePolicy,
    children: BTreeMap<VfsSegment, MemNode>,
}

impl MemDir {
    fn new(write_policy: VfsWritePolicy) -> Self {
        Self {
            write_policy,
            children: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
enum MemNode {
    Dir(MemDir),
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
    fn kind(&self) -> VfsNodeKind {
        match self {
            Self::Dir(_) => VfsNodeKind::Directory,
            Self::File { .. } => VfsNodeKind::File,
            Self::AppendLog { .. } => VfsNodeKind::AppendLog,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::Dir(_) => 0,
            Self::File { bytes, .. } => bytes.len() as u64,
            Self::AppendLog { events, .. } => events.len() as u64,
        }
    }

    fn write_policy(&self) -> VfsWritePolicy {
        match self {
            Self::Dir(d) => d.write_policy,
            Self::File { write_policy, .. } | Self::AppendLog { write_policy, .. } => *write_policy,
        }
    }
}

/// Thread-safe in-memory VFS backend for `/out` sandboxed builds and tests.
/// Stored as a recursive directory tree so files/logs structurally cannot own orphaned children.
pub struct MemoryBackend {
    root: RwLock<MemDir>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self {
            root: RwLock::new(MemDir::new(VfsWritePolicy::DomainEditors)),
        }
    }

    fn export_dir(dir: &MemDir, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
        for (seg, node) in &dir.children {
            let rel = if prefix.is_empty() {
                seg.as_str().to_owned()
            } else {
                format!("{prefix}/{}", seg.as_str())
            };
            match node {
                MemNode::Dir(sub) => Self::export_dir(sub, &rel, out),
                MemNode::File { bytes, .. } => {
                    out.insert(rel, bytes.clone());
                }
                MemNode::AppendLog { .. } => {}
            }
        }
    }

    pub fn export_files(&self) -> Result<BTreeMap<String, Vec<u8>>, VfsError> {
        let root = self
            .root
            .read()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let mut out = BTreeMap::new();
        Self::export_dir(&root, "", &mut out);
        Ok(out)
    }

    fn get_node<'a>(root: &'a MemDir, path: &VfsPath) -> Result<&'a MemNode, VfsError> {
        let mut segments = path.segments();
        let Some(first) = segments.next() else {
            return Err(VfsError::IsADirectory);
        };
        let mut cur = root.children.get(first).ok_or(VfsError::NotFound)?;
        for seg in segments {
            match cur {
                MemNode::Dir(dir) => {
                    cur = dir.children.get(seg).ok_or(VfsError::NotFound)?;
                }
                MemNode::File { .. } | MemNode::AppendLog { .. } => {
                    return Err(VfsError::NotFound);
                }
            }
        }
        Ok(cur)
    }

    fn get_node_mut<'a>(root: &'a mut MemDir, path: &VfsPath) -> Result<&'a mut MemNode, VfsError> {
        let mut segments = path.segments();
        let Some(first) = segments.next() else {
            return Err(VfsError::IsADirectory);
        };
        let mut cur = root.children.get_mut(first).ok_or(VfsError::NotFound)?;
        for seg in segments {
            match cur {
                MemNode::Dir(dir) => {
                    cur = dir.children.get_mut(seg).ok_or(VfsError::NotFound)?;
                }
                MemNode::File { .. } | MemNode::AppendLog { .. } => {
                    return Err(VfsError::NotFound);
                }
            }
        }
        Ok(cur)
    }

    fn get_dir<'a>(root: &'a MemDir, path: &VfsPath) -> Result<&'a MemDir, VfsError> {
        if path.is_root() {
            return Ok(root);
        }
        match Self::get_node(root, path)? {
            MemNode::Dir(dir) => Ok(dir),
            MemNode::File { .. } | MemNode::AppendLog { .. } => Err(VfsError::NotADirectory),
        }
    }

    fn get_parent_dir_mut<'a>(
        root: &'a mut MemDir,
        path: &VfsPath,
    ) -> Result<(&'a mut MemDir, VfsSegment), VfsError> {
        let leaf = path.file_segment().ok_or(VfsError::InvalidPath)?;
        let parent_path = path.parent().ok_or(VfsError::InvalidPath)?;
        let mut cur = root;
        for seg in parent_path.segments() {
            match cur.children.get_mut(seg) {
                Some(MemNode::Dir(sub)) => cur = sub,
                Some(MemNode::File { .. } | MemNode::AppendLog { .. }) => {
                    return Err(VfsError::NotADirectory);
                }
                None => return Err(VfsError::NotFound),
            }
        }
        Ok((cur, leaf))
    }

    fn mkdir_inner(&self, path: &VfsPath, policy: Option<VfsWritePolicy>) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::AlreadyExists);
        }
        let mut root = self
            .root
            .write()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
        if parent.children.contains_key(&leaf) {
            return Err(VfsError::AlreadyExists);
        }
        let effective = policy.unwrap_or(parent.write_policy);
        parent
            .children
            .insert(leaf, MemNode::Dir(MemDir::new(effective)));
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
        let mut root = self
            .root
            .write()
            .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
        let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
        let parent_policy = parent.write_policy;
        let write_policy = match parent.children.get(&leaf) {
            Some(MemNode::Dir(_)) => return Err(VfsError::IsADirectory),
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
        parent.children.insert(
            leaf,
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
            let root = self
                .root
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Ok(VfsStat {
                    path: path.clone(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: Some(root.write_policy),
                    creator_user_hex: None,
                });
            }
            let node = Self::get_node(&root, path)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: node.kind(),
                size: node.size(),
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
            let root = self
                .root
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let dir = Self::get_dir(&root, path)?;
            let out = dir
                .children
                .iter()
                .map(|(name, child)| VfsDirEntry {
                    name: name.clone(),
                    kind: child.kind(),
                    size: child.size(),
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: Some(child.write_policy()),
                    creator_user_hex: None,
                })
                .collect();
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let root = self
                .root
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            match Self::get_node(&root, path)? {
                MemNode::Dir(_) => Err(VfsError::IsADirectory),
                MemNode::AppendLog { .. } => Err(VfsError::Unsupported),
                MemNode::File { bytes, .. } => Ok(bytes.clone()),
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
            let root = self
                .root
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            match Self::get_node(&root, path)? {
                MemNode::Dir(_) => Err(VfsError::IsADirectory),
                MemNode::AppendLog { .. } => Err(VfsError::Unsupported),
                MemNode::File { bytes, .. } => {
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
                }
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
            let mut root = self
                .root
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
            match parent.children.get(&leaf) {
                None => return Err(VfsError::NotFound),
                Some(MemNode::Dir(sub)) if !sub.children.is_empty() => {
                    return Err(VfsError::InvalidInput("directory not empty".into()));
                }
                Some(_) => {}
            }
            parent.children.remove(&leaf);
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
            if to.strip_prefix(from).is_some() {
                return Err(VfsError::InvalidPath);
            }
            let mut root = self
                .root
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            // Validate destination parent exists and destination is not an incompatible/non-empty dir.
            let to_parent = to.parent().ok_or(VfsError::InvalidPath)?;
            let to_leaf = to.file_segment().ok_or(VfsError::InvalidPath)?;
            let src_is_dir = matches!(Self::get_node(&root, from)?, MemNode::Dir(_));
            let dst_parent_dir = match Self::get_dir(&root, &to_parent) {
                Ok(d) => d,
                Err(VfsError::NotADirectory) => return Err(VfsError::NotFound),
                Err(e) => return Err(e),
            };
            match dst_parent_dir.children.get(&to_leaf) {
                Some(MemNode::Dir(existing_dir)) => {
                    if !src_is_dir {
                        return Err(VfsError::IsADirectory);
                    }
                    if !existing_dir.children.is_empty() {
                        return Err(VfsError::InvalidInput("directory not empty".into()));
                    }
                }
                Some(MemNode::File { .. } | MemNode::AppendLog { .. }) if src_is_dir => {
                    return Err(VfsError::NotADirectory);
                }
                _ => {}
            }
            // Detach source subtree and re-attach atomically at destination.
            let (from_parent, from_leaf) = Self::get_parent_dir_mut(&mut root, from)?;
            let node = from_parent
                .children
                .remove(&from_leaf)
                .ok_or(VfsError::NotFound)?;
            let (to_parent_mut, to_leaf) = Self::get_parent_dir_mut(&mut root, to)?;
            to_parent_mut.children.insert(to_leaf, node);
            Ok(())
        })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _flags: VfsLogFlags,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::AlreadyExists);
            }
            let mut root = self
                .root
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
            if parent.children.contains_key(&leaf) {
                return Err(VfsError::AlreadyExists);
            }
            let parent_policy = parent.write_policy;
            parent.children.insert(
                leaf,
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
            let mut root = self
                .root
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node_mut(&mut root, path)?;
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
                latest_causal_height: seq,
                latest_record_hex: nonce_hex.clone(),
                active_record_hexes: vec![nonce_hex],
                content: VfsLogEventContent::Active(body.to_vec()),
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
            let mut root = self
                .root
                .write()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node_mut(&mut root, path)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(VfsError::Unsupported);
            };
            let ev = events
                .iter_mut()
                .find(|e| e.subkey_nonce_hex == nonce_hex || e.subkey_id_hex == nonce_hex)
                .ok_or(VfsError::NotFound)?;
            match op {
                VfsLogMutationOp::Edit(new_body) => {
                    if !ev.is_redacted() {
                        ev.latest_causal_height = ev.latest_causal_height.saturating_add(1);
                        ev.content = VfsLogEventContent::Active(new_body);
                    }
                }
                VfsLogMutationOp::Redact => {
                    ev.latest_causal_height = ev.latest_causal_height.saturating_add(1);
                    ev.content = VfsLogEventContent::Redacted;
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
            let root = self
                .root
                .read()
                .map_err(|_| VfsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node(&root, path)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(VfsError::Unsupported);
            };
            let lim = usize::try_from(limit).unwrap_or(usize::MAX).max(1);
            let mut page_events: Vec<VfsLogEvent> = Vec::with_capacity(lim.min(events.len()));
            let has_more = match direction {
                VfsLogReadDirection::Forward => {
                    let start = match cursor {
                        Some(c) => events
                            .iter()
                            .position(|e| e.subkey_id_hex == c || e.latest_record_hex == c)
                            .map_or(0, |idx| idx.saturating_add(1)),
                        None => 0,
                    };
                    let mut iter = events.iter().skip(start);
                    for ev in iter.by_ref().take(lim) {
                        page_events.push(ev.clone());
                    }
                    iter.next().is_some()
                }
                VfsLogReadDirection::Backward => {
                    let start = match cursor {
                        Some(c) => events
                            .iter()
                            .rev()
                            .position(|e| e.subkey_id_hex == c || e.latest_record_hex == c)
                            .map_or(0, |idx| idx.saturating_add(1)),
                        None => 0,
                    };
                    let mut iter = events.iter().rev().skip(start);
                    for ev in iter.by_ref().take(lim) {
                        page_events.push(ev.clone());
                    }
                    iter.next().is_some()
                }
            };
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rename_file_onto_non_empty_dir_is_rejected_without_orphaning_children() {
        let mem = MemoryBackend::new();
        mem.mkdir(&VfsPath::parse("/d").unwrap()).await.unwrap();
        mem.write(&VfsPath::parse("/d/child").unwrap(), b"keep")
            .await
            .unwrap();
        mem.write(&VfsPath::parse("/f").unwrap(), b"file")
            .await
            .unwrap();

        assert_eq!(
            mem.rename(
                &VfsPath::parse("/f").unwrap(),
                &VfsPath::parse("/d").unwrap(),
            )
            .await,
            Err(VfsError::IsADirectory)
        );
        assert_eq!(
            mem.read(&VfsPath::parse("/d/child").unwrap())
                .await
                .unwrap(),
            b"keep"
        );
        assert_eq!(
            mem.read(&VfsPath::parse("/f").unwrap()).await.unwrap(),
            b"file"
        );
    }
}
