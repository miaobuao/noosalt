use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::{
    FsBackend, FsBackendWatchEvent, FsDirEntry, FsError, FsLogEvent, FsLogEventContent, FsLogFlags,
    FsLogMutationOp, FsLogReadDirection, FsLogReadPage, FsNodeKind, FsPath, FsReadChunk, FsSegment,
    FsStat, FsWatchCallback, FsWatchGuard, FsWritePolicy, ScopedFuture,
};

#[derive(Clone, Debug)]
struct MemDir {
    write_policy: FsWritePolicy,
    children: BTreeMap<FsSegment, MemNode>,
}

impl MemDir {
    fn new(write_policy: FsWritePolicy) -> Self {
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
        write_policy: FsWritePolicy,
    },
    AppendLog {
        events: Vec<FsLogEvent>,
        write_policy: FsWritePolicy,
    },
}

impl MemNode {
    fn kind(&self) -> FsNodeKind {
        match self {
            Self::Dir(_) => FsNodeKind::Directory,
            Self::File { .. } => FsNodeKind::File,
            Self::AppendLog { .. } => FsNodeKind::AppendLog,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::Dir(_) => 0,
            Self::File { bytes, .. } => bytes.len() as u64,
            Self::AppendLog { events, .. } => events.len() as u64,
        }
    }

    fn write_policy(&self) -> FsWritePolicy {
        match self {
            Self::Dir(d) => d.write_policy,
            Self::File { write_policy, .. } | Self::AppendLog { write_policy, .. } => *write_policy,
        }
    }
}

struct MemWatcher {
    path: FsPath,
    recursive: bool,
    on_event: FsWatchCallback,
}

struct MemWatchGuard {
    id: u64,
    watchers: Weak<Mutex<BTreeMap<u64, MemWatcher>>>,
}

impl Drop for MemWatchGuard {
    fn drop(&mut self) {
        if let Some(map) = self.watchers.upgrade()
            && let Ok(mut guard) = map.lock()
        {
            guard.remove(&self.id);
        }
    }
}

impl FsWatchGuard for MemWatchGuard {
    fn is_alive(&self) -> bool {
        self.watchers.strong_count() > 0
    }
}

/// Thread-safe in-memory FS backend for `/out` sandboxed builds and tests.
/// Stored as a recursive directory tree so files/logs structurally cannot own orphaned children.
pub struct MemoryBackend {
    root: RwLock<MemDir>,
    watchers: Arc<Mutex<BTreeMap<u64, MemWatcher>>>,
    next_watcher: AtomicU64,
    used_bytes: AtomicU64,
    max_total_bytes: Option<u64>,
    max_file_bytes: Option<u64>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self {
            root: RwLock::new(MemDir::new(FsWritePolicy::DomainEditors)),
            watchers: Arc::new(Mutex::new(BTreeMap::new())),
            next_watcher: AtomicU64::new(1),
            used_bytes: AtomicU64::new(0),
            max_total_bytes: None,
            max_file_bytes: None,
        }
    }

    pub fn with_limits(max_total_bytes: u64, max_file_bytes: u64) -> Self {
        Self {
            root: RwLock::new(MemDir::new(FsWritePolicy::DomainEditors)),
            watchers: Arc::new(Mutex::new(BTreeMap::new())),
            next_watcher: AtomicU64::new(1),
            used_bytes: AtomicU64::new(0),
            max_total_bytes: Some(max_total_bytes),
            max_file_bytes: Some(max_file_bytes),
        }
    }

    fn notify_path_changed(&self, changed: &FsPath) {
        let callbacks: Vec<FsWatchCallback> = match self.watchers.lock() {
            Ok(guard) => guard
                .values()
                .filter(|w| {
                    changed == &w.path
                        || (w.recursive && changed.strip_prefix(&w.path).is_some())
                        || (!w.recursive && changed.parent().as_ref() == Some(&w.path))
                })
                .map(|w| Arc::clone(&w.on_event))
                .collect(),
            Err(_) => Vec::new(),
        };
        for cb in callbacks {
            cb(FsBackendWatchEvent {
                rel_path: changed.clone(),
                lagged: false,
            });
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

    pub fn export_files(&self) -> Result<BTreeMap<String, Vec<u8>>, FsError> {
        let root = self
            .root
            .read()
            .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
        let mut out = BTreeMap::new();
        Self::export_dir(&root, "", &mut out);
        Ok(out)
    }

    fn get_node<'a>(root: &'a MemDir, path: &FsPath) -> Result<&'a MemNode, FsError> {
        let mut segments = path.segments();
        let Some(first) = segments.next() else {
            return Err(FsError::IsADirectory);
        };
        let mut cur = root.children.get(first).ok_or(FsError::NotFound)?;
        for seg in segments {
            match cur {
                MemNode::Dir(dir) => {
                    cur = dir.children.get(seg).ok_or(FsError::NotFound)?;
                }
                MemNode::File { .. } | MemNode::AppendLog { .. } => {
                    return Err(FsError::NotFound);
                }
            }
        }
        Ok(cur)
    }

    fn get_node_mut<'a>(root: &'a mut MemDir, path: &FsPath) -> Result<&'a mut MemNode, FsError> {
        let mut segments = path.segments();
        let Some(first) = segments.next() else {
            return Err(FsError::IsADirectory);
        };
        let mut cur = root.children.get_mut(first).ok_or(FsError::NotFound)?;
        for seg in segments {
            match cur {
                MemNode::Dir(dir) => {
                    cur = dir.children.get_mut(seg).ok_or(FsError::NotFound)?;
                }
                MemNode::File { .. } | MemNode::AppendLog { .. } => {
                    return Err(FsError::NotFound);
                }
            }
        }
        Ok(cur)
    }

    fn get_dir<'a>(root: &'a MemDir, path: &FsPath) -> Result<&'a MemDir, FsError> {
        if path.is_root() {
            return Ok(root);
        }
        match Self::get_node(root, path)? {
            MemNode::Dir(dir) => Ok(dir),
            MemNode::File { .. } | MemNode::AppendLog { .. } => Err(FsError::NotADirectory),
        }
    }

    fn get_parent_dir_mut<'a>(
        root: &'a mut MemDir,
        path: &FsPath,
    ) -> Result<(&'a mut MemDir, FsSegment), FsError> {
        let leaf = path.file_segment().ok_or(FsError::InvalidPath)?;
        let parent_path = path.parent().ok_or(FsError::InvalidPath)?;
        let mut cur = root;
        for seg in parent_path.segments() {
            match cur.children.get_mut(seg) {
                Some(MemNode::Dir(sub)) => cur = sub,
                Some(MemNode::File { .. } | MemNode::AppendLog { .. }) => {
                    return Err(FsError::NotADirectory);
                }
                None => return Err(FsError::NotFound),
            }
        }
        Ok((cur, leaf))
    }

    fn mkdir_inner(&self, path: &FsPath, policy: Option<FsWritePolicy>) -> Result<(), FsError> {
        if path.is_root() {
            return Err(FsError::AlreadyExists);
        }
        let mut root = self
            .root
            .write()
            .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
        let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
        if parent.children.contains_key(&leaf) {
            return Err(FsError::AlreadyExists);
        }
        let effective = policy.unwrap_or(parent.write_policy);
        parent
            .children
            .insert(leaf, MemNode::Dir(MemDir::new(effective)));
        drop(root);
        self.notify_path_changed(path);
        Ok(())
    }

    fn write_inner(
        &self,
        path: &FsPath,
        data: &[u8],
        policy: Option<FsWritePolicy>,
    ) -> Result<(), FsError> {
        if path.is_root() {
            return Err(FsError::IsADirectory);
        }
        let new_len = data.len() as u64;
        if let Some(limit) = self.max_file_bytes
            && new_len > limit
        {
            return Err(FsError::InvalidInput(format!(
                "file size {new_len} exceeds memory backend limit of {limit} bytes"
            )));
        }
        let mut root = self
            .root
            .write()
            .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
        let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
        let parent_policy = parent.write_policy;
        let (write_policy, prev_len) = match parent.children.get(&leaf) {
            Some(MemNode::Dir(_)) => return Err(FsError::IsADirectory),
            Some(MemNode::AppendLog { .. }) => return Err(FsError::Unsupported),
            Some(MemNode::File {
                bytes,
                write_policy,
            }) => {
                if let Some(requested) = policy
                    && requested != *write_policy
                {
                    return Err(FsError::PermissionDenied);
                }
                (*write_policy, bytes.len() as u64)
            }
            None => (policy.unwrap_or(parent_policy), 0),
        };
        let cur_used = self.used_bytes.load(Ordering::Relaxed);
        let next_used = cur_used.saturating_sub(prev_len).saturating_add(new_len);
        if let Some(max_total) = self.max_total_bytes
            && next_used > max_total
        {
            return Err(FsError::InvalidInput(format!(
                "memory backend total size limit of {max_total} bytes exceeded"
            )));
        }
        parent.children.insert(
            leaf,
            MemNode::File {
                bytes: data.to_vec(),
                write_policy,
            },
        );
        self.used_bytes.store(next_used, Ordering::Relaxed);
        drop(root);
        self.notify_path_changed(path);
        Ok(())
    }
}

impl FsBackend for MemoryBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            let root = self
                .root
                .read()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::Directory,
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
            Ok(FsStat {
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
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            let root = self
                .root
                .read()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let dir = Self::get_dir(&root, path)?;
            let out = dir
                .children
                .iter()
                .map(|(name, child)| FsDirEntry {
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

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            let root = self
                .root
                .read()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            match Self::get_node(&root, path)? {
                MemNode::Dir(_) => Err(FsError::IsADirectory),
                MemNode::AppendLog { .. } => Err(FsError::Unsupported),
                MemNode::File { bytes, .. } => Ok(bytes.clone()),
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
            let root = self
                .root
                .read()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            match Self::get_node(&root, path)? {
                MemNode::Dir(_) => Err(FsError::IsADirectory),
                MemNode::AppendLog { .. } => Err(FsError::Unsupported),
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
                    FsReadChunk::new(bytes[start..end].to_vec(), total_size, end >= bytes.len())
                }
            }
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.write_inner(path, data, None) })
    }

    fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.mkdir_inner(path, None) })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move { self.mkdir_inner(path, Some(policy)) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            self.write_inner(path, data, Some(policy))?;
            Ok(None)
        })
    }

    fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::PermissionDenied);
            }
            let mut root = self
                .root
                .write()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
            match parent.children.get(&leaf) {
                None => return Err(FsError::NotFound),
                Some(MemNode::Dir(sub)) if !sub.children.is_empty() => {
                    return Err(FsError::InvalidInput("directory not empty".into()));
                }
                Some(_) => {}
            }
            if let Some(MemNode::File { bytes, .. }) = parent.children.remove(&leaf) {
                let prev = self.used_bytes.load(Ordering::Relaxed);
                self.used_bytes
                    .store(prev.saturating_sub(bytes.len() as u64), Ordering::Relaxed);
            }
            drop(root);
            self.notify_path_changed(path);
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FsPath,
        to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if from.is_root() || to.is_root() {
                return Err(FsError::InvalidPath);
            }
            if from == to {
                return Ok(());
            }
            if to.strip_prefix(from).is_some() {
                return Err(FsError::InvalidPath);
            }
            let mut root = self
                .root
                .write()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            // Validate destination parent exists and destination is not an incompatible/non-empty dir.
            let to_parent = to.parent().ok_or(FsError::InvalidPath)?;
            let to_leaf = to.file_segment().ok_or(FsError::InvalidPath)?;
            let src_is_dir = matches!(Self::get_node(&root, from)?, MemNode::Dir(_));
            let dst_parent_dir = match Self::get_dir(&root, &to_parent) {
                Ok(d) => d,
                Err(FsError::NotADirectory) => return Err(FsError::NotFound),
                Err(e) => return Err(e),
            };
            match dst_parent_dir.children.get(&to_leaf) {
                Some(MemNode::Dir(existing_dir)) => {
                    if !src_is_dir {
                        return Err(FsError::IsADirectory);
                    }
                    if !existing_dir.children.is_empty() {
                        return Err(FsError::InvalidInput("directory not empty".into()));
                    }
                }
                Some(MemNode::File { .. } | MemNode::AppendLog { .. }) if src_is_dir => {
                    return Err(FsError::NotADirectory);
                }
                _ => {}
            }
            // Detach source subtree and re-attach atomically at destination.
            let (from_parent, from_leaf) = Self::get_parent_dir_mut(&mut root, from)?;
            let node = from_parent
                .children
                .remove(&from_leaf)
                .ok_or(FsError::NotFound)?;
            let (to_parent_mut, to_leaf) = Self::get_parent_dir_mut(&mut root, to)?;
            if let Some(MemNode::File { bytes, .. }) = to_parent_mut.children.insert(to_leaf, node)
            {
                let prev = self.used_bytes.load(Ordering::Relaxed);
                self.used_bytes
                    .store(prev.saturating_sub(bytes.len() as u64), Ordering::Relaxed);
            }
            drop(root);
            self.notify_path_changed(from);
            self.notify_path_changed(to);
            Ok(())
        })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a FsPath,
        _flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::AlreadyExists);
            }
            let mut root = self
                .root
                .write()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let (parent, leaf) = Self::get_parent_dir_mut(&mut root, path)?;
            if parent.children.contains_key(&leaf) {
                return Err(FsError::AlreadyExists);
            }
            let parent_policy = parent.write_policy;
            parent.children.insert(
                leaf,
                MemNode::AppendLog {
                    events: Vec::new(),
                    write_policy: parent_policy,
                },
            );
            drop(root);
            self.notify_path_changed(path);
            Ok(())
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        Box::pin(async move {
            let mut root = self
                .root
                .write()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node_mut(&mut root, path)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(FsError::Unsupported);
            };
            let seq = events.len() as u64;
            let nonce_hex = format!("{seq:064x}");
            let ev = FsLogEvent {
                subkey_owner_hex: "00".repeat(32),
                subkey_nonce_hex: nonce_hex.clone(),
                subkey_id_hex: nonce_hex.clone(),
                author_user_hex: "00".repeat(32),
                latest_causal_height: seq,
                latest_record_hex: nonce_hex.clone(),
                active_record_hexes: vec![nonce_hex],
                content: FsLogEventContent::Active(body.to_vec()),
            };
            events.push(ev.clone());
            drop(root);
            self.notify_path_changed(path);
            Ok(ev)
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        _owner_hex: &'a str,
        nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            let mut root = self
                .root
                .write()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node_mut(&mut root, path)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(FsError::Unsupported);
            };
            let ev = events
                .iter_mut()
                .find(|e| e.subkey_nonce_hex == nonce_hex || e.subkey_id_hex == nonce_hex)
                .ok_or(FsError::NotFound)?;
            match op {
                FsLogMutationOp::Edit(new_body) => {
                    if !ev.is_redacted() {
                        ev.latest_causal_height = ev.latest_causal_height.saturating_add(1);
                        ev.content = FsLogEventContent::Active(new_body);
                    }
                }
                FsLogMutationOp::Redact => {
                    ev.latest_causal_height = ev.latest_causal_height.saturating_add(1);
                    ev.content = FsLogEventContent::Redacted;
                }
            }
            let record_hex = ev.latest_record_hex.clone();
            drop(root);
            self.notify_path_changed(path);
            Ok(record_hex)
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        Box::pin(async move {
            let root = self
                .root
                .read()
                .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
            let node = Self::get_node(&root, path)?;
            let MemNode::AppendLog { events, .. } = node else {
                return Err(FsError::Unsupported);
            };
            let lim = usize::try_from(limit).unwrap_or(usize::MAX).max(1);
            let mut page_events: Vec<FsLogEvent> = Vec::with_capacity(lim.min(events.len()));
            let has_more = match direction {
                FsLogReadDirection::Forward => {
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
                FsLogReadDirection::Backward => {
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
            Ok(FsLogReadPage {
                events: page_events,
                next_cursor,
            })
        })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            {
                let root = self
                    .root
                    .read()
                    .map_err(|_| FsError::Backend("memory lock poisoned".into()))?;
                if !path.is_root() {
                    let _ = Self::get_node(&root, path)?;
                }
            }
            let id = self.next_watcher.fetch_add(1, Ordering::Relaxed);
            let mut guard = self
                .watchers
                .lock()
                .map_err(|_| FsError::Backend("memory watcher lock poisoned".into()))?;
            guard.insert(
                id,
                MemWatcher {
                    path: path.clone(),
                    recursive,
                    on_event,
                },
            );
            Ok(Box::new(MemWatchGuard {
                id,
                watchers: Arc::downgrade(&self.watchers),
            }) as Box<dyn FsWatchGuard>)
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rename_file_onto_non_empty_dir_is_rejected_without_orphaning_children() {
        let mem = MemoryBackend::new();
        mem.mkdir(&FsPath::parse("/d").unwrap()).await.unwrap();
        mem.write(&FsPath::parse("/d/child").unwrap(), b"keep")
            .await
            .unwrap();
        mem.write(&FsPath::parse("/f").unwrap(), b"file")
            .await
            .unwrap();

        assert_eq!(
            mem.rename(&FsPath::parse("/f").unwrap(), &FsPath::parse("/d").unwrap(),)
                .await,
            Err(FsError::IsADirectory)
        );
        assert_eq!(
            mem.read(&FsPath::parse("/d/child").unwrap()).await.unwrap(),
            b"keep"
        );
        assert_eq!(
            mem.read(&FsPath::parse("/f").unwrap()).await.unwrap(),
            b"file"
        );
    }
}
