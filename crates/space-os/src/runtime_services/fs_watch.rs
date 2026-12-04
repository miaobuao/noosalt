use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{AccessDomainId, FabricDataPlane, FabricEvent, ObjectId};
use space_fs::FsPath;

use crate::fs::SpaceFsBackend;
use crate::projectors::NodeKind;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::model::{FsWatchEvent, FsWatchInfo};
use crate::runtime_services::process::{AppProcess, FsAnchorTarget, FsPathAnchor, ProcessManager};
use crate::runtime_services::sys_views::SysWatchTopic;

const MAX_WATCHES_PER_PID: usize = 64;
const MAX_INDEXED_OBJECTS_PER_DOMAIN: usize = 4_096;
const MAX_SEED_DIRS: usize = 256;
const MAX_ANCESTOR_WALK_DEPTH: usize = 64;

#[derive(Clone, Debug)]
enum FsWatchTarget {
    Space(FsPathAnchor),
    Synthetic {
        fs_path: FsPath,
        mount_point: FsPath,
        mount_generation: u64,
        topic: SysWatchTopic,
    },
}

impl FsWatchTarget {
    fn fs_path(&self) -> &FsPath {
        match self {
            Self::Space(anchor) => &anchor.fs_path,
            Self::Synthetic { fs_path, .. } => fs_path,
        }
    }

    fn space_domain(&self) -> Option<AccessDomainId> {
        match self {
            Self::Space(anchor) => Some(anchor.domain()),
            Self::Synthetic { .. } => None,
        }
    }

    fn synthetic_topic(&self) -> Option<SysWatchTopic> {
        match self {
            Self::Space(_) => None,
            Self::Synthetic { topic, .. } => Some(*topic),
        }
    }

    fn is_valid_for(&self, proc_ref: &AppProcess) -> bool {
        match self {
            Self::Space(anchor) => proc_ref.is_anchor_valid(anchor),
            Self::Synthetic {
                fs_path,
                mount_point,
                mount_generation,
                topic,
            } => {
                if proc_ref.namespace.is_invalidated() || !proc_ref.can_read_sys_topic(*topic) {
                    return false;
                }
                proc_ref
                    .namespace
                    .mount_generation_at(fs_path)
                    .is_some_and(|(mp, cur_gen, _)| {
                        &mp == mount_point && cur_gen == *mount_generation
                    })
            }
        }
    }
}

#[derive(Clone, Debug)]
struct FsWatchEntry {
    watch_id: String,
    pid: u64,
    target: FsWatchTarget,
    recursive: bool,
}

#[derive(Clone)]
struct SpaceWatchCandidate {
    watch_id: String,
    pid: u64,
    anchor: FsPathAnchor,
    recursive: bool,
}

#[derive(Default)]
struct DomainParentIndex {
    /// `child_object -> parent_dir_objects`
    parents_of: BTreeMap<ObjectId, BTreeSet<ObjectId>>,
    /// `parent_dir_object -> child_objects`
    children_of: BTreeMap<ObjectId, BTreeSet<ObjectId>>,
    /// Objects already confirmed not to be `core.dir@1` (avoids scanning file/log records on write).
    known_non_dirs: BTreeSet<ObjectId>,
}

impl DomainParentIndex {
    /// Updates `dir -> children` links. Returns `true` if the per-domain index reached its bound
    /// and was cleared (signalling callers to emit an honest `lagged: true` instead of silently
    /// missing events).
    fn update_dir_children(&mut self, dir: ObjectId, children: &[(ObjectId, NodeKind)]) -> bool {
        self.known_non_dirs.remove(&dir);
        if let Some(old_children) = self.children_of.remove(&dir) {
            for old_child in old_children {
                if let Some(parents) = self.parents_of.get_mut(&old_child) {
                    parents.remove(&dir);
                    if parents.is_empty() {
                        self.parents_of.remove(&old_child);
                    }
                }
            }
        }
        let mut overflowed = false;
        if self.parents_of.len() >= MAX_INDEXED_OBJECTS_PER_DOMAIN {
            self.parents_of.clear();
            self.children_of.clear();
            overflowed = true;
        }
        let mut child_set = BTreeSet::new();
        for &(child, kind) in children {
            if kind != NodeKind::Dir {
                self.mark_non_dir(child);
            }
            if self.parents_of.len() >= MAX_INDEXED_OBJECTS_PER_DOMAIN
                && !self.parents_of.contains_key(&child)
            {
                overflowed = true;
                break;
            }
            child_set.insert(child);
            self.parents_of.entry(child).or_default().insert(dir);
        }
        if !child_set.is_empty() {
            self.children_of.insert(dir, child_set);
        }
        overflowed
    }

    fn mark_non_dir(&mut self, obj: ObjectId) {
        if self.known_non_dirs.len() >= MAX_INDEXED_OBJECTS_PER_DOMAIN
            && !self.known_non_dirs.contains(&obj)
        {
            self.known_non_dirs.clear();
        }
        self.known_non_dirs.insert(obj);
    }

    fn is_known_non_dir(&self, obj: ObjectId) -> bool {
        self.known_non_dirs.contains(&obj)
    }

    fn is_direct_child(&self, parent_dirs: &[ObjectId], child: ObjectId) -> bool {
        let Some(parents) = self.parents_of.get(&child) else {
            return false;
        };
        parent_dirs.iter().any(|p| parents.contains(p))
    }

    fn is_descendant_of(&self, ancestor_dirs: &[ObjectId], obj: ObjectId) -> bool {
        let mut frontier = VecDeque::new();
        let mut visited = BTreeSet::new();
        frontier.push_back((obj, 0usize));
        visited.insert(obj);

        while let Some((cur, depth)) = frontier.pop_front() {
            if depth >= MAX_ANCESTOR_WALK_DEPTH {
                continue;
            }
            let Some(parents) = self.parents_of.get(&cur) else {
                continue;
            };
            for &parent in parents {
                if ancestor_dirs.contains(&parent) {
                    return true;
                }
                if visited.insert(parent) {
                    frontier.push_back((parent, depth + 1));
                }
            }
        }
        false
    }

    fn has_known_parent(&self, obj: ObjectId) -> bool {
        self.parents_of.contains_key(&obj)
    }
}

/// Per-node native `fs.watch` registry with lightweight per-domain object->parent-dir indexing,
/// per-mount generation liveness enforcement, event coalescing, and honest `lagged: true` signals.
pub(crate) struct FsWatchRegistry {
    next_seq: AtomicU64,
    watches: Mutex<BTreeMap<String, FsWatchEntry>>,
    parent_index: Mutex<BTreeMap<AccessDomainId, DomainParentIndex>>,
}

impl FsWatchRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            watches: Mutex::new(BTreeMap::new()),
            parent_index: Mutex::new(BTreeMap::new()),
        }
    }

    fn evict_empty_domains(&self) {
        let active_domains: BTreeSet<AccessDomainId> = self
            .watches
            .lock()
            .ok()
            .map(|g| g.values().filter_map(|w| w.target.space_domain()).collect())
            .unwrap_or_default();
        if let Ok(mut idx) = self.parent_index.lock() {
            idx.retain(|dom, _| active_domains.contains(dom));
        }
    }

    async fn seed_dir_subtree(
        &self,
        fabric: &Arc<dyn FabricDataPlane>,
        domain: AccessDomainId,
        root_dirs: &[ObjectId],
        recursive: bool,
    ) -> bool {
        let backend = SpaceFsBackend::for_domain(Arc::clone(fabric), domain);
        let mut queue: VecDeque<ObjectId> = root_dirs.iter().copied().collect();
        let mut visited: BTreeSet<ObjectId> = root_dirs.iter().copied().collect();
        let mut indexed_dirs = 0usize;
        let mut overflowed = false;

        while let Some(dir_obj) = queue.pop_front() {
            if indexed_dirs >= MAX_SEED_DIRS {
                overflowed = true;
                break;
            }
            indexed_dirs = indexed_dirs.saturating_add(1);
            let Ok(Some(children)) = backend.dir_child_objects(dir_obj).await else {
                continue;
            };
            if let Ok(mut idx) = self.parent_index.lock()
                && idx
                    .entry(domain)
                    .or_default()
                    .update_dir_children(dir_obj, &children)
            {
                overflowed = true;
            }
            if recursive {
                for (child_id, kind) in children {
                    if kind == NodeKind::Dir && visited.insert(child_id) {
                        queue.push_back(child_id);
                    }
                }
            }
        }
        overflowed
    }

    pub(crate) async fn register_watch(
        &self,
        fabric: &Arc<dyn FabricDataPlane>,
        proc_ref: &AppProcess,
        fs_path: &FsPath,
        recursive: bool,
    ) -> Result<FsWatchInfo, ClientError> {
        // Pre-check per-PID quota BEFORE doing any async resolution or subtree seeding.
        {
            let guard = self
                .watches
                .lock()
                .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
            let pid_count = guard.values().filter(|w| w.pid == proc_ref.pid).count();
            if pid_count >= MAX_WATCHES_PER_PID {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many active fs.watch handles for process",
                ));
            }
        }

        let target = if let Some(topic) = SysWatchTopic::from_fs_path(fs_path) {
            if proc_ref.namespace.is_invalidated() {
                return Err(ClientError::from_fs(
                    "fs.watch",
                    &space_fs::FsError::SessionInvalidated,
                ));
            }
            if !proc_ref.can_read_sys_topic(topic) {
                return Err(ClientError::from_fs(
                    "fs.watch",
                    &space_fs::FsError::NotFound,
                ));
            }
            let (mount_point, mount_generation, _) = proc_ref
                .namespace
                .mount_generation_at(fs_path)
                .ok_or_else(|| ClientError::from_fs("fs.watch", &space_fs::FsError::NotFound))?;
            FsWatchTarget::Synthetic {
                fs_path: fs_path.clone(),
                mount_point,
                mount_generation,
                topic,
            }
        } else {
            let anchor = proc_ref
                .resolve_path_anchor(fs_path, false, true)
                .await
                .map_err(|e| ClientError::from_fs("fs.watch", &e))?;
            if let FsAnchorTarget::SpaceObject {
                domain,
                ref siblings,
                kind: NodeKind::Dir,
                ..
            } = anchor.target
            {
                let _ = self
                    .seed_dir_subtree(fabric, domain, siblings, recursive)
                    .await;
            }
            FsWatchTarget::Space(anchor)
        };

        let mut rand_bytes = [0u8; 8];
        fabric.fill_random(&mut rand_bytes);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let watch_id = format!("watch-{seq}-{}", hex::encode(rand_bytes));

        let entry = FsWatchEntry {
            watch_id: watch_id.clone(),
            pid: proc_ref.pid,
            target,
            recursive,
        };
        let mut guard = self
            .watches
            .lock()
            .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
        if !entry.target.is_valid_for(proc_ref) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "watch mount was revoked before registration committed",
            ));
        }
        let pid_count = guard.values().filter(|w| w.pid == proc_ref.pid).count();
        if pid_count >= MAX_WATCHES_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::ResourceExhausted,
                "too many active fs.watch handles for process",
            ));
        }
        guard.insert(watch_id.clone(), entry);
        Ok(FsWatchInfo {
            watch_id,
            path: fs_path.as_str().to_owned(),
            recursive,
        })
    }

    pub(crate) fn unwatch(&self, pid: u64, watch_id: &str) -> Result<bool, ClientError> {
        let removed = {
            let mut guard = self
                .watches
                .lock()
                .map_err(|_| ClientError::internal("fs watch registry lock poisoned"))?;
            if let Some(entry) = guard.get(watch_id)
                && entry.pid != pid
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "fs.watch handle belongs to another process",
                ));
            }
            guard.remove(watch_id).is_some()
        };
        if removed {
            self.evict_empty_domains();
        }
        Ok(removed)
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.watches.lock() {
            guard.retain(|_, w| !pids.contains(&w.pid));
        }
        self.evict_empty_domains();
    }

    pub(crate) fn prune_for_pid(&self, pid: u64, pm: &ProcessManager) {
        let Ok(proc_ref) = pm.process(pid) else {
            self.remove_pids(&[pid]);
            return;
        };
        if let Ok(mut guard) = self.watches.lock() {
            guard.retain(|_, w| {
                if w.pid != pid {
                    return true;
                }
                if w.target.is_valid_for(&proc_ref) {
                    return true;
                }
                match &mut w.target {
                    FsWatchTarget::Space(anchor) => {
                        // Preserve read-only watches across benign writability toggles (e.g. Viewer <-> Editor
                        // role change) ONLY when the exact same mount point still maps to the exact same domain.
                        if !anchor.require_writable
                            && let Some((cur_mp, cur_gen, _)) =
                                proc_ref.namespace.mount_generation_at(&anchor.fs_path)
                            && cur_mp == anchor.mount_point
                            && let Ok((backend, _)) =
                                proc_ref.resolve_space_mount(&anchor.fs_path, false)
                            && backend.domain() == anchor.domain()
                        {
                            anchor.mount_generation = cur_gen;
                            return true;
                        }
                        false
                    }
                    FsWatchTarget::Synthetic {
                        fs_path,
                        mount_point,
                        mount_generation,
                        topic,
                    } => {
                        if !proc_ref.namespace.is_invalidated()
                            && proc_ref.can_read_sys_topic(*topic)
                            && let Some((cur_mp, cur_gen, _)) =
                                proc_ref.namespace.mount_generation_at(fs_path)
                            && &cur_mp == mount_point
                        {
                            *mount_generation = cur_gen;
                            return true;
                        }
                        false
                    }
                }
            });
        }
        self.evict_empty_domains();
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut guard) = self.watches.lock() {
            guard.clear();
        }
        if let Ok(mut idx) = self.parent_index.lock() {
            idx.clear();
        }
    }

    /// Evaluates synthetic `/sys/*` topic updates against all active synthetic `fs.watch` handles,
    /// enforcing live process capability & mount liveness and pruning revoked watches immediately.
    pub(crate) fn match_synthetic_topics(
        &self,
        pm: &ProcessManager,
        topics: &[SysWatchTopic],
    ) -> Vec<FsWatchEvent> {
        if topics.is_empty() {
            return Vec::new();
        }
        let candidates: Vec<FsWatchEntry> = self
            .watches
            .lock()
            .ok()
            .map(|guard| {
                guard
                    .values()
                    .filter(|w| {
                        w.target
                            .synthetic_topic()
                            .is_some_and(|t| topics.contains(&t))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut stale_ids = Vec::new();
        let mut matched = Vec::new();
        for w in candidates {
            let Ok(proc_ref) = pm.process(w.pid) else {
                stale_ids.push(w.watch_id);
                continue;
            };
            if !w.target.is_valid_for(&proc_ref) {
                stale_ids.push(w.watch_id);
                continue;
            }
            matched.push(FsWatchEvent {
                pid: w.pid,
                watch_id: w.watch_id,
                path: w.target.fs_path().as_str().to_owned(),
                lagged: false,
            });
        }
        if !stale_ids.is_empty()
            && let Ok(mut guard) = self.watches.lock()
        {
            for id in stale_ids {
                guard.remove(&id);
            }
        }
        matched
    }

    /// Evaluates one `FabricEvent` against all active `fs.watch` handles, refreshing the
    /// lightweight directory parent index and lazily upgrading pending-subtree watches as needed.
    pub(crate) async fn match_fabric_event(
        &self,
        fabric: &Arc<dyn FabricDataPlane>,
        pm: &ProcessManager,
        event: &FabricEvent,
    ) -> Vec<FsWatchEvent> {
        let target_domain = match event {
            FabricEvent::RecordAccepted { domain, .. }
            | FabricEvent::DomainControlUpdated { domain, .. } => *domain,
            FabricEvent::DropUserPayloadReceived { parent_domain, .. } => *parent_domain,
            _ => return Vec::new(),
        };

        let candidates: Vec<SpaceWatchCandidate> = self
            .watches
            .lock()
            .ok()
            .map(|guard| {
                guard
                    .values()
                    .filter_map(|w| match &w.target {
                        FsWatchTarget::Space(anchor) if anchor.domain() == target_domain => {
                            Some(SpaceWatchCandidate {
                                watch_id: w.watch_id.clone(),
                                pid: w.pid,
                                anchor: anchor.clone(),
                                recursive: w.recursive,
                            })
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut stale_ids = Vec::new();
        let mut matched = Vec::new();

        match event {
            FabricEvent::RecordAccepted { domain, object, .. } => {
                // 1. If the modified object is not known to be a non-Dir, probe and refresh its
                //    child -> parent links (caching non-Dirs so subsequent file/log writes are O(1)).
                let skip_dir_probe = self.parent_index.lock().ok().is_some_and(|idx| {
                    idx.get(domain)
                        .is_some_and(|dom_idx| dom_idx.is_known_non_dir(*object))
                });
                let mut index_overflowed = false;
                if !skip_dir_probe {
                    let backend = SpaceFsBackend::for_domain(Arc::clone(fabric), *domain);
                    match backend.dir_child_objects(*object).await {
                        Ok(Some(children)) => {
                            if let Ok(mut idx) = self.parent_index.lock()
                                && idx
                                    .entry(*domain)
                                    .or_default()
                                    .update_dir_children(*object, &children)
                            {
                                index_overflowed = true;
                            }
                        }
                        Ok(None) => {
                            if let Ok(mut idx) = self.parent_index.lock() {
                                idx.entry(*domain).or_default().mark_non_dir(*object);
                            }
                        }
                        Err(_) => {}
                    }
                }

                // 2. If the modified object has no known parent yet and we have recursive watches
                //    in this domain, seed from domain roots so newly synced deep objects are indexed.
                let has_recursive = candidates.iter().any(|w| w.recursive);
                let object_unindexed = self.parent_index.lock().ok().is_none_or(|idx| {
                    idx.get(domain)
                        .is_none_or(|dom_idx| !dom_idx.has_known_parent(*object))
                });
                let domain_roots: BTreeSet<ObjectId> = fabric
                    .domain_info(*domain)
                    .await
                    .ok()
                    .flatten()
                    .map(|i| i.domain_roots.into_iter().collect())
                    .unwrap_or_default();
                if has_recursive && object_unindexed && !domain_roots.is_empty() {
                    let roots_vec: Vec<ObjectId> = domain_roots.iter().copied().collect();
                    if self
                        .seed_dir_subtree(fabric, *domain, &roots_vec, true)
                        .await
                    {
                        index_overflowed = true;
                    }
                }

                // 3. Evaluate each candidate watch against the live process mount generation.
                for w in candidates {
                    let Ok(proc_ref) = pm.process(w.pid) else {
                        stale_ids.push(w.watch_id);
                        continue;
                    };
                    if !proc_ref.is_anchor_valid(&w.anchor) {
                        stale_ids.push(w.watch_id);
                        continue;
                    }

                    let mut did_match = false;
                    let mut lagged = false;
                    match &w.anchor.target {
                        FsAnchorTarget::SpaceObject { siblings, kind, .. } => {
                            if siblings.contains(object) {
                                did_match = true;
                            } else if *kind == NodeKind::Dir {
                                if index_overflowed {
                                    did_match = true;
                                    lagged = true;
                                } else {
                                    let in_index =
                                        self.parent_index.lock().ok().is_some_and(|idx| {
                                            let Some(dom_idx) = idx.get(domain) else {
                                                return false;
                                            };
                                            if w.recursive {
                                                dom_idx.is_descendant_of(siblings, *object)
                                                    || (!dom_idx.has_known_parent(*object)
                                                        && siblings
                                                            .iter()
                                                            .any(|s| domain_roots.contains(s)))
                                            } else {
                                                dom_idx.is_direct_child(siblings, *object)
                                            }
                                        });
                                    did_match = in_index;
                                }
                            }
                            // Refresh target anchor on delete, replace, or new concurrent sibling,
                            // strictly preserving the pinned `(mount_point, mount_generation)`.
                            if !did_match
                                && let Ok(refreshed) = proc_ref
                                    .resolve_path_anchor(&w.anchor.fs_path, false, true)
                                    .await
                                && refreshed.mount_point == w.anchor.mount_point
                                && refreshed.mount_generation == w.anchor.mount_generation
                                && refreshed.object_ids() != w.anchor.object_ids()
                            {
                                did_match = true;
                                if let FsAnchorTarget::SpaceObject {
                                    domain: d,
                                    ref siblings,
                                    kind: NodeKind::Dir,
                                    ..
                                } = refreshed.target
                                {
                                    let _ = self
                                        .seed_dir_subtree(fabric, d, siblings, w.recursive)
                                        .await;
                                }
                                if let Ok(mut guard) = self.watches.lock()
                                    && let Some(slot) = guard.get_mut(&w.watch_id)
                                    && let FsWatchTarget::Space(ref mut slot_anchor) = slot.target
                                    && slot_anchor.mount_point == refreshed.mount_point
                                    && slot_anchor.mount_generation == refreshed.mount_generation
                                {
                                    *slot_anchor = refreshed;
                                }
                            }
                        }
                        FsAnchorTarget::SpaceSubtree { .. } => {
                            if let Ok(refreshed) = proc_ref
                                .resolve_path_anchor(&w.anchor.fs_path, false, true)
                                .await
                                && refreshed.mount_point == w.anchor.mount_point
                                && refreshed.mount_generation == w.anchor.mount_generation
                                && matches!(refreshed.target, FsAnchorTarget::SpaceObject { .. })
                            {
                                if let FsAnchorTarget::SpaceObject {
                                    domain: d,
                                    ref siblings,
                                    kind: NodeKind::Dir,
                                    ..
                                } = refreshed.target
                                {
                                    let _ = self
                                        .seed_dir_subtree(fabric, d, siblings, w.recursive)
                                        .await;
                                }
                                if let Ok(mut guard) = self.watches.lock()
                                    && let Some(slot) = guard.get_mut(&w.watch_id)
                                    && let FsWatchTarget::Space(ref mut slot_anchor) = slot.target
                                    && slot_anchor.mount_point == refreshed.mount_point
                                    && slot_anchor.mount_generation == refreshed.mount_generation
                                {
                                    *slot_anchor = refreshed;
                                }
                                did_match = true;
                            }
                        }
                    }

                    if did_match {
                        matched.push(FsWatchEvent {
                            pid: w.pid,
                            watch_id: w.watch_id,
                            path: w.anchor.fs_path.as_str().to_owned(),
                            lagged,
                        });
                    }
                }
            }
            FabricEvent::DomainControlUpdated { .. } => {
                for w in candidates {
                    let Ok(proc_ref) = pm.process(w.pid) else {
                        stale_ids.push(w.watch_id);
                        continue;
                    };
                    if !can_receive_domain_control_watch(&w.anchor.fs_path, &proc_ref) {
                        continue;
                    }
                    if !proc_ref.is_anchor_valid(&w.anchor) {
                        stale_ids.push(w.watch_id);
                        continue;
                    }
                    matched.push(FsWatchEvent {
                        pid: w.pid,
                        watch_id: w.watch_id,
                        path: w.anchor.fs_path.as_str().to_owned(),
                        lagged: false,
                    });
                }
            }
            FabricEvent::DropUserPayloadReceived { .. } => {
                for w in candidates {
                    if !w.recursive {
                        continue;
                    }
                    let Ok(proc_ref) = pm.process(w.pid) else {
                        stale_ids.push(w.watch_id);
                        continue;
                    };
                    if !can_receive_domain_control_watch(&w.anchor.fs_path, &proc_ref) {
                        continue;
                    }
                    if !proc_ref.is_anchor_valid(&w.anchor) {
                        stale_ids.push(w.watch_id);
                        continue;
                    }
                    matched.push(FsWatchEvent {
                        pid: w.pid,
                        watch_id: w.watch_id,
                        path: w.anchor.fs_path.as_str().to_owned(),
                        lagged: false,
                    });
                }
            }
            _ => {}
        }

        if !stale_ids.is_empty() {
            if let Ok(mut guard) = self.watches.lock() {
                for id in stale_ids {
                    guard.remove(&id);
                }
            }
            self.evict_empty_domains();
        }
        matched
    }

    /// Emits honest `lagged: true` notifications for every valid active watch when the underlying
    /// event broadcast ring overflows, clearing cached parent links (to avoid stale cross-subtree
    /// leaks after dropped moves) and pruning any watches whose mounts are no longer valid.
    pub(crate) fn emit_lagged_for_all_valid(&self, pm: &ProcessManager) -> Vec<FsWatchEvent> {
        if let Ok(mut idx) = self.parent_index.lock() {
            idx.clear();
        }
        let mut out = Vec::new();
        let Ok(mut guard) = self.watches.lock() else {
            return out;
        };
        guard.retain(|_, w| {
            let Ok(proc_ref) = pm.process(w.pid) else {
                return false;
            };
            if !w.target.is_valid_for(&proc_ref) {
                return false;
            }
            out.push(FsWatchEvent {
                pid: w.pid,
                watch_id: w.watch_id.clone(),
                path: w.target.fs_path().as_str().to_owned(),
                lagged: true,
            });
            true
        });
        out
    }
}

/// Authorizes domain-control / drop wakeups on a watch without hardcoding any path names:
/// allowed only for watches anchored at a domain root (`/spaces/<hex>`, `/domains/<hex>`) or
/// inside a mounted space/domain path held by a process with domain/space metadata read capability
/// (never for `/open/<handle>` files or unprivileged data-only subtrees).
fn can_receive_domain_control_watch(
    fs_path: &FsPath,
    proc_ref: &crate::runtime_services::process::AppProcess,
) -> bool {
    let segs: Vec<&str> = fs_path.segments().collect();
    match segs.as_slice() {
        ["spaces" | "domains", _] => true,
        ["spaces" | "domains", _, ..] => {
            use crate::runtime_services::manifest::KernelContract;
            proc_ref.has_kernel_contract(KernelContract::DomainsRead)
                || proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                || proc_ref.has_kernel_contract(KernelContract::DomainsGovernance)
                || proc_ref.has_kernel_contract(KernelContract::SpacesRead)
        }
        _ => false,
    }
}
