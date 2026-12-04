use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use peer_fabric::{
    AccessDomainId, FabricDataPlane, FabricEvent, ObjectId, ObjectRecordPageLimit,
    ObjectRecordQuery, RecordBodyV1, RecordId, RecordPayloadV1, RefScope, ScanDirection, WireValue,
};
use space_fs::{FsBackendWatchEvent, FsError, FsPath, FsWatchCallback, FsWatchGuard};

use crate::fs::{SpaceFsBackend, is_kernel_reserved_path, is_kernel_reserved_segment};
use crate::projectors::{DirOpV1, NodeKind};

const MAX_INDEXED_OBJECTS_PER_DOMAIN: usize = 4_096;
const MAX_SEED_DIRS: usize = 256;
const MAX_ANCESTOR_WALK_DEPTH: usize = 64;

/// Policy governing whether domain-control and drop-payload events may wake watches
/// registered through a [`SpaceFsBackend`] mount.
#[derive(Clone, Default)]
pub enum SpaceControlWatchPolicy {
    /// Never deliver domain-control or drop wakeups (e.g. `/open/<handle>` capability mounts).
    #[default]
    Deny,
    /// Allow domain-control / drop wakeups at the Space/domain root (`rel_path == "/"`), and on
    /// nested paths only when the dynamic authorization predicate evaluates to `true`.
    RootOr(Arc<dyn Fn() -> bool + Send + Sync>),
}

impl SpaceControlWatchPolicy {
    fn allows(&self, rel_path: &FsPath) -> bool {
        match self {
            Self::Deny => false,
            Self::RootOr(pred) => rel_path.is_root() || pred(),
        }
    }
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

#[derive(Clone)]
enum SpaceWatchTarget {
    /// Fixed single-object watch (`SpaceResourceBackend`): rename-resilient, never re-walks by path.
    FixedObject { object: ObjectId },
    /// Path-resolved object inside a `SpaceFsBackend` (tracks concurrent siblings and refreshes on
    /// replace/delete/upgrade).
    PathObject {
        backend: SpaceFsBackend,
        rel_path: FsPath,
        siblings: Vec<ObjectId>,
        kind: NodeKind,
    },
    /// Path inside a `SpaceFsBackend` that did not exist yet when registered; auto-upgrades once
    /// created or synced.
    PendingPath {
        backend: SpaceFsBackend,
        rel_path: FsPath,
    },
}

#[derive(Clone)]
struct SpaceWatchEntry {
    id: u64,
    domain: AccessDomainId,
    report_rel_path: FsPath,
    recursive: bool,
    allow_kernel_reserved: bool,
    control_policy: SpaceControlWatchPolicy,
    target: SpaceWatchTarget,
    on_event: FsWatchCallback,
}

type WatchMap = Mutex<BTreeMap<u64, SpaceWatchEntry>>;
type ParentIndexMap = Mutex<BTreeMap<AccessDomainId, DomainParentIndex>>;

struct SpaceWatchGuard {
    id: u64,
    watches: Weak<WatchMap>,
    parent_index: Weak<ParentIndexMap>,
}

impl Drop for SpaceWatchGuard {
    fn drop(&mut self) {
        if let Some(watches) = self.watches.upgrade() {
            let active_domains: Option<BTreeSet<AccessDomainId>> = match watches.lock() {
                Ok(mut guard) => {
                    let removed = guard.remove(&self.id).is_some();
                    removed.then(|| guard.values().map(|w| w.domain).collect())
                }
                Err(_) => None,
            };
            if let Some(active) = active_domains
                && let Some(parent_index) = self.parent_index.upgrade()
                && let Ok(mut idx) = parent_index.lock()
            {
                idx.retain(|dom, _| active.contains(dom));
            }
        }
    }
}

impl FsWatchGuard for SpaceWatchGuard {
    fn is_alive(&self) -> bool {
        self.watches.strong_count() > 0
    }
}

/// Shared node-level Space/domain filesystem watch hub backing [`SpaceFsBackend::watch`] and
/// [`SpaceResourceBackend::watch`].
///
/// Maintains a bounded per-domain `object -> parent_dir` index, supports lazy non-existent
/// subtree watches, enforces per-mount domain-control watch policies, and automatically cleans up
/// watches and empty domain indexes via RAII [`FsWatchGuard`] drops.
#[derive(Default)]
pub struct SpaceWatchHub {
    next_id: AtomicU64,
    watches: Arc<WatchMap>,
    parent_index: Arc<ParentIndexMap>,
}

impl SpaceWatchHub {
    pub fn new() -> Self {
        Self::default()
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

    pub(crate) async fn register_path_watch(
        &self,
        backend: &SpaceFsBackend,
        rel_path: &FsPath,
        recursive: bool,
        control_policy: SpaceControlWatchPolicy,
        on_event: FsWatchCallback,
    ) -> Result<Box<dyn FsWatchGuard>, FsError> {
        if !backend.allows_kernel_reserved() && is_kernel_reserved_path(rel_path) {
            return Err(FsError::PermissionDenied);
        }
        let plain_backend = backend.clone_without_watch_hub();
        let target = match plain_backend
            .resolve_object_refs_with_siblings(rel_path)
            .await
        {
            Ok((primary, siblings)) => {
                if primary.kind == NodeKind::Dir {
                    let _overflowed = self
                        .seed_dir_subtree(
                            plain_backend.fabric(),
                            primary.domain,
                            &siblings,
                            recursive,
                        )
                        .await;
                }
                SpaceWatchTarget::PathObject {
                    backend: plain_backend,
                    rel_path: rel_path.clone(),
                    siblings,
                    kind: primary.kind,
                }
            }
            Err(FsError::NotFound | FsError::MissingObject) => SpaceWatchTarget::PendingPath {
                backend: plain_backend,
                rel_path: rel_path.clone(),
            },
            Err(err) => return Err(err),
        };

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = SpaceWatchEntry {
            id,
            domain: backend.domain(),
            report_rel_path: rel_path.clone(),
            recursive,
            allow_kernel_reserved: backend.allows_kernel_reserved(),
            control_policy,
            target,
            on_event,
        };
        let mut guard = self
            .watches
            .lock()
            .map_err(|_| FsError::Backend("space watch hub lock poisoned".into()))?;
        guard.insert(id, entry);
        Ok(Box::new(SpaceWatchGuard {
            id,
            watches: Arc::downgrade(&self.watches),
            parent_index: Arc::downgrade(&self.parent_index),
        }))
    }

    pub(crate) fn register_fixed_object_watch(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        report_rel_path: FsPath,
        on_event: FsWatchCallback,
    ) -> Result<Box<dyn FsWatchGuard>, FsError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = SpaceWatchEntry {
            id,
            domain,
            report_rel_path,
            recursive: false,
            allow_kernel_reserved: false,
            control_policy: SpaceControlWatchPolicy::Deny,
            target: SpaceWatchTarget::FixedObject { object },
            on_event,
        };
        let mut guard = self
            .watches
            .lock()
            .map_err(|_| FsError::Backend("space watch hub lock poisoned".into()))?;
        guard.insert(id, entry);
        Ok(Box::new(SpaceWatchGuard {
            id,
            watches: Arc::downgrade(&self.watches),
            parent_index: Arc::downgrade(&self.parent_index),
        }))
    }

    /// Clears cached directory parent links after a broadcast ring lag so subsequent matching
    /// never relies on stale pre-lag tree edges.
    pub fn clear_parent_index(&self) {
        if let Ok(mut idx) = self.parent_index.lock() {
            idx.clear();
        }
    }

    /// Evaluates one `FabricEvent` against all active Space/resource watches and invokes matching
    /// backend watch callbacks synchronously outside internal locks.
    pub async fn dispatch_fabric_event(
        &self,
        fabric: &Arc<dyn FabricDataPlane>,
        event: &FabricEvent,
    ) {
        let target_domain = match event {
            FabricEvent::RecordAccepted { domain, .. }
            | FabricEvent::DomainControlUpdated { domain, .. } => *domain,
            FabricEvent::DropUserPayloadReceived { parent_domain, .. } => *parent_domain,
            _ => return,
        };

        let candidates: Vec<SpaceWatchEntry> = self
            .watches
            .lock()
            .ok()
            .map(|guard| {
                guard
                    .values()
                    .filter(|w| w.domain == target_domain)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if candidates.is_empty() {
            return;
        }

        let mut deliveries: Vec<(FsWatchCallback, FsPath, bool)> = Vec::new();

        match event {
            FabricEvent::RecordAccepted {
                domain,
                object,
                record_id,
            } => {
                let probe_backend = SpaceFsBackend::for_domain(Arc::clone(fabric), *domain);
                let kernel_reserved_objects = probe_backend
                    .kernel_reserved_object_ids()
                    .await
                    .unwrap_or_default();
                let domain_roots: BTreeSet<ObjectId> = fabric
                    .domain_info(*domain)
                    .await
                    .ok()
                    .flatten()
                    .map(|i| i.domain_roots.into_iter().collect())
                    .unwrap_or_default();
                let is_kernel_reserved_event = kernel_reserved_objects.contains(object)
                    || (domain_roots.contains(object)
                        && is_root_kernel_reserved_record(
                            fabric,
                            *domain,
                            *object,
                            *record_id,
                            &kernel_reserved_objects,
                        )
                        .await);

                if is_kernel_reserved_event && candidates.iter().all(|w| !w.allow_kernel_reserved) {
                    return;
                }

                // 1. Refresh `dir -> children` links unless this object is already known non-Dir
                //    or belongs to the kernel-reserved `/.spacekernel` subtree.
                let skip_dir_probe = kernel_reserved_objects.contains(object)
                    || self.parent_index.lock().ok().is_some_and(|idx| {
                        idx.get(domain)
                            .is_some_and(|dom_idx| dom_idx.is_known_non_dir(*object))
                    });
                let mut index_overflowed = false;
                if !skip_dir_probe {
                    match probe_backend.dir_child_objects(*object).await {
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
                if has_recursive
                    && !kernel_reserved_objects.contains(object)
                    && object_unindexed
                    && !domain_roots.is_empty()
                {
                    let roots_vec: Vec<ObjectId> = domain_roots.iter().copied().collect();
                    if self
                        .seed_dir_subtree(fabric, *domain, &roots_vec, true)
                        .await
                    {
                        index_overflowed = true;
                    }
                }

                // 3. Evaluate each candidate watch.
                for w in candidates {
                    if is_kernel_reserved_event && !w.allow_kernel_reserved {
                        continue;
                    }
                    let mut did_match = false;
                    let mut lagged = false;
                    match w.target {
                        SpaceWatchTarget::FixedObject {
                            object: watched_obj,
                        } => {
                            did_match = watched_obj == *object;
                        }
                        SpaceWatchTarget::PathObject {
                            backend,
                            rel_path,
                            siblings,
                            kind,
                        } => {
                            if siblings.contains(object) {
                                did_match = true;
                            } else if kind == NodeKind::Dir {
                                if index_overflowed {
                                    did_match = true;
                                    lagged = true;
                                } else {
                                    did_match = self.parent_index.lock().ok().is_some_and(|idx| {
                                        let Some(dom_idx) = idx.get(domain) else {
                                            return false;
                                        };
                                        if w.recursive {
                                            dom_idx.is_descendant_of(&siblings, *object)
                                                || (!dom_idx.has_known_parent(*object)
                                                    && siblings
                                                        .iter()
                                                        .any(|s| domain_roots.contains(s)))
                                        } else {
                                            dom_idx.is_direct_child(&siblings, *object)
                                        }
                                    });
                                }
                            }
                            // Refresh target anchor on delete, replace, or new concurrent sibling.
                            if !did_match {
                                match backend.resolve_object_refs_with_siblings(&rel_path).await {
                                    Ok((primary, new_siblings)) if new_siblings != siblings => {
                                        did_match = true;
                                        if primary.kind == NodeKind::Dir {
                                            let _overflowed = self
                                                .seed_dir_subtree(
                                                    fabric,
                                                    primary.domain,
                                                    &new_siblings,
                                                    w.recursive,
                                                )
                                                .await;
                                        }
                                        if let Ok(mut guard) = self.watches.lock()
                                            && let Some(slot) = guard.get_mut(&w.id)
                                        {
                                            slot.target = SpaceWatchTarget::PathObject {
                                                backend,
                                                rel_path,
                                                siblings: new_siblings,
                                                kind: primary.kind,
                                            };
                                        }
                                    }
                                    Err(FsError::NotFound | FsError::MissingObject) => {
                                        did_match = true;
                                        if let Ok(mut guard) = self.watches.lock()
                                            && let Some(slot) = guard.get_mut(&w.id)
                                        {
                                            slot.target =
                                                SpaceWatchTarget::PendingPath { backend, rel_path };
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        SpaceWatchTarget::PendingPath { backend, rel_path } => {
                            if let Ok((primary, new_siblings)) =
                                backend.resolve_object_refs_with_siblings(&rel_path).await
                            {
                                if primary.kind == NodeKind::Dir {
                                    let _overflowed = self
                                        .seed_dir_subtree(
                                            fabric,
                                            primary.domain,
                                            &new_siblings,
                                            w.recursive,
                                        )
                                        .await;
                                }
                                if let Ok(mut guard) = self.watches.lock()
                                    && let Some(slot) = guard.get_mut(&w.id)
                                {
                                    slot.target = SpaceWatchTarget::PathObject {
                                        backend,
                                        rel_path,
                                        siblings: new_siblings,
                                        kind: primary.kind,
                                    };
                                }
                                did_match = true;
                            }
                        }
                    }

                    if did_match {
                        deliveries.push((w.on_event, w.report_rel_path, lagged));
                    }
                }
            }
            FabricEvent::DomainControlUpdated { .. } => {
                for w in candidates {
                    if w.control_policy.allows(&w.report_rel_path) {
                        deliveries.push((w.on_event, w.report_rel_path, false));
                    }
                }
            }
            FabricEvent::DropUserPayloadReceived { .. } => {
                for w in candidates {
                    if w.recursive && w.control_policy.allows(&w.report_rel_path) {
                        deliveries.push((w.on_event, w.report_rel_path, false));
                    }
                }
            }
            _ => {}
        }

        for (cb, rel_path, lagged) in deliveries {
            cb(FsBackendWatchEvent { rel_path, lagged });
        }
    }
}

fn extract_dir_op(rec: &peer_fabric::OpenedRecord) -> Option<DirOpV1> {
    let payload = match rec.plaintext.body() {
        RecordBodyV1::Genesis {
            initial_payload: Some(RecordPayloadV1::Inline(bytes)),
            ..
        }
        | RecordBodyV1::Append {
            payload: RecordPayloadV1::Inline(bytes),
        } => bytes.as_slice(),
        _ => return None,
    };
    DirOpV1::from_canonical_bytes(payload).ok()
}

async fn is_root_kernel_reserved_record(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    root_obj: ObjectId,
    record_id: RecordId,
    kernel_reserved_objects: &BTreeSet<ObjectId>,
) -> bool {
    let Ok(Some(rec)) = fabric.get_record(domain, record_id).await else {
        return false;
    };
    let Some(op) = extract_dir_op(&rec) else {
        return false;
    };
    match op {
        DirOpV1::CreateEntry {
            name,
            target_object,
            ..
        } => {
            is_kernel_reserved_segment(name.as_str())
                || kernel_reserved_objects.contains(&target_object)
        }
        DirOpV1::RenameEntry { entry_subkey, name } => {
            is_kernel_reserved_segment(name.as_str())
                || subkey_touched_kernel_reserved(
                    fabric,
                    domain,
                    root_obj,
                    entry_subkey,
                    kernel_reserved_objects,
                )
                .await
        }
        DirOpV1::RemoveEntry { entry_subkey } => {
            subkey_touched_kernel_reserved(
                fabric,
                domain,
                root_obj,
                entry_subkey,
                kernel_reserved_objects,
            )
            .await
        }
    }
}

async fn subkey_touched_kernel_reserved(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    root_obj: ObjectId,
    entry_subkey: peer_fabric::SubkeyClaimV1,
    kernel_reserved_objects: &BTreeSet<ObjectId>,
) -> bool {
    let sid = entry_subkey.subkey_id(domain, root_obj);
    let Ok(page) = fabric
        .query_object_records(ObjectRecordQuery {
            domain,
            object: root_obj,
            scope: RefScope::Subkey(sid),
            direction: ScanDirection::Forward,
            cursor: None,
            limit: ObjectRecordPageLimit::clamped(16),
        })
        .await
    else {
        return false;
    };
    page.items()
        .iter()
        .any(|prior| match extract_dir_op(prior) {
            Some(DirOpV1::CreateEntry {
                name,
                target_object,
                ..
            }) => {
                is_kernel_reserved_segment(name.as_str())
                    || kernel_reserved_objects.contains(&target_object)
            }
            Some(DirOpV1::RenameEntry { name, .. }) => is_kernel_reserved_segment(name.as_str()),
            _ => false,
        })
}
