//! Local protection and collection rules. Roots and leases protect the public
//! storage-reference closure, never grant resource access or prove backup.
//! This model performs no IO; physical deletion needs a durable Deleting mark.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use protocol_crypto::EntropySource;
use protocol_types::cipher::{CipherHeaderV1, CipherObjectV1};
use protocol_types::{CanonicalSet, ObjectId, RetentionRootId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionError {
    EntropyUnavailable,
    InvalidObject,
    RootConflict,
    InvalidRootTransition,
    MissingRoot,
    MissingObject(ObjectId),
    IncompleteClosure(ObjectId),
    ObjectDeleting(ObjectId),
    StalePlan,
    StaleLease,
    StaleDeletion,
    CounterExhausted,
}

impl fmt::Display for RetentionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RetentionError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectionReason {
    UnfinishedOperation,
    LocalOriginal,
    RetainedHistory,
    OfflineAvailability,
    RecoveryMaterial,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectionRoot {
    pub id: RetentionRootId,
    pub reason: ProtectionReason,
    pub objects: CanonicalSet<ObjectId>,
}

mod transition;
pub use transition::{ObjectDescriptor, RetentionTransition};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectState {
    Missing,
    Present,
    Deleting,
}

#[derive(Default)]
struct ObjectEntry {
    header: Option<CipherHeaderV1>,
    /// Root/lease references plus edges from protected parents, not all parents.
    references: u64,
    deleting: Option<u64>,
    revision: u64,
}

impl ObjectEntry {
    fn children(&self) -> Option<&CanonicalSet<ObjectId>> {
        self.header.as_ref().map(|header| &header.storage_children)
    }
}

mod leases;
pub use leases::ObjectLease;

pub struct CollectionPlan {
    instance: [u8; 32],
    objects: BTreeMap<ObjectId, u64>,
}

impl CollectionPlan {
    pub fn objects(&self) -> impl ExactSizeIterator<Item = ObjectId> + '_ {
        self.objects.keys().copied()
    }
}

/// Only produced after the model marks Deleting. It is not a persistence
/// receipt; the host must commit that mark before any filesystem removal.
pub struct DeletionTicket {
    instance: [u8; 32],
    mark: u64,
    object: ObjectId,
}

impl DeletionTicket {
    pub fn object(&self) -> ObjectId {
        self.object
    }
}

/// Roots are monotonic in this baseline. Neither a new current version nor a
/// remote receipt can release an original, history or recovery obligation.
pub struct Retention {
    instance: [u8; 32],
    generation: u64,
    objects: BTreeMap<ObjectId, ObjectEntry>,
    roots: BTreeMap<RetentionRootId, ProtectionRoot>,
    leases: BTreeMap<u64, ObjectId>,
    lease_releases: Arc<leases::LeaseReleases>,
    deleting: BTreeSet<ObjectId>,
    unresolved: BTreeSet<ObjectId>,
    #[cfg(test)]
    visits: std::cell::Cell<usize>,
}

impl Retention {
    pub fn new(entropy: &mut impl EntropySource) -> Result<Self, RetentionError> {
        let mut instance = [0; 32];
        entropy
            .fill_256_bits(&mut instance)
            .map_err(|_| RetentionError::EntropyUnavailable)?;
        Ok(Self {
            instance,
            generation: 0,
            objects: BTreeMap::new(),
            roots: BTreeMap::new(),
            leases: BTreeMap::new(),
            lease_releases: Arc::default(),
            deleting: BTreeSet::new(),
            unresolved: BTreeSet::new(),
            #[cfg(test)]
            visits: std::cell::Cell::new(0),
        })
    }

    /// Runtime bookkeeping, not a durable frontier: active leases disappear
    /// on restart, and recovery establishes a fresh capability instance.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn object_state(&self, id: ObjectId) -> ObjectState {
        match self.objects.get(&id) {
            Some(entry) if entry.deleting.is_some() => ObjectState::Deleting,
            Some(entry) if entry.header.is_some() => ObjectState::Present,
            _ => ObjectState::Missing,
        }
    }

    pub fn is_protected(&self, id: ObjectId) -> bool {
        self.objects
            .get(&id)
            .is_some_and(|entry| entry.references > 0)
    }

    /// Return `(id, plaintext_length)` for every present, non-deleting object
    /// that currently holds zero protection roots and zero active leases.
    pub fn unprotected_present_objects(&self) -> Vec<(ObjectId, u64)> {
        self.objects
            .iter()
            .filter_map(|(&id, entry)| {
                let header = entry.header.as_ref()?;
                if entry.references == 0 && entry.deleting.is_none() {
                    Some((id, header.plaintext_length))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Add `root` and every currently indexed storage child reachable from it
    /// into `out`. Used by host GC to preserve live current-tip closures.
    pub fn collect_closure(&self, root: ObjectId, out: &mut BTreeSet<ObjectId>) {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !out.insert(id) {
                continue;
            }
            if let Some(children) = self.objects.get(&id).and_then(ObjectEntry::children) {
                stack.extend(children.as_slice().iter().copied());
            }
        }
    }

    /// True when `root` and every storage child reachable from it are currently
    /// indexed as `Present` (header present, not `Deleting`). Does not inspect
    /// physical bytes in `ObjectRepository`.
    pub fn has_complete_closure(&self, root: ObjectId) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(entry) = self.objects.get(&id) else {
                return false;
            };
            if entry.deleting.is_some() {
                return false;
            }
            let Some(children) = entry.children() else {
                return false;
            };
            stack.extend(
                children
                    .as_slice()
                    .iter()
                    .copied()
                    .filter(|child| !visited.contains(child)),
            );
        }
        true
    }

    /// Host bookkeeping only, not access authority or available body evidence.
    pub fn protection_root(&self, id: RetentionRootId) -> Option<&ProtectionRoot> {
        self.roots.get(&id)
    }

    pub fn pending_deletions(&self) -> impl ExactSizeIterator<Item = ObjectId> + '_ {
        self.deleting.iter().copied()
    }

    /// Check before object IO, not only when its index is committed. This
    /// keeps a republish from recreating bytes across a deletion barrier.
    pub fn check_publication(&self, descriptor: &ObjectDescriptor) -> Result<(), RetentionError> {
        for id in
            std::iter::once(&descriptor.id).chain(descriptor.header.storage_children.as_slice())
        {
            if self.object_state(*id) == ObjectState::Deleting {
                return Err(RetentionError::ObjectDeleting(*id));
            }
        }
        Ok(())
    }

    /// Index authenticated public references only after durable publication.
    /// Hash/shape validation is not private manifest or AEAD validation.
    pub fn record_object(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RetentionError> {
        self.record_descriptor(&ObjectDescriptor::of(object)?)
    }

    /// Descriptor replay trusts only the authenticated local journal; it does
    /// not replace checking actual bytes through ObjectRepository on access.
    pub fn record_descriptor(
        &mut self,
        descriptor: &ObjectDescriptor,
    ) -> Result<ObjectId, RetentionError> {
        self.check_publication(descriptor)?;
        let id = descriptor.id;
        if let Some(children) = self.objects.get(&id).and_then(ObjectEntry::children) {
            return if children == &descriptor.header.storage_children {
                Ok(id)
            } else {
                Err(RetentionError::InvalidObject)
            };
        }
        let children = &descriptor.header.storage_children;
        let increments = if self
            .objects
            .get(&id)
            .is_some_and(|entry| entry.references > 0)
        {
            self.prepare_references(children.as_slice())?
        } else {
            BTreeMap::new()
        };
        let generation = self.next_generation()?;
        self.add_references(increments, generation);
        let entry = self.objects.entry(id).or_default();
        entry.header = Some(descriptor.header.clone());
        entry.revision = generation;
        self.unresolved.remove(&id);
        self.generation = generation;
        Ok(id)
    }

    /// A transaction may reserve objects before bytes arrive. Unknown closure
    /// members then block collection, rather than masquerading as unreferenced.
    pub fn protect(&mut self, root: ProtectionRoot) -> Result<(), RetentionError> {
        if let Some(previous) = self.roots.get(&root.id) {
            return if previous == &root {
                Ok(())
            } else {
                Err(RetentionError::RootConflict)
            };
        }
        let increments = self.prepare_references(root.objects.as_slice())?;
        let generation = self.next_generation()?;
        self.add_references(increments, generation);
        self.roots.insert(root.id, root);
        self.generation = generation;
        Ok(())
    }

    pub fn extend(
        &mut self,
        id: RetentionRootId,
        objects: &CanonicalSet<ObjectId>,
    ) -> Result<(), RetentionError> {
        let root = self.roots.get(&id).ok_or(RetentionError::MissingRoot)?;
        let additions: Vec<_> = objects
            .as_slice()
            .iter()
            .filter(|object| root.objects.as_slice().binary_search(object).is_err())
            .copied()
            .collect();
        if additions.is_empty() {
            return Ok(());
        }
        let combined = CanonicalSet::new(
            root.objects
                .as_slice()
                .iter()
                .copied()
                .chain(additions.iter().copied())
                .collect(),
        );
        let increments = self.prepare_references(&additions)?;
        let generation = self.next_generation()?;
        self.add_references(increments, generation);
        self.roots
            .get_mut(&id)
            .ok_or(RetentionError::MissingRoot)?
            .objects = combined;
        self.generation = generation;
        Ok(())
    }

    /// Completing a local save changes the obligation's cause, never its
    /// protected closure. Original work cannot become an evictable cache.
    pub fn complete_operation(&mut self, id: RetentionRootId) -> Result<(), RetentionError> {
        match self
            .roots
            .get(&id)
            .ok_or(RetentionError::MissingRoot)?
            .reason
        {
            ProtectionReason::LocalOriginal => return Ok(()),
            ProtectionReason::UnfinishedOperation => {}
            _ => return Err(RetentionError::InvalidRootTransition),
        }
        let generation = self.next_generation()?;
        self.roots
            .get_mut(&id)
            .ok_or(RetentionError::MissingRoot)?
            .reason = ProtectionReason::LocalOriginal;
        self.generation = generation;
        Ok(())
    }

    /// A conservative read-only snapshot. Reap dropped runtime leases before
    /// planning collection to avoid keeping abandoned reads indefinitely.
    pub fn evaluate(
        &self,
        candidates: &CanonicalSet<ObjectId>,
    ) -> Result<CollectionPlan, RetentionError> {
        if let Some(id) = self.unresolved.first() {
            return Err(RetentionError::IncompleteClosure(*id));
        }
        let mut objects = BTreeMap::new();
        for id in candidates.as_slice() {
            let entry = self
                .objects
                .get(id)
                .filter(|entry| entry.header.is_some())
                .ok_or(RetentionError::MissingObject(*id))?;
            if entry.references == 0 && entry.deleting.is_none() {
                objects.insert(*id, entry.revision);
            }
        }
        Ok(CollectionPlan {
            instance: self.instance,
            objects,
        })
    }

    pub fn begin_collection(
        &mut self,
        plan: CollectionPlan,
    ) -> Result<Vec<DeletionTicket>, RetentionError> {
        if plan.instance != self.instance {
            return Err(RetentionError::StalePlan);
        }
        self.reap_dropped_leases()?;
        if !self.unresolved.is_empty() {
            return Err(RetentionError::StalePlan);
        }
        for (id, revision) in &plan.objects {
            if !self.objects.get(id).is_some_and(|entry| {
                entry.revision == *revision && entry.references == 0 && entry.deleting.is_none()
            }) {
                return Err(RetentionError::StalePlan);
            }
        }
        if plan.objects.is_empty() {
            return Ok(Vec::new());
        }
        let generation = self.next_generation()?;
        let mut tickets = Vec::with_capacity(plan.objects.len());
        for object in plan.objects.into_keys() {
            let entry = self
                .objects
                .get_mut(&object)
                .ok_or(RetentionError::StalePlan)?;
            entry.deleting = Some(generation);
            entry.revision = generation;
            self.deleting.insert(object);
            tickets.push(DeletionTicket {
                instance: self.instance,
                mark: generation,
                object,
            });
        }
        self.generation = generation;
        Ok(tickets)
    }

    pub fn resume_deletion(&self, object: ObjectId) -> Result<DeletionTicket, RetentionError> {
        let mark = self
            .objects
            .get(&object)
            .and_then(|entry| entry.deleting)
            .ok_or(RetentionError::StaleDeletion)?;
        Ok(DeletionTicket {
            instance: self.instance,
            mark,
            object,
        })
    }

    /// The host serializes deletion per object and checks immediately before
    /// IO. Resuming an intent is not permission to run a second stale worker.
    pub fn check_deletion(&self, ticket: &DeletionTicket) -> Result<(), RetentionError> {
        if ticket.instance != self.instance
            || self
                .objects
                .get(&ticket.object)
                .and_then(|entry| entry.deleting)
                != Some(ticket.mark)
        {
            return Err(RetentionError::StaleDeletion);
        }
        Ok(())
    }

    /// Call only after the physical removal's namespace barrier. An IO error
    /// leaves Deleting in force so a recovery task can resume safely.
    pub fn finish_deletion(&mut self, ticket: DeletionTicket) -> Result<(), RetentionError> {
        self.check_deletion(&ticket)?;
        let generation = self.next_generation()?;
        self.objects.remove(&ticket.object);
        self.deleting.remove(&ticket.object);
        self.generation = generation;
        Ok(())
    }

    /// Atomically finish a batch of verified deletion tickets after a batch
    /// physical removal barrier. Rejects stale or duplicate tickets before mutating.
    pub fn finish_deletions(&mut self, tickets: Vec<DeletionTicket>) -> Result<(), RetentionError> {
        if tickets.is_empty() {
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        for ticket in &tickets {
            self.check_deletion(ticket)?;
            if !seen.insert(ticket.object) {
                return Err(RetentionError::StaleDeletion);
            }
        }
        let generation = self.next_generation()?;
        for ticket in tickets {
            self.objects.remove(&ticket.object);
            self.deleting.remove(&ticket.object);
        }
        self.generation = generation;
        Ok(())
    }

    fn next_generation(&self) -> Result<u64, RetentionError> {
        self.generation
            .checked_add(1)
            .ok_or(RetentionError::CounterExhausted)
    }

    // Only newly protected nodes propagate to their children. Shared protected
    // subtrees cost one edge, not a repeated scan of every historical object.
    fn prepare_references(
        &self,
        roots: &[ObjectId],
    ) -> Result<BTreeMap<ObjectId, u64>, RetentionError> {
        let mut increments = BTreeMap::new();
        let mut pending = roots.to_vec();
        while let Some(id) = pending.pop() {
            #[cfg(test)]
            self.visits.set(self.visits.get() + 1);
            let entry = self.objects.get(&id);
            if entry.is_some_and(|entry| entry.deleting.is_some()) {
                return Err(RetentionError::ObjectDeleting(id));
            }
            let references = entry.map_or(0, |entry| entry.references);
            let increment = increments.entry(id).or_insert(0_u64);
            *increment = increment
                .checked_add(1)
                .ok_or(RetentionError::CounterExhausted)?;
            references
                .checked_add(*increment)
                .ok_or(RetentionError::CounterExhausted)?;
            if references == 0
                && *increment == 1
                && let Some(children) = entry.and_then(ObjectEntry::children)
            {
                pending.extend(children.as_slice());
            }
        }
        Ok(increments)
    }

    fn add_references(&mut self, increments: BTreeMap<ObjectId, u64>, generation: u64) {
        for (id, increment) in increments {
            let entry = self.objects.entry(id).or_default();
            entry.references += increment;
            entry.revision = generation;
            if entry.header.is_none() {
                self.unresolved.insert(id);
            }
        }
    }

    /// Capture live present/deleting descriptors, active protection roots, and
    /// pending deletions in canonical sorted order. Ephemeral leases are omitted.
    pub fn snapshot_state(&self) -> (Vec<ObjectDescriptor>, Vec<ProtectionRoot>, Vec<ObjectId>) {
        let objects = self
            .objects
            .iter()
            .filter_map(|(&id, entry)| {
                entry.header.as_ref().map(|header| ObjectDescriptor {
                    id,
                    header: header.clone(),
                })
            })
            .collect();
        let roots = self.roots.values().cloned().collect();
        let deleting = self.deleting.iter().copied().collect();
        (objects, roots, deleting)
    }

    /// Restore a fresh `Retention` instance from a validated snapshot, rebuilding
    /// all reference counts, unresolved closure markers, and deletion barriers.
    pub fn restore_snapshot(
        objects: Vec<ObjectDescriptor>,
        roots: Vec<ProtectionRoot>,
        deleting: Vec<ObjectId>,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, RetentionError> {
        let mut retention = Self::new(entropy)?;
        let mut seen_objects = BTreeSet::new();
        for descriptor in objects {
            if !seen_objects.insert(descriptor.id) {
                return Err(RetentionError::InvalidObject);
            }
            retention.record_descriptor(&descriptor)?;
        }
        let mut seen_roots = BTreeSet::new();
        for root in roots {
            if !seen_roots.insert(root.id) {
                return Err(RetentionError::RootConflict);
            }
            retention.protect(root)?;
        }
        for id in deleting {
            let entry = retention
                .objects
                .get(&id)
                .ok_or(RetentionError::MissingObject(id))?;
            if entry.header.is_none() {
                return Err(RetentionError::MissingObject(id));
            }
            if entry.references > 0 || entry.deleting.is_some() {
                return Err(RetentionError::StalePlan);
            }
            let generation = retention.next_generation()?;
            let entry = retention
                .objects
                .get_mut(&id)
                .ok_or(RetentionError::MissingObject(id))?;
            entry.deleting = Some(generation);
            entry.revision = generation;
            retention.deleting.insert(id);
            retention.generation = generation;
        }
        Ok(retention)
    }
}

#[cfg(test)]
mod tests;
