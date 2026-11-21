use std::sync::{Arc, Mutex, MutexGuard, Weak};

use super::{ObjectId, ObjectState, Retention, RetentionError};

#[derive(Default)]
pub(super) struct LeaseReleases {
    pending: Mutex<Vec<u64>>,
}

impl LeaseReleases {
    fn pending(&self) -> MutexGuard<'_, Vec<u64>> {
        self.pending
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// Process-local, non-cloneable storage protection, never read permission.
/// Dropping schedules release without IO or a mutable retention borrow. The
/// original owner reaps it before new leases or collection; persistent roots
/// and other live readers keep their independent protection.
pub struct ObjectLease {
    instance: [u8; 32],
    id: u64,
    object: ObjectId,
    releases: Weak<LeaseReleases>,
    release_on_drop: bool,
}

impl Drop for ObjectLease {
    fn drop(&mut self) {
        if self.release_on_drop
            && let Some(releases) = self.releases.upgrade()
        {
            releases.pending().push(self.id);
        }
    }
}

impl Retention {
    pub fn acquire(&mut self, object: ObjectId) -> Result<ObjectLease, RetentionError> {
        self.reap_dropped_leases()?;
        if self.object_state(object) == ObjectState::Missing {
            return Err(RetentionError::MissingObject(object));
        }
        let increments = self.prepare_references(&[object])?;
        let generation = self.next_generation()?;
        self.add_references(increments, generation);
        self.leases.insert(generation, object);
        self.generation = generation;
        Ok(ObjectLease {
            instance: self.instance,
            id: generation,
            object,
            releases: Arc::downgrade(&self.lease_releases),
            release_on_drop: true,
        })
    }

    pub fn check_lease(&self, lease: &ObjectLease) -> Result<(), RetentionError> {
        if lease.instance != self.instance
            || !std::ptr::eq(lease.releases.as_ptr(), Arc::as_ptr(&self.lease_releases))
            || self.leases.get(&lease.id) != Some(&lease.object)
        {
            return Err(RetentionError::StaleLease);
        }
        Ok(())
    }

    pub fn release(&mut self, mut lease: ObjectLease) -> Result<(), RetentionError> {
        self.check_lease(&lease)?;
        self.release_lease(lease.id)?;
        lease.release_on_drop = false;
        Ok(())
    }

    /// Drain only actual cancellations, not the full object or lease index.
    /// Concurrent later drops wait for the next call. Old owners are weakly
    /// bound: a lease outliving recovery cannot enqueue into the new owner.
    pub fn reap_dropped_leases(&mut self) -> Result<usize, RetentionError> {
        let mut pending = {
            let mut queued = self.lease_releases.pending();
            if queued.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut *queued)
        };
        let mut released = 0;
        for (position, id) in pending.iter().copied().enumerate() {
            match self.release_lease(id) {
                Ok(changed) => released += usize::from(changed),
                Err(error) => {
                    // A failed release must not lose the cleanup obligation.
                    self.lease_releases
                        .pending()
                        .extend_from_slice(&pending[position..]);
                    return Err(error);
                }
            }
        }
        pending.clear();
        let mut queued = self.lease_releases.pending();
        if queued.is_empty() && queued.capacity() < pending.capacity() {
            *queued = pending;
        }
        Ok(released)
    }

    fn release_lease(&mut self, lease: u64) -> Result<bool, RetentionError> {
        let Some(object) = self.leases.get(&lease).copied() else {
            return Ok(false);
        };
        let generation = self.next_generation()?;
        self.leases.remove(&lease);
        let mut pending = vec![object];
        while let Some(id) = pending.pop() {
            let entry = self
                .objects
                .get_mut(&id)
                .expect("protected edges have index entries");
            entry.references = entry
                .references
                .checked_sub(1)
                .expect("each protected edge is released once");
            entry.revision = generation;
            if entry.references == 0 {
                self.unresolved.remove(&id);
                if let Some(children) = entry.children() {
                    pending.extend(children.as_slice());
                }
            }
        }
        self.generation = generation;
        Ok(true)
    }
}
