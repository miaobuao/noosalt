use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::{LocalStoreId, ObjectId};
use replica_kernel::repository::{ConcurrentObjectReader, ObjectRepository, RepositoryError};

#[derive(Clone, Debug, Default)]
pub struct ObjectFaultState {
    pub fail_next_recover: Option<RepositoryError>,
    pub fail_next_publish: Option<RepositoryError>,
    pub fail_after_publish: bool,
    pub fail_next_remove: Option<RepositoryError>,
    pub corrupt_objects: BTreeSet<ObjectId>,
    pub defer_flush: bool,
}

#[derive(Clone, Debug)]
struct MemObjectDisk {
    store_id: LocalStoreId,
    durable: BTreeMap<ObjectId, CipherObjectV1>,
    volatile: Option<BTreeMap<ObjectId, CipherObjectV1>>,
    faults: ObjectFaultState,
    reads: u64,
    publications: u64,
    removals: u64,
}

impl MemObjectDisk {
    fn new(store_id: LocalStoreId) -> Self {
        Self {
            store_id,
            durable: BTreeMap::new(),
            volatile: None,
            faults: ObjectFaultState::default(),
            reads: 0,
            publications: 0,
            removals: 0,
        }
    }

    fn active(&self) -> &BTreeMap<ObjectId, CipherObjectV1> {
        self.volatile.as_ref().unwrap_or(&self.durable)
    }

    fn active_mut(&mut self) -> &mut BTreeMap<ObjectId, CipherObjectV1> {
        if self.faults.defer_flush {
            let durable = &self.durable;
            self.volatile.get_or_insert_with(|| durable.clone())
        } else {
            &mut self.durable
        }
    }
}

/// Shared handle to an in-memory object store supporting power-loss simulation,
/// bit-rot injection, concurrent reader creation, and raw byte scanning.
#[derive(Clone)]
pub struct MemObjectHandle {
    disk: Arc<Mutex<MemObjectDisk>>,
}

impl MemObjectHandle {
    pub fn new(store_id: LocalStoreId) -> Self {
        Self {
            disk: Arc::new(Mutex::new(MemObjectDisk::new(store_id))),
        }
    }

    pub fn open_repository(&self) -> MemObjectRepository {
        MemObjectRepository {
            disk: Arc::clone(&self.disk),
        }
    }

    pub fn with_faults<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut ObjectFaultState) -> R,
    {
        self.disk.lock().ok().map(|mut d| f(&mut d.faults))
    }

    pub fn fsync(&self) {
        if let Ok(mut d) = self.disk.lock()
            && let Some(vol) = d.volatile.take()
        {
            d.durable = vol;
        }
    }

    pub fn power_loss(&self) {
        if let Ok(mut d) = self.disk.lock() {
            d.volatile = None;
        }
    }

    pub fn object_ids(&self) -> Vec<ObjectId> {
        self.disk
            .lock()
            .map(|d| d.active().keys().copied().collect())
            .unwrap_or_default()
    }

    pub fn object_count(&self) -> usize {
        self.disk.lock().map(|d| d.active().len()).unwrap_or(0)
    }

    pub fn raw_disk_bytes(&self) -> Vec<u8> {
        let Ok(d) = self.disk.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for obj in d.durable.values() {
            out.extend_from_slice(&obj.to_canonical_bytes());
        }
        if let Some(vol) = &d.volatile {
            for obj in vol.values() {
                out.extend_from_slice(&obj.to_canonical_bytes());
            }
        }
        out
    }
}

pub struct MemObjectRepository {
    disk: Arc<Mutex<MemObjectDisk>>,
}

impl MemObjectRepository {
    pub fn create(store_id: LocalStoreId) -> Self {
        MemObjectHandle::new(store_id).open_repository()
    }

    pub fn from_handle(handle: &MemObjectHandle) -> Self {
        handle.open_repository()
    }

    pub fn handle(&self) -> MemObjectHandle {
        MemObjectHandle {
            disk: Arc::clone(&self.disk),
        }
    }
}

struct MemConcurrentReader {
    disk: Arc<Mutex<MemObjectDisk>>,
    store_id: LocalStoreId,
}

impl ConcurrentObjectReader for MemConcurrentReader {
    fn store_id(&self) -> LocalStoreId {
        self.store_id
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        d.reads = d.reads.saturating_add(1);
        if d.faults.corrupt_objects.contains(&id) {
            return Err(RepositoryError::Corrupt);
        }
        let Some(obj) = d.active().get(&id).cloned() else {
            return Ok(None);
        };
        if obj.id() != id {
            return Err(RepositoryError::Corrupt);
        }
        Ok(Some(obj))
    }
}

impl ObjectRepository for MemObjectRepository {
    fn store_id(&self) -> LocalStoreId {
        self.disk
            .lock()
            .map(|d| d.store_id)
            .unwrap_or_else(|_| LocalStoreId::from_bytes([0; 32]))
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if let Some(err) = d.faults.fail_next_recover.take() {
            return Err(err);
        }
        Ok(())
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        d.reads = d.reads.saturating_add(1);
        if d.faults.corrupt_objects.contains(&id) {
            return Err(RepositoryError::Corrupt);
        }
        let Some(obj) = d.active().get(&id).cloned() else {
            return Ok(None);
        };
        if obj.id() != id {
            return Err(RepositoryError::Corrupt);
        }
        Ok(Some(obj))
    }

    fn concurrent_reader(&self) -> Option<Box<dyn ConcurrentObjectReader + Send>> {
        Some(Box::new(MemConcurrentReader {
            disk: Arc::clone(&self.disk),
            store_id: self.store_id(),
        }))
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        d.publications = d.publications.saturating_add(1);
        if let Some(err) = d.faults.fail_next_publish.take() {
            return Err(err);
        }
        let id = object.id();
        d.active_mut().entry(id).or_insert_with(|| object.clone());
        if d.faults.fail_after_publish {
            d.faults.fail_after_publish = false;
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(id)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        d.removals = d.removals.saturating_add(1);
        if let Some(err) = d.faults.fail_next_remove.take() {
            return Err(err);
        }
        d.active_mut().remove(&id);
        Ok(())
    }
}
