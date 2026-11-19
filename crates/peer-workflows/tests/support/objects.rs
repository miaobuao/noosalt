use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use protocol_types::cipher::CipherObjectV1;
use protocol_types::{LocalStoreId, ObjectId};
use replica_kernel::repository::{ObjectRepository, RepositoryError};

use super::Fault;

#[derive(Clone, Default)]
pub struct TestObjects {
    pub bytes: Rc<RefCell<BTreeMap<ObjectId, CipherObjectV1>>>,
    pub fault: Rc<Cell<Option<Fault>>>,
    pub removals: Rc<Cell<u64>>,
    pub publications: Rc<Cell<u64>>,
    pub namespace: Option<LocalStoreId>,
}

#[derive(Default)]
pub struct CountObjects {
    pub inner: TestObjects,
    pub reads: Cell<u64>,
    pub recoveries: u64,
    pub read_error: Cell<Option<RepositoryError>>,
}

impl ObjectRepository for CountObjects {
    fn store_id(&self) -> LocalStoreId {
        self.inner.store_id()
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recoveries += 1;
        self.inner.recover()
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        if let Some(error) = self.read_error.take() {
            return Err(error);
        }
        self.inner.read(id)
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        self.inner.publish(object)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.inner.remove(id)
    }
}

impl ObjectRepository for TestObjects {
    fn store_id(&self) -> LocalStoreId {
        self.namespace.unwrap_or(super::STORE)
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        if matches!(self.fault.get(), Some(Fault::RecoveryBarrier)) {
            self.fault.take();
            Err(RepositoryError::Unavailable)
        } else {
            Ok(())
        }
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        Ok(self.bytes.borrow().get(&id).cloned())
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        self.publications.set(self.publications.get() + 1);
        let fault = self.fault.take();
        if matches!(fault, Some(Fault::BeforeCommit)) {
            return Err(RepositoryError::Unavailable);
        }
        let id = object.id();
        self.bytes
            .borrow_mut()
            .entry(id)
            .or_insert_with(|| object.clone());
        if matches!(fault, Some(Fault::AfterCommit)) {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(id)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.removals.set(self.removals.get() + 1);
        let fault = self.fault.take();
        if matches!(fault, Some(Fault::BeforeCommit)) {
            return Err(RepositoryError::Unavailable);
        }
        self.bytes.borrow_mut().remove(&id);
        if matches!(fault, Some(Fault::AfterCommit)) {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }
}
