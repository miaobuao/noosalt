use std::cell::{Cell, RefCell};
use std::rc::Rc;

use peer_workflows::{
    InstallationKeyAction, KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost,
};
use protocol_crypto::{EntropySource, LocalStoreKey};
use protocol_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};
use protocol_types::{LocalBootstrapPlanId, LocalRecordId, LocalStoreId};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, Repository,
    RepositoryError, RepositoryTransaction, StoredRecord,
};

use crate::support::TestRepository;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Seam {
    Intent,
    Binding,
    Plan,
    Format,
    Commit,
    Completion,
}

#[derive(Default)]
pub struct DurableState {
    pub database: bool,
    pub binding: Option<LocalStoreId>,
    pub intent: Option<LocalBootstrapIntentV1>,
    pub plan: Option<Vec<u8>>,
    pub completion: Option<LocalBootstrapCompletionV1>,
}

#[derive(Default)]
pub struct Model {
    pub state: RefCell<DurableState>,
    pub records: TestRepository,
    pub calls: RefCell<Vec<&'static str>>,
    pub fault: Cell<Option<(Seam, bool)>>,
}

impl Model {
    pub fn repository(self: &Rc<Self>) -> ModelRepository {
        ModelRepository {
            model: Rc::clone(self),
            open: false,
        }
    }
    fn fail(&self, seam: Seam, after: bool) -> Result<(), RepositoryError> {
        if self.fault.get() == Some((seam, after)) {
            self.fault.take();
            Err(RepositoryError::OutcomeUnknown)
        } else {
            Ok(())
        }
    }
}

pub struct ModelRepository {
    pub model: Rc<Model>,
    open: bool,
}

impl Repository for ModelRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("recover");
        if self.database_state() == InstallationDatabaseState::Open {
            Ok(())
        } else {
            Err(RepositoryError::OutcomeUnknown)
        }
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.model.calls.borrow_mut().push("read");
        self.model.records.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("commit");
        assert_eq!(self.database_state(), InstallationDatabaseState::Open);
        self.model.fail(Seam::Commit, false)?;
        self.model.records.clone().commit(transaction)?;
        self.model.fail(Seam::Commit, true)
    }
    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("prune");
        assert_eq!(self.database_state(), InstallationDatabaseState::Open);
        self.model.records.clone().prune_obsolete(keys)
    }
}

impl InstallationRepository for ModelRepository {
    fn database_state(&self) -> InstallationDatabaseState {
        if self.open {
            InstallationDatabaseState::Open
        } else if self.model.state.borrow().database {
            InstallationDatabaseState::Existing
        } else {
            InstallationDatabaseState::Absent
        }
    }
    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.model.calls.borrow_mut().push("binding-read");
        Ok(self.model.state.borrow().binding)
    }
    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("bind");
        self.model.fail(Seam::Binding, false)?;
        {
            let mut state = self.model.state.borrow_mut();
            if state.binding.is_some_and(|existing| existing != store) {
                return Err(RepositoryError::Conflict);
            }
            state.binding = Some(store);
        }
        self.model.fail(Seam::Binding, true)
    }
    fn bootstrap_snapshot(&mut self, length: usize) -> Result<BootstrapSnapshot, RepositoryError> {
        self.model.calls.borrow_mut().push("snapshot");
        let state = self.model.state.borrow();
        if state.plan.as_ref().is_some_and(|plan| plan.len() != length) {
            return Err(RepositoryError::Corrupt);
        }
        Ok(BootstrapSnapshot {
            intent: state.intent,
            plan: state.plan.clone(),
            completion: state.completion,
        })
    }
    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("intent");
        self.model.fail(Seam::Intent, false)?;
        {
            let mut state = self.model.state.borrow_mut();
            if state.database || state.intent.is_some_and(|intent| intent.store != store) {
                return Err(RepositoryError::Conflict);
            }
            state.intent = Some(LocalBootstrapIntentV1 { store });
        }
        self.model.fail(Seam::Intent, true)
    }
    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("plan");
        self.model.fail(Seam::Plan, false)?;
        {
            let mut state = self.model.state.borrow_mut();
            assert_eq!(state.intent, Some(LocalBootstrapIntentV1 { store }));
            assert_eq!(state.binding, Some(store));
            if let Some(original) = &state.plan {
                if original != plan {
                    return Err(RepositoryError::Conflict);
                }
            } else {
                assert!(!state.database);
                state.plan = Some(plan.to_vec());
            }
        }
        self.model.fail(Seam::Plan, true)
    }
    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("completion");
        self.model.fail(Seam::Completion, false)?;
        {
            let mut state = self.model.state.borrow_mut();
            assert!(self.open);
            assert_eq!(
                state.plan.as_deref().map(LocalBootstrapPlanId::for_plan),
                Some(plan)
            );
            assert_eq!(self.model.records.records.borrow().len(), 2);
            state.completion = Some(LocalBootstrapCompletionV1 { store, plan });
        }
        self.model.fail(Seam::Completion, true)
    }
    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        self.model.calls.borrow_mut().push("format");
        self.model.fail(Seam::Format, false)?;
        {
            let mut state = self.model.state.borrow_mut();
            assert!(state.plan.is_some());
            state.database = true;
            self.open = true;
        }
        self.model.fail(Seam::Format, true)
    }
}

#[derive(Default)]
pub struct KeyHost {
    secret: Option<[u8; 32]>,
    pub calls: Vec<InstallationKeyAction>,
}

impl StoreKeyHost for KeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.calls.push(InstallationKeyAction::Provision);
        if self.secret.is_none() {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(KeyHostError::InteractionRequired);
            }
            let key =
                LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
            self.secret = Some(*key.expose_secret());
        }
        Ok(ProtectedStoreKey::system_software(
            store,
            LocalStoreKey::from_bytes(self.secret.unwrap()),
        ))
    }
    fn unseal(
        &mut self,
        store: LocalStoreId,
        _: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.calls.push(InstallationKeyAction::Unseal);
        let secret = self.secret.ok_or(KeyHostError::UnknownKey)?;
        Ok(ProtectedStoreKey::system_software(
            store,
            LocalStoreKey::from_bytes(secret),
        ))
    }
}
