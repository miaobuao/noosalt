use std::sync::{Arc, Mutex};

use protocol_types::codec::WireValue;
use protocol_types::local::{
    LocalBootstrapCompletionV1, LocalBootstrapIntentV1, LocalInstallationV1, RecordRevision,
};
use protocol_types::{LocalBootstrapPlanId, LocalRecordId, LocalStoreId, ObjectId};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, Repository,
    RepositoryError, RepositoryTransaction, StoredRecord,
};

use super::idb::encode_stored_record;
use super::namespace::schedule_background_flush;
use super::state::{
    META_BOOTSTRAP_COMPLETE, META_BOOTSTRAP_INTENT, META_BOOTSTRAP_PLAN, META_DB_PREPARED,
    META_INSTALLATION, STORE_META, STORE_RECORDS, SharedNamespaceState, WebMutation, shared_state,
};

/// Synchronous IndexedDB-backed installation repository adapter for `wasm32`.
/// Enforces identical state transitions and bootstrap verification as
/// `SqliteInstallationRepository` after asynchronous namespace hydration.
pub struct WebInstallationRepository {
    namespace: String,
    state: Arc<Mutex<SharedNamespaceState>>,
    db_open: bool,
    plan_length: Option<usize>,
    rejected: bool,
}

impl WebInstallationRepository {
    pub fn discover(namespace: impl Into<String>) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.writer_held {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            guard.writer_held = true;
        }
        Ok(Self {
            namespace,
            state,
            db_open: false,
            plan_length: None,
            rejected: false,
        })
    }

    fn read_intent_locked(
        guard: &SharedNamespaceState,
    ) -> Result<Option<LocalBootstrapIntentV1>, RepositoryError> {
        guard.ensure_usable()?;
        let Some(bytes) = guard.meta.get(META_BOOTSTRAP_INTENT) else {
            return Ok(None);
        };
        LocalBootstrapIntentV1::from_canonical_bytes(bytes)
            .map(Some)
            .map_err(|_| RepositoryError::Corrupt)
    }

    fn read_installation_locked(
        guard: &SharedNamespaceState,
    ) -> Result<Option<LocalStoreId>, RepositoryError> {
        guard.ensure_usable()?;
        let Some(bytes) = guard.meta.get(META_INSTALLATION) else {
            return Ok(None);
        };
        LocalInstallationV1::from_canonical_bytes(bytes)
            .map(|v| Some(v.store))
            .map_err(|_| RepositoryError::Corrupt)
    }
}

impl Drop for WebInstallationRepository {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.writer_held = false;
        }
    }
}

impl InstallationRepository for WebInstallationRepository {
    fn database_state(&self) -> InstallationDatabaseState {
        if self.db_open {
            return InstallationDatabaseState::Open;
        }
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return InstallationDatabaseState::Absent,
        };
        if guard.meta.contains_key(META_DB_PREPARED) {
            InstallationDatabaseState::Existing
        } else {
            InstallationDatabaseState::Absent
        }
    }

    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        Self::read_installation_locked(&guard)
    }

    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        let intent = Self::read_intent_locked(&guard)?;
        if intent.is_none_or(|i| i.store != store) {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = Self::read_installation_locked(&guard)? {
            return if existing == store {
                Ok(())
            } else {
                Err(
                    if !self.db_open && !guard.meta.contains_key(META_DB_PREPARED) {
                        RepositoryError::Conflict
                    } else {
                        RepositoryError::Corrupt
                    },
                )
            };
        }
        if self.db_open || guard.meta.contains_key(META_DB_PREPARED) {
            return Err(RepositoryError::Corrupt);
        }
        let bytes = LocalInstallationV1 { store }.to_canonical_bytes();
        guard
            .meta
            .insert(META_INSTALLATION.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_INSTALLATION.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn bootstrap_snapshot(
        &mut self,
        expected_plan_length: usize,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self
            .plan_length
            .is_some_and(|known| known != expected_plan_length)
        {
            self.rejected = true;
            return Err(RepositoryError::Corrupt);
        }
        self.plan_length = Some(expected_plan_length);

        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        let intent = Self::read_intent_locked(&guard)?;
        let plan = if let Some(bytes) = guard.meta.get(META_BOOTSTRAP_PLAN) {
            if bytes.len() != expected_plan_length {
                drop(guard);
                self.rejected = true;
                return Err(RepositoryError::Corrupt);
            }
            Some(bytes.clone())
        } else {
            None
        };
        let completion = if let Some(bytes) = guard.meta.get(META_BOOTSTRAP_COMPLETE) {
            Some(
                LocalBootstrapCompletionV1::from_canonical_bytes(bytes)
                    .map_err(|_| RepositoryError::Corrupt)?,
            )
        } else {
            None
        };
        if let Some(completion) = completion {
            if intent.is_none_or(|i| i.store != completion.store)
                || plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(completion.plan)
            {
                drop(guard);
                self.rejected = true;
                return Err(RepositoryError::Corrupt);
            }
        } else if plan.is_some() && intent.is_none() {
            drop(guard);
            self.rejected = true;
            return Err(RepositoryError::Corrupt);
        }
        Ok(BootstrapSnapshot {
            intent,
            plan,
            completion,
        })
    }

    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self.database_state() != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if let Some(existing_store) = Self::read_installation_locked(&guard)?
            && (existing_store != store
                || Self::read_intent_locked(&guard)?.is_none_or(|i| i.store != store))
        {
            return Err(RepositoryError::Conflict);
        }
        if let Some(intent) = Self::read_intent_locked(&guard)? {
            return if intent.store == store {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        if guard.meta.contains_key(META_BOOTSTRAP_PLAN)
            || guard.meta.contains_key(META_BOOTSTRAP_COMPLETE)
        {
            return Err(RepositoryError::Conflict);
        }
        let bytes = LocalBootstrapIntentV1 { store }.to_canonical_bytes();
        guard
            .meta
            .insert(META_BOOTSTRAP_INTENT.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_INTENT.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let snapshot = self.bootstrap_snapshot(plan.len())?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store }) {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = snapshot.plan {
            return if existing == plan {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        if self.database_state() != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        guard
            .meta
            .insert(META_BOOTSTRAP_PLAN.to_owned(), plan.to_vec());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_PLAN.to_owned(),
            value: plan.to_vec(),
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        let Some(length) = self.plan_length else {
            return Err(RepositoryError::InvalidTransaction);
        };
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let snapshot = self.bootstrap_snapshot(length)?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store })
            || snapshot.plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(plan)
        {
            return Err(RepositoryError::Conflict);
        }
        let bytes = LocalBootstrapCompletionV1 { store, plan }.to_canonical_bytes();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if let Some(existing) = guard.meta.get(META_BOOTSTRAP_COMPLETE) {
            return if existing == &bytes {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        guard
            .meta
            .insert(META_BOOTSTRAP_COMPLETE.to_owned(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_META,
            key: META_BOOTSTRAP_COMPLETE.to_owned(),
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if self.database_state() == InstallationDatabaseState::Absent {
            let Some(length) = self.plan_length else {
                return Err(RepositoryError::InvalidTransaction);
            };
            let snapshot = self.bootstrap_snapshot(length)?;
            if snapshot.completion.is_some() {
                return Err(RepositoryError::Corrupt);
            }
            if snapshot.plan.is_none() {
                return Err(RepositoryError::InvalidTransaction);
            }
            let Some(intent) = snapshot.intent else {
                return Err(RepositoryError::Corrupt);
            };
            let guard = self
                .state
                .lock()
                .map_err(|_| RepositoryError::Unavailable)?;
            if Self::read_installation_locked(&guard)? != Some(intent.store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if !guard.meta.contains_key(META_DB_PREPARED) {
            let marker = vec![1_u8];
            guard
                .meta
                .insert(META_DB_PREPARED.to_owned(), marker.clone());
            guard.queue(WebMutation::Put {
                store: STORE_META,
                key: META_DB_PREPARED.to_owned(),
                value: marker,
            });
        }
        drop(guard);
        self.db_open = true;
        schedule_background_flush(&self.namespace);
        Ok(())
    }
}

impl Repository for WebInstallationRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        match self.database_state() {
            InstallationDatabaseState::Absent => Err(RepositoryError::OutcomeUnknown),
            InstallationDatabaseState::Existing => self.prepare_database(),
            InstallationDatabaseState::Open => {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| RepositoryError::Unavailable)?;
                if guard.recovery_required {
                    return Err(RepositoryError::OutcomeUnknown);
                }
                Ok(())
            }
        }
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let key_hex = hex::encode(key.as_bytes());
        Ok(guard.records.get(&key_hex).map(|(rev, val)| StoredRecord {
            revision: *rev,
            value: val.clone(),
        }))
    }

    fn read_fingerprints(
        &self,
        keys: &[LocalRecordId],
    ) -> Result<Vec<Option<(RecordRevision, ObjectId)>>, RepositoryError> {
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let key_hex = hex::encode(key.as_bytes());
            out.push(
                guard.records.get(&key_hex).map(|(rev, val)| {
                    (*rev, ObjectId::for_stored_object(&val.to_canonical_bytes()))
                }),
            );
        }
        Ok(out)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        transaction.validate()?;
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if transaction.require_empty && !guard.records.is_empty() {
            return Err(RepositoryError::Conflict);
        }
        for write in &transaction.writes {
            let key_hex = hex::encode(write.key.as_bytes());
            let current = guard.records.get(&key_hex).map(|(rev, _)| *rev);
            if current != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            let key_hex = hex::encode(write.key.as_bytes());
            let next_rev = write.revision()?;
            let encoded = encode_stored_record(next_rev, &write.value);
            guard
                .records
                .insert(key_hex.clone(), (next_rev, write.value.clone()));
            guard.queue(WebMutation::Put {
                store: STORE_RECORDS,
                key: key_hex,
                value: encoded,
            });
        }
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(())
    }

    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        if !self.db_open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if keys.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut removed = false;
        for key in keys {
            let key_hex = hex::encode(key.as_bytes());
            if guard.records.remove(&key_hex).is_some() {
                removed = true;
                guard.queue(WebMutation::Delete {
                    store: STORE_RECORDS,
                    key: key_hex,
                });
            }
        }
        drop(guard);
        if removed {
            schedule_background_flush(&self.namespace);
        }
        Ok(())
    }
}
