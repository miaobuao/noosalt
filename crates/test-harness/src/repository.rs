use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use protocol_types::codec::WireValue;
use protocol_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};
use protocol_types::{LocalBootstrapPlanId, LocalRecordId, LocalStoreId};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, Repository,
    RepositoryError, RepositoryTransaction, StoredRecord,
};

/// Fault injection state shared between a test/simulator driver and an
/// in-memory `MemInstallationRepository`.
#[derive(Clone, Debug, Default)]
pub struct RepoFaultState {
    pub fail_next_recover: Option<RepositoryError>,
    pub fail_next_read: Option<RepositoryError>,
    pub fail_next_commit: Option<RepositoryError>,
    pub fail_after_commit: bool,
    pub corrupt_keys: BTreeSet<LocalRecordId>,
    /// When true, commits are buffered in `volatile_records` until `fsync()` is
    /// called; `power_loss()` drops unflushed writes cleanly.
    pub defer_flush: bool,
}

#[derive(Clone, Debug, Default)]
struct MemInstallationDisk {
    installation_id: Option<LocalStoreId>,
    intent: Option<LocalBootstrapIntentV1>,
    plan: Option<Vec<u8>>,
    completion: Option<LocalBootstrapCompletionV1>,
    db_formatted: bool,
    durable_records: BTreeMap<LocalRecordId, StoredRecord>,
    volatile_records: Option<BTreeMap<LocalRecordId, StoredRecord>>,
    faults: RepoFaultState,
    commits: u64,
    prunes: u64,
}

impl MemInstallationDisk {
    fn active_records(&self) -> &BTreeMap<LocalRecordId, StoredRecord> {
        self.volatile_records
            .as_ref()
            .unwrap_or(&self.durable_records)
    }

    fn active_records_mut(&mut self) -> &mut BTreeMap<LocalRecordId, StoredRecord> {
        if self.faults.defer_flush {
            let durable = &self.durable_records;
            self.volatile_records.get_or_insert_with(|| durable.clone())
        } else {
            &mut self.durable_records
        }
    }
}

/// Shared handle to the backing disk of a `MemInstallationRepository`, allowing
/// deterministic power-loss simulation, bit-rot injection, restart/reopen, and
/// raw ciphertext inspection by a GlobalOracle.
#[derive(Clone, Default)]
pub struct MemInstallationHandle {
    disk: Arc<Mutex<MemInstallationDisk>>,
}

impl MemInstallationHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_repository(&self) -> MemInstallationRepository {
        let formatted = self.disk.lock().map(|d| d.db_formatted).unwrap_or(false);
        let state = if formatted {
            InstallationDatabaseState::Existing
        } else {
            InstallationDatabaseState::Absent
        };
        MemInstallationRepository {
            disk: Arc::clone(&self.disk),
            state,
            recovery_required: formatted,
        }
    }

    pub fn with_faults<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut RepoFaultState) -> R,
    {
        self.disk.lock().ok().map(|mut d| f(&mut d.faults))
    }

    /// Persist any deferred volatile writes to the durable snapshot.
    pub fn fsync(&self) {
        if let Ok(mut d) = self.disk.lock()
            && let Some(vol) = d.volatile_records.take()
        {
            d.durable_records = vol;
        }
    }

    /// Simulate sudden power loss / SIGKILL: discard any unflushed writes.
    pub fn power_loss(&self) {
        if let Ok(mut d) = self.disk.lock() {
            d.volatile_records = None;
        }
    }

    pub fn commit_count(&self) -> u64 {
        self.disk.lock().map(|d| d.commits).unwrap_or(0)
    }

    pub fn record_count(&self) -> usize {
        self.disk
            .lock()
            .map(|d| d.active_records().len())
            .unwrap_or(0)
    }

    /// Return raw serialized bytes of all persisted ciphertext records and
    /// bootstrap metadata for zero-plaintext-leakage oracle scanning.
    pub fn raw_disk_bytes(&self) -> Vec<u8> {
        let Ok(d) = self.disk.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(plan) = &d.plan {
            out.extend_from_slice(plan);
        }
        for rec in d.durable_records.values() {
            out.extend_from_slice(&rec.value.to_canonical_bytes());
        }
        if let Some(vol) = &d.volatile_records {
            for rec in vol.values() {
                out.extend_from_slice(&rec.value.to_canonical_bytes());
            }
        }
        out
    }
}

/// Test-only in-memory `InstallationRepository` implementing the exact
/// lifecycle, compare-and-write, and recovery barriers of `SqliteInstallationRepository`
/// without disk/fsync overhead. Never exported to production crates.
pub struct MemInstallationRepository {
    disk: Arc<Mutex<MemInstallationDisk>>,
    state: InstallationDatabaseState,
    recovery_required: bool,
}

impl Default for MemInstallationRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MemInstallationRepository {
    pub fn new() -> Self {
        Self::from_handle(MemInstallationHandle::new())
    }

    pub fn from_handle(handle: MemInstallationHandle) -> Self {
        handle.open_repository()
    }

    pub fn handle(&self) -> MemInstallationHandle {
        MemInstallationHandle {
            disk: Arc::clone(&self.disk),
        }
    }
}

impl InstallationRepository for MemInstallationRepository {
    fn database_state(&self) -> InstallationDatabaseState {
        self.state
    }

    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        let d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        Ok(d.installation_id)
    }

    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if d.intent.is_none_or(|intent| intent.store != store) {
            return Err(RepositoryError::Conflict);
        }
        if self.state != InstallationDatabaseState::Absent {
            return if d.installation_id == Some(store) {
                Ok(())
            } else {
                Err(RepositoryError::Corrupt)
            };
        }
        if let Some(existing) = d.installation_id {
            if existing != store {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(());
        }
        d.installation_id = Some(store);
        Ok(())
    }

    fn bootstrap_snapshot(
        &mut self,
        expected_plan_length: usize,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        let d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if let Some(plan) = &d.plan
            && plan.len() != expected_plan_length
        {
            return Err(RepositoryError::Corrupt);
        }
        if let Some(completion) = d.completion {
            if d.intent.is_none_or(|i| i.store != completion.store)
                || d.plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(completion.plan)
            {
                return Err(RepositoryError::Corrupt);
            }
        } else if d.plan.is_some() && d.intent.is_none() {
            return Err(RepositoryError::Corrupt);
        }
        Ok(BootstrapSnapshot {
            intent: d.intent,
            plan: d.plan.clone(),
            completion: d.completion,
        })
    }

    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.state != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if d.db_formatted {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = d.installation_id
            && (existing != store || d.intent.is_none_or(|i| i.store != store))
        {
            return Err(RepositoryError::Conflict);
        }
        if let Some(intent) = d.intent {
            if intent.store != store {
                return Err(RepositoryError::Conflict);
            }
            return Ok(());
        }
        d.intent = Some(LocalBootstrapIntentV1 { store });
        Ok(())
    }

    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if d.installation_id != Some(store) {
            return Err(RepositoryError::Corrupt);
        }
        if let Some(existing) = &d.plan {
            if existing.as_slice() != plan {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(());
        }
        d.plan = Some(plan.to_vec());
        Ok(())
    }

    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        if self.state != InstallationDatabaseState::Open {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if d.installation_id != Some(store) {
            return Err(RepositoryError::Corrupt);
        }
        let completion = LocalBootstrapCompletionV1 { store, plan };
        if let Some(existing) = d.completion {
            if existing != completion {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(());
        }
        d.completion = Some(completion);
        Ok(())
    }

    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if self.state == InstallationDatabaseState::Absent {
            let store = d.intent.map(|i| i.store).ok_or(RepositoryError::Corrupt)?;
            if d.installation_id != Some(store) || d.plan.is_none() {
                return Err(RepositoryError::Corrupt);
            }
            d.db_formatted = true;
            self.state = InstallationDatabaseState::Open;
            self.recovery_required = false;
            return Ok(());
        }
        if self.state == InstallationDatabaseState::Existing {
            if !d.db_formatted {
                return Err(RepositoryError::Corrupt);
            }
            self.state = InstallationDatabaseState::Open;
            self.recovery_required = false;
        }
        Ok(())
    }
}

impl Repository for MemInstallationRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        {
            let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
            if let Some(err) = d.faults.fail_next_recover.take() {
                self.recovery_required = true;
                return Err(err);
            }
        }
        match self.state {
            InstallationDatabaseState::Absent => Err(RepositoryError::OutcomeUnknown),
            InstallationDatabaseState::Existing => self.prepare_database(),
            InstallationDatabaseState::Open => {
                self.recovery_required = false;
                Ok(())
            }
        }
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if self.state != InstallationDatabaseState::Open || self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if let Some(err) = d.faults.fail_next_read.take() {
            return Err(err);
        }
        if d.faults.corrupt_keys.contains(&key) {
            return Err(RepositoryError::Corrupt);
        }
        Ok(d.active_records().get(&key).cloned())
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if self.state != InstallationDatabaseState::Open || self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        transaction.validate()?;
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        if let Some(err) = d.faults.fail_next_commit.take() {
            if matches!(
                err,
                RepositoryError::Unavailable
                    | RepositoryError::OutcomeUnknown
                    | RepositoryError::Corrupt
            ) {
                self.recovery_required = true;
            }
            return Err(err);
        }
        let records = d.active_records();
        if transaction.require_empty && !records.is_empty() {
            return Err(RepositoryError::Conflict);
        }
        for write in &transaction.writes {
            if records.get(&write.key).map(|r| r.revision) != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        let records_mut = d.active_records_mut();
        for write in &transaction.writes {
            records_mut.insert(
                write.key,
                StoredRecord {
                    revision: write.revision()?,
                    value: write.value.clone(),
                },
            );
        }
        d.commits = d.commits.saturating_add(1);
        if d.faults.fail_after_commit {
            d.faults.fail_after_commit = false;
            self.recovery_required = true;
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }

    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        if self.state != InstallationDatabaseState::Open || self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut d = self.disk.lock().map_err(|_| RepositoryError::Unavailable)?;
        let records_mut = d.active_records_mut();
        for key in keys {
            records_mut.remove(key);
        }
        d.prunes = d.prunes.saturating_add(1);
        Ok(())
    }
}
