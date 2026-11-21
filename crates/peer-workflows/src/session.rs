use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::{DeviceSigner, EntropySource, LocalStoreKey};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::{
    AccessDomainId, DomainControlId, FactId, LocalRecordId, LocalStoreId, ObjectId, ResourceKind,
    ResourceRef,
};
use replica_kernel::files::{OpenedResourceFact, SignedResourceFact};
use replica_kernel::replication::{AuthenticatedConnection, ReplicaDomainCatalogResponse};
use replica_kernel::repository::{RecordWrite, Repository, RepositoryError};
use replica_kernel::retention::Retention;
use replica_kernel::{
    Caller, ControlTransition, DeviceSession, Kernel, PreparedAdmission, Subject,
};

use crate::control_evidence::ControlEvidenceIndex;
use crate::control_work::DomainControlWorkIndex;
use crate::custody::CustodyIndex;
use crate::fetch::FetchChanges;
use crate::invitation::InvitationIndex;
use crate::journal::{
    FRONTIER_LOCATOR, SessionCheckpoint, SessionEntry, SessionEvent, SessionFrontier,
    check_frontier,
};
use crate::key_shards::InstalledKeyShardIndex;
use crate::onboarding::UserSetupState;
use crate::operation::FileOperation;
use crate::outbox::ManagementOutboxIndex;
use crate::pairing::PairingIndex;
use crate::protection::{ProtectionChanges, ProtectionIndex};
use crate::replication::BodyDemands;
use crate::seal_cache::{CachedResourceSealProof, ResourceSealProofIndex};
use crate::snapshot::{
    KernelReplayEntry, SESSION_SNAPSHOT_INTERVAL, SNAPSHOT_LOCATOR, SessionSnapshotRef,
    SessionSnapshotV1,
};
use crate::store::{ClosedStore, EncryptedStore, GuardedCommitError};
use crate::work::WorkIndex;
use crate::{IntentError, ProtectedStoreKey, SessionCreation};

mod body_work;
mod control_evidence;
mod control_work;
mod custody;
mod domain_index;
mod editing;
mod fetch;
mod history;
mod import;
mod invitation;
mod key_shards;
mod objects;
mod onboarding;
mod outbox;
pub(crate) use outbox::refresh_user_domains_on_local_host;
mod pairing;
mod private_keys;
pub use private_keys::LocalUserKeys;
mod domain_seal;
mod protection;
mod replication;
mod rotation;
mod seals;
mod secrets;
pub use domain_seal::{ReplicaDomainSealRound, ReplicaDomainSealRoundInput, ReplicaDomainSealStep};
mod convergence;
pub use convergence::DomainMaterialReconciliation;
mod work;

/// One unlocked host owns control, workflows and the repository writer. No
/// kernel output escapes an uncertain transaction or incomplete control replay.
pub struct ResourceSession<R: Repository> {
    store: EncryptedStore<R>,
    kernel: Kernel,
    retention: Retention,
    work: WorkIndex,
    user_setup: UserSetupState,
    control_work: DomainControlWorkIndex,
    protection: ProtectionIndex,
    custody: CustodyIndex,
    control_evidence: ControlEvidenceIndex,
    outbox: ManagementOutboxIndex,
    pairing: PairingIndex,
    invitations: InvitationIndex,
    seal_cache: ResourceSealProofIndex,
    key_shards: InstalledKeyShardIndex,
    pub(crate) body_demands: BodyDemands,
    fetch_changes: FetchChanges,
    protection_changes: ProtectionChanges,
    recovery_request: Option<Arc<()>>,
    frontier: SessionFrontier,
    pending: Option<PendingTransition>,
    blocked: bool,
    locked: bool,
    kernel_replay: Vec<KernelReplayEntry>,
    effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
    retention_events: u64,
    last_snapshot_sequence: u64,
    snapshot_revision: Option<RecordRevision>,
}

struct PendingTransition {
    event: SessionEvent,
    checkpoint: SessionCheckpoint,
    writes: Vec<RecordWrite>,
    deferred: Option<DeferredWrite>,
    replay_if_absent: bool,
}

enum DeferredWrite {
    ManagementResult,
    FileCandidate {
        key: protocol_types::LocalRecordId,
        revision: RecordRevision,
        operation: Box<FileOperation>,
    },
}

pub(crate) enum ControlGuardStage {
    Before,
    Applied,
    Persist,
}

impl<R: Repository> ResourceSession<R> {
    /// Consume the installation-bound platform result through original session
    /// creation. Provider acceptance is not a file-save or backup receipt.
    /// This one-shot entry discards owned state on error; recoverable hosts
    /// use prepare_protected_creation and retain its returned failure.
    pub fn create_protected(
        repository: R,
        key: ProtectedStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        Self::create(repository, key.store_id(), key.into_key(), entropy)
    }

    /// K_store must already be protected by the platform host.
    /// This one-shot entry discards owned state on error; recoverable hosts
    /// use prepare_creation and retain its returned failure.
    pub fn create(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        Self::prepare_creation(repository, store, key)
            .finish(entropy)
            .map_err(|failure| failure.into_error())
    }

    /// Own the writer and protected K_store before the first encrypted
    /// transaction. Preparation performs no IO or entropy; finish returns all
    /// ownership on failure, preserving exact prepared effects for retry.
    pub fn prepare_creation(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
    ) -> SessionCreation<R> {
        SessionCreation::new(repository, store, key)
    }

    pub fn prepare_protected_creation(repository: R, key: ProtectedStoreKey) -> SessionCreation<R> {
        Self::prepare_creation(repository, key.store_id(), key.into_key())
    }

    /// Trusted unfinished-bootstrap recovery, not ordinary installation open.
    /// The host must independently establish that creation is still authorized.
    /// Authenticate the exact plan before repository IO or entropy, then reuse
    /// original creation reconciliation. Failure retains writer and key.
    pub fn resume_creation(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        plan: crate::SessionCreationPlan,
    ) -> Result<SessionCreation<R>, Box<crate::SessionCreationFailure<R>>> {
        SessionCreation::resume(repository, store, key, plan)
    }

    pub fn resume_protected_creation(
        repository: R,
        key: ProtectedStoreKey,
        plan: crate::SessionCreationPlan,
    ) -> Result<SessionCreation<R>, Box<crate::SessionCreationFailure<R>>> {
        Self::resume_creation(repository, key.store_id(), key.into_key(), plan)
    }

    pub fn open(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        Self::restore(EncryptedStore::open(repository, store, key), entropy)
    }

    fn restore(
        store: EncryptedStore<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        Self::restore_retaining_store(store, entropy).map_err(|failure| failure.1)
    }

    pub(crate) fn reopen(
        store: ClosedStore<R>,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, Box<(ClosedStore<R>, IntentError)>> {
        Self::restore_retaining_store(store.open(key), entropy).map_err(|failure| {
            let (store, error) = *failure;
            Box::new((store.close(), error))
        })
    }

    pub(crate) fn restore_retaining_store(
        store: EncryptedStore<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, Box<(EncryptedStore<R>, IntentError)>> {
        let kernel = match Kernel::new(entropy) {
            Ok(kernel) => kernel,
            Err(error) => return Err(Box::new((store, error.into()))),
        };
        let retention = match Retention::new(entropy) {
            Ok(retention) => retention,
            Err(error) => return Err(Box::new((store, error.into()))),
        };
        let mut session = Self {
            store,
            kernel,
            retention,
            work: WorkIndex::default(),
            user_setup: UserSetupState::default(),
            control_work: DomainControlWorkIndex::default(),
            protection: ProtectionIndex::default(),
            custody: CustodyIndex::default(),
            control_evidence: ControlEvidenceIndex::default(),
            outbox: ManagementOutboxIndex::default(),
            pairing: PairingIndex::default(),
            invitations: InvitationIndex::default(),
            seal_cache: ResourceSealProofIndex::default(),
            key_shards: InstalledKeyShardIndex::default(),
            body_demands: BodyDemands::default(),
            fetch_changes: FetchChanges::default(),
            protection_changes: ProtectionChanges::default(),
            recovery_request: None,
            frontier: SessionFrontier::default(),
            pending: None,
            blocked: true,
            locked: false,
            kernel_replay: Vec::new(),
            effects: BTreeMap::new(),
            retention_events: 0,
            last_snapshot_sequence: 0,
            snapshot_revision: None,
        };
        match session.recover(entropy) {
            Ok(()) => Ok(session),
            Err(error) => Err(Box::new((session.store, error))),
        }
    }

    pub fn kernel(&self) -> Result<&Kernel, IntentError> {
        self.check_ready()?;
        Ok(&self.kernel)
    }

    fn check_ready(&self) -> Result<(), IntentError> {
        if self.blocked {
            return Err(IntentError::RecoveryRequired);
        }
        self.store.check_ready()
    }

    pub(crate) fn parts(&self) -> Result<(&Kernel, &EncryptedStore<R>), IntentError> {
        self.check_ready()?;
        Ok((&self.kernel, &self.store))
    }

    pub(crate) fn parts_mut(&mut self) -> Result<(&Kernel, &mut EncryptedStore<R>), IntentError> {
        self.check_ready()?;
        Ok((&self.kernel, &mut self.store))
    }

    /// Acknowledges only after evidence, its exact frontier and recomputable
    /// invalidation counters commit together. This is not a file-save receipt.
    pub fn apply_control(
        &mut self,
        transition: ControlTransition,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_control_with_result(transition, false, entropy)
    }

    pub(crate) fn apply_issued_control(
        &mut self,
        transition: ControlTransition,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_control_with_result(transition, true, entropy)
    }

    fn apply_control_with_result(
        &mut self,
        transition: ControlTransition,
        management_result: bool,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_control_with_guard(transition, management_result, entropy, &mut |_, _| Ok(()))
    }

    pub(crate) fn apply_control_with_guard(
        &mut self,
        transition: ControlTransition,
        management_result: bool,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel, ControlGuardStage) -> Result<(), IntentError>,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        guard(&self.kernel, ControlGuardStage::Before)?;
        let protection_user = match &transition {
            ControlTransition::InitializeUser { expected_user, .. } => Some(*expected_user),
            ControlTransition::ObserveUser(record) => Some(record.host.subject.user),
            ControlTransition::RecoverUser(recovery) => Some(recovery.user),
            _ => None,
        };
        if let Err(error) = crate::facts::apply_control_with_guard(
            &mut self.kernel,
            &self.store,
            &transition,
            &mut |kernel| guard(kernel, ControlGuardStage::Before),
        ) {
            self.blocked = SessionCheckpoint::of(&self.kernel, self.frontier.checkpoint.retention)
                != self.frontier.checkpoint;
            if self.blocked
                && let Some(user) = protection_user
            {
                self.protection_changes.changed(user);
            }
            return Err(error);
        }
        if let Err(error) = guard(&self.kernel, ControlGuardStage::Applied) {
            self.blocked = SessionCheckpoint::of(&self.kernel, self.frontier.checkpoint.retention)
                != self.frontier.checkpoint;
            return Err(error);
        }
        let result = self.persist_event_with_guard(
            SessionEvent::Control(transition),
            Vec::new(),
            management_result.then_some(DeferredWrite::ManagementResult),
            entropy,
            &mut |kernel| guard(kernel, ControlGuardStage::Persist),
        );
        if let Some(user) = protection_user {
            self.protection_changes.changed(user);
        }
        result
    }

    fn persist_event(
        &mut self,
        event: SessionEvent,
        writes: Vec<RecordWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.persist_event_with_deferred(event, writes, None, entropy)?;
        if !self.locked
            && !self.blocked
            && self.pending.is_none()
            && self
                .frontier
                .count
                .saturating_sub(self.last_snapshot_sequence)
                >= SESSION_SNAPSHOT_INTERVAL
        {
            self.compact_snapshot(entropy)?;
        }
        Ok(())
    }

    /// Encrypt and persist a compacted snapshot of the current session state at
    /// `self.frontier.count`, enabling fast recovery without replaying earlier
    /// ephemeral journal entries. Returns `Ok(true)` if a new snapshot was written.
    pub fn compact_snapshot(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<bool, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(replica_kernel::RuleError::Locked.into());
        }
        if self.blocked
            || self.pending.is_some()
            || self.frontier.count == 0
            || self.frontier.count <= self.last_snapshot_sequence
        {
            return Ok(false);
        }
        let Some(tail) = self.frontier.tail else {
            return Err(IntentError::InvalidSessionState);
        };
        let (retention_objects, retention_roots, retention_deleting) =
            self.retention.snapshot_state();
        let snapshot = SessionSnapshotRef {
            sequence: self.frontier.count,
            tail,
            checkpoint: &self.frontier.checkpoint,
            retention_events: self.retention_events,
            effects: &self.effects,
            kernel_replay: &self.kernel_replay,
            retention_objects,
            retention_roots,
            retention_deleting,
            work: &self.work,
            user_setup: &self.user_setup,
            control_work: &self.control_work,
            protection: &self.protection,
            custody: &self.custody,
            outbox: &self.outbox,
            pairing: &self.pairing,
            invitations: &self.invitations,
            seal_cache: &self.seal_cache,
            key_shards: &self.key_shards,
        };
        let key = self
            .store
            .record_key(LocalRecordPurpose::SessionSnapshot, SNAPSHOT_LOCATOR)?;
        let write = self.store.prepare_write(
            key,
            LocalRecordPurpose::SessionSnapshot,
            self.snapshot_revision,
            &snapshot,
            entropy,
        )?;
        let next_revision = write.revision()?;
        if let Err(error) = self.store.commit(vec![write]) {
            self.blocked = true;
            return Err(error);
        }
        self.last_snapshot_sequence = self.frontier.count;
        self.snapshot_revision = Some(next_revision);
        Ok(true)
    }

    pub(crate) fn persist_file_candidate(
        &mut self,
        key: protocol_types::LocalRecordId,
        revision: RecordRevision,
        operation: FileOperation,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        let fact = operation
            .candidate
            .as_ref()
            .ok_or(IntentError::UnpreparedOperation)?
            .clone();
        self.persist_event_with_deferred(
            SessionEvent::PrepareFileCandidate(fact),
            Vec::new(),
            Some(DeferredWrite::FileCandidate {
                key,
                revision,
                operation: Box::new(operation),
            }),
            entropy,
        )
    }

    fn persist_event_with_deferred(
        &mut self,
        event: SessionEvent,
        writes: Vec<RecordWrite>,
        deferred: Option<DeferredWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.persist_event_with_guard(event, writes, deferred, entropy, &mut |_| Ok(()))
    }

    fn persist_event_with_guard(
        &mut self,
        event: SessionEvent,
        writes: Vec<RecordWrite>,
        deferred: Option<DeferredWrite>,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
    ) -> Result<(), IntentError> {
        // Resource-only commits reuse the already verified control digest;
        // they neither scan nor serialize unrelated users and domains.
        let retention = self
            .frontier
            .checkpoint
            .retention
            .checked_add(u64::from(event.has_retention_effect()))
            .ok_or(RepositoryError::CounterExhausted)?;
        let checkpoint = match &event {
            SessionEvent::Control(_) => SessionCheckpoint::of(&self.kernel, retention),
            _ => SessionCheckpoint {
                control: self.frontier.checkpoint.control,
                facts: self.kernel.retained_fact_count(),
                retention,
            },
        };
        if checkpoint == self.frontier.checkpoint
            && writes.is_empty()
            && deferred.is_none()
            && !matches!(
                event,
                SessionEvent::UserSetup(_)
                    | SessionEvent::PrepareDomainControl(_)
                    | SessionEvent::FileFetch(_)
                    | SessionEvent::RecoveryTarget(_)
                    | SessionEvent::FileProtection(_)
                    | SessionEvent::Custody(_)
                    | SessionEvent::ManagementOutbox(_)
                    | SessionEvent::Pairing(_)
                    | SessionEvent::Invitation(_)
                    | SessionEvent::CacheResourceSealProof(_)
                    | SessionEvent::InstallKeyShard { .. }
            )
        {
            return Ok(());
        }
        if matches!(event, SessionEvent::Control(_)) {
            self.recovery_request = None;
        }
        self.pending = Some(PendingTransition {
            event,
            checkpoint,
            writes,
            deferred,
            replay_if_absent: true,
        });
        self.blocked = true;
        self.persist_pending_with_guard(entropy, guard)
    }

    pub fn finish_domain(
        &mut self,
        domain: AccessDomainId,
        control: DomainControlId,
        additions: &HistorySealIndex,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let transition = self
            .kernel()?
            .plan_domain_completion(domain, control, additions)?;
        self.apply_control(transition, entropy)
    }

    fn persist_pending(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        self.persist_pending_with_guard(entropy, &mut |_| Ok(()))
    }

    fn persist_pending_with_guard(
        &mut self,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
    ) -> Result<(), IntentError> {
        macro_rules! check_before_commit {
            () => {
                if let Err(error) = guard(&self.kernel) {
                    self.pending = None;
                    return Err(error);
                }
            };
        }
        check_before_commit!();
        let pending = self
            .pending
            .as_mut()
            .ok_or(IntentError::InvalidSessionState)?;
        if let Some(deferred) = &pending.deferred {
            // Retain issued originals even if their first encryption fails.
            // Once sealed, reconcile the exact write without regenerating it.
            let write = match deferred {
                DeferredWrite::ManagementResult => {
                    let SessionEvent::Control(transition) = &pending.event else {
                        return Err(IntentError::InvalidManagementResult);
                    };
                    crate::management::prepare_result_write(&self.store, transition, entropy)?
                }
                DeferredWrite::FileCandidate {
                    key,
                    revision,
                    operation,
                } => self.store.prepare_write(
                    *key,
                    LocalRecordPurpose::FileOperation,
                    Some(*revision),
                    operation.as_ref(),
                    entropy,
                )?,
            };
            pending.writes.push(write);
            pending.deferred = None;
        }
        let pending = self
            .pending
            .as_ref()
            .ok_or(IntentError::InvalidSessionState)?;
        let entry = SessionEntry::new(self.frontier.tail, pending.event.clone(), &pending.writes)?;
        let count = self
            .frontier
            .count
            .checked_add(1)
            .ok_or(RepositoryError::CounterExhausted)?;
        let entry_id = entry.id();
        let frontier = SessionFrontier {
            count,
            tail: Some(entry_id),
            checkpoint: pending.checkpoint.clone(),
        };
        let revision = RecordRevision::from_u64(count).ok_or(IntentError::InvalidSessionState)?;
        let entry_key = self
            .store
            .record_key(LocalRecordPurpose::SessionEntry, &count.to_be_bytes())?;
        let frontier_key = self
            .store
            .record_key(LocalRecordPurpose::SessionFrontier, FRONTIER_LOCATOR)?;
        check_before_commit!();
        let entry_write = self.store.prepare_write(
            entry_key,
            LocalRecordPurpose::SessionEntry,
            None,
            &entry,
            entropy,
        );
        check_before_commit!();
        let entry_write = entry_write?;
        let frontier_write = self.store.prepare_write(
            frontier_key,
            LocalRecordPurpose::SessionFrontier,
            Some(revision),
            &frontier,
            entropy,
        );
        check_before_commit!();
        let mut writes = vec![entry_write, frontier_write?];
        writes.extend(pending.writes.clone());
        check_before_commit!();
        match self
            .store
            .commit_with_guard(writes, &mut || guard(&self.kernel))
        {
            Ok(()) => {}
            Err(GuardedCommitError::Before(error)) => {
                self.pending = None;
                return Err(error);
            }
            Err(GuardedCommitError::Attempted { error, invalidated }) => {
                if invalidated {
                    self.pending
                        .as_mut()
                        .ok_or(IntentError::InvalidSessionState)?
                        .replay_if_absent = false;
                }
                return Err(error);
            }
        }
        self.user_setup
            .observe_local_initialization(&entry, &self.store)?;
        self.control_evidence.observe(count, entry_id, &entry.event);
        if let Some(replay_entry) =
            KernelReplayEntry::from_session_event(count, entry_id, &entry.event)
        {
            self.kernel_replay.push(replay_entry);
        }
        self.effects.extend(entry.effects);
        self.retention_events = frontier.checkpoint.retention;
        self.frontier = frontier;
        self.pending = None;
        self.blocked = false;
        Ok(())
    }

    /// Reestablish durability, reverify original evidence in observation order,
    /// and rotate the instance before making any service available. A verified
    /// narrowing observed before an IO failure is retried, never forgotten.
    pub fn recover(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        self.recovery_request = None;
        self.fetch_changes = FetchChanges::default();
        self.protection_changes = ProtectionChanges::default();
        self.body_demands = BodyDemands::default();
        self.blocked = true;
        self.store.recover()?;
        self.store.begin_session_replay();
        let frontier_key = self
            .store
            .record_key(LocalRecordPurpose::SessionFrontier, FRONTIER_LOCATOR)?;
        let (frontier, stored) = self
            .store
            .read::<SessionFrontier>(frontier_key, LocalRecordPurpose::SessionFrontier)?
            .ok_or(IntentError::InvalidSessionState)?;
        if frontier.count.checked_add(1) != Some(stored.revision.get()) {
            return Err(IntentError::InvalidSessionState);
        }
        let snapshot_key = self
            .store
            .record_key(LocalRecordPurpose::SessionSnapshot, SNAPSHOT_LOCATOR)?;
        let loaded_snapshot = self
            .store
            .read::<SessionSnapshotV1>(snapshot_key, LocalRecordPurpose::SessionSnapshot)?;

        let mut kernel = Kernel::new(entropy)?;
        let mut retention;
        let mut work;
        let mut user_setup;
        let mut control_work;
        let mut protection;
        let mut custody;
        let mut control_evidence = ControlEvidenceIndex::default();
        let mut outbox;
        let mut pairing;
        let mut invitations;
        let mut seal_cache;
        let mut key_shards;
        let mut retention_events;
        let mut previous;
        let mut effects;
        let mut kernel_replay;
        let last_snapshot_sequence;
        let snapshot_revision;

        if let Some((snapshot, snapshot_record)) = loaded_snapshot {
            if snapshot.sequence > frontier.count {
                return Err(IntentError::InvalidSessionState);
            }
            let start_seq = snapshot
                .sequence
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
            previous = Some(snapshot.tail);
            let mut tail_entries = Vec::new();
            let mut tail_overridden: BTreeMap<LocalRecordId, RecordRevision> = BTreeMap::new();
            for sequence in start_seq..=frontier.count {
                let key = self
                    .store
                    .record_key(LocalRecordPurpose::SessionEntry, &sequence.to_be_bytes())?;
                let (entry, record) = self
                    .store
                    .read::<SessionEntry>(key, LocalRecordPurpose::SessionEntry)?
                    .ok_or(IntentError::InvalidSessionState)?;
                if record.revision != RecordRevision::FIRST || entry.previous != previous {
                    return Err(IntentError::InvalidSessionState);
                }
                let entry_id = entry.id();
                for (&eff_key, &(eff_rev, _)) in &entry.effects {
                    tail_overridden.entry(eff_key).or_insert(eff_rev);
                }
                previous = Some(entry_id);
                tail_entries.push((sequence, entry_id, entry));
            }
            if previous != frontier.tail {
                return Err(IntentError::InvalidSessionState);
            }
            // Confirm snapshot effects not overwritten by the tail before
            // replaying kernel entries that read immutable stored material.
            for (&key, &(revision, fingerprint)) in &snapshot.effects {
                if let Some(&tail_rev) = tail_overridden.get(&key) {
                    if tail_rev.get() <= revision.get() {
                        return Err(IntentError::InvalidSessionState);
                    }
                } else {
                    self.store.verify_effect(key, revision, fingerprint)?;
                }
            }
            for replay_item in &snapshot.kernel_replay {
                match replay_item {
                    KernelReplayEntry::Control {
                        sequence,
                        entry_id,
                        transition,
                    } => {
                        if *sequence > snapshot.sequence {
                            return Err(IntentError::InvalidSessionState);
                        }
                        crate::facts::apply_control(&mut kernel, &self.store, transition)?;
                        control_evidence.observe_transition(*sequence, *entry_id, transition);
                    }
                    KernelReplayEntry::Admit(fact) => {
                        let opened = crate::facts::open_original(&kernel, &self.store, fact)?;
                        kernel.replay_admission(&opened)?;
                    }
                    KernelReplayEntry::RetainHistory(fact) => {
                        let opened = crate::facts::open_original(&kernel, &self.store, fact)?;
                        kernel.retain_history_candidate(&opened)?;
                    }
                    KernelReplayEntry::PrepareFileCandidate(fact) => {
                        let opened = crate::facts::open_original(&kernel, &self.store, fact)?;
                        kernel.replay_file_preparation(&opened)?;
                    }
                }
            }
            retention = Retention::restore_snapshot(
                snapshot.retention_objects,
                snapshot.retention_roots,
                snapshot.retention_deleting,
                entropy,
            )?;
            work = snapshot.work;
            user_setup = snapshot.user_setup;
            control_work = snapshot.control_work;
            protection = snapshot.protection;
            custody = snapshot.custody;
            outbox = snapshot.outbox;
            pairing = snapshot.pairing;
            invitations = snapshot.invitations;
            seal_cache = snapshot.seal_cache;
            key_shards = snapshot.key_shards;
            for (domain, distribution, shard_index) in key_shards.iter() {
                let proof = crate::key_shards::load_proof_for_shard(
                    &self.store,
                    distribution,
                    shard_index,
                    &mut || Ok(()),
                )?
                .ok_or(IntentError::InvalidSessionState)?;
                kernel.install_key_shard_proof(domain, distribution, &proof)?;
            }
            retention_events = snapshot.retention_events;
            if SessionCheckpoint::of(&kernel, retention_events) != snapshot.checkpoint {
                return Err(IntentError::InvalidSessionState);
            }
            effects = snapshot.effects;
            kernel_replay = snapshot.kernel_replay;
            last_snapshot_sequence = snapshot.sequence;
            snapshot_revision = Some(snapshot_record.revision);

            let mut tail_effects = BTreeMap::new();
            for (sequence, entry_id, entry) in tail_entries {
                entry.event.apply(
                    &mut kernel,
                    &mut retention,
                    &mut work,
                    &mut user_setup,
                    &mut control_work,
                    &mut protection,
                    &mut custody,
                    &mut outbox,
                    &mut pairing,
                    &mut invitations,
                    &mut seal_cache,
                    &mut key_shards,
                    &self.store,
                )?;
                user_setup.observe_local_initialization(&entry, &self.store)?;
                self.confirm_replayed_phase_material(&entry)?;
                self.confirm_replayed_recovery_bundle(&entry)?;
                self.confirm_replayed_custody_bundle(&entry)?;
                self.confirm_replayed_pairing_ceremony(&entry)?;
                self.confirm_replayed_invitation(&entry)?;
                control_evidence.observe(sequence, entry_id, &entry.event);
                if let Some(replay_item) =
                    KernelReplayEntry::from_session_event(sequence, entry_id, &entry.event)
                {
                    kernel_replay.push(replay_item);
                }
                retention_events = retention_events
                    .checked_add(u64::from(entry.event.has_retention_effect()))
                    .ok_or(RepositoryError::CounterExhausted)?;
                tail_effects.extend(entry.effects.iter().map(|(&k, &v)| (k, v)));
                effects.extend(entry.effects);
            }
            check_frontier(&kernel, &frontier, retention_events)?;
            for (key, (revision, fingerprint)) in tail_effects {
                self.store.verify_effect(key, revision, fingerprint)?;
            }
        } else {
            retention = Retention::new(entropy)?;
            work = WorkIndex::default();
            user_setup = UserSetupState::default();
            control_work = DomainControlWorkIndex::default();
            protection = ProtectionIndex::default();
            custody = CustodyIndex::default();
            outbox = ManagementOutboxIndex::default();
            pairing = PairingIndex::default();
            invitations = InvitationIndex::default();
            seal_cache = ResourceSealProofIndex::default();
            key_shards = InstalledKeyShardIndex::default();
            retention_events = 0_u64;
            previous = None;
            effects = BTreeMap::new();
            kernel_replay = Vec::new();
            last_snapshot_sequence = 0;
            snapshot_revision = None;
            for sequence in 1..=frontier.count {
                let key = self
                    .store
                    .record_key(LocalRecordPurpose::SessionEntry, &sequence.to_be_bytes())?;
                let (entry, record) = self
                    .store
                    .read::<SessionEntry>(key, LocalRecordPurpose::SessionEntry)?
                    .ok_or(IntentError::InvalidSessionState)?;
                if record.revision != RecordRevision::FIRST || entry.previous != previous {
                    return Err(IntentError::InvalidSessionState);
                }
                entry.event.apply(
                    &mut kernel,
                    &mut retention,
                    &mut work,
                    &mut user_setup,
                    &mut control_work,
                    &mut protection,
                    &mut custody,
                    &mut outbox,
                    &mut pairing,
                    &mut invitations,
                    &mut seal_cache,
                    &mut key_shards,
                    &self.store,
                )?;
                user_setup.observe_local_initialization(&entry, &self.store)?;
                // Later metadata may need this immutable material. Confirm its
                // original effect before advancing, not from a later observation.
                self.confirm_replayed_phase_material(&entry)?;
                self.confirm_replayed_recovery_bundle(&entry)?;
                self.confirm_replayed_custody_bundle(&entry)?;
                self.confirm_replayed_pairing_ceremony(&entry)?;
                self.confirm_replayed_invitation(&entry)?;
                let entry_id = entry.id();
                control_evidence.observe(sequence, entry_id, &entry.event);
                if let Some(replay_item) =
                    KernelReplayEntry::from_session_event(sequence, entry_id, &entry.event)
                {
                    kernel_replay.push(replay_item);
                }
                retention_events = retention_events
                    .checked_add(u64::from(entry.event.has_retention_effect()))
                    .ok_or(RepositoryError::CounterExhausted)?;
                previous = Some(entry_id);
                effects.extend(entry.effects);
            }
            if previous != frontier.tail {
                return Err(IntentError::InvalidSessionState);
            }
            check_frontier(&kernel, &frontier, retention_events)?;
            for (&key, &(revision, fingerprint)) in &effects {
                self.store.verify_effect(key, revision, fingerprint)?;
            }
        }
        let committed_retention_events = retention_events;
        if let Some(pending) = &self.pending {
            let entry =
                SessionEntry::new(self.frontier.tail, pending.event.clone(), &pending.writes)?;
            if (pending.deferred.is_none()
                && frontier.count
                    == self
                        .frontier
                        .count
                        .checked_add(1)
                        .ok_or(RepositoryError::CounterExhausted)?
                && frontier.tail == Some(entry.id())
                && frontier.checkpoint == pending.checkpoint)
                || (frontier == self.frontier && !pending.replay_if_absent)
            {
                self.pending = None;
            } else if frontier == self.frontier {
                pending.event.apply(
                    &mut kernel,
                    &mut retention,
                    &mut work,
                    &mut user_setup,
                    &mut control_work,
                    &mut protection,
                    &mut custody,
                    &mut outbox,
                    &mut pairing,
                    &mut invitations,
                    &mut seal_cache,
                    &mut key_shards,
                    &self.store,
                )?;
                retention_events = retention_events
                    .checked_add(u64::from(pending.event.has_retention_effect()))
                    .ok_or(RepositoryError::CounterExhausted)?;
                if SessionCheckpoint::of(&kernel, retention_events) != pending.checkpoint {
                    return Err(IntentError::InvalidSessionState);
                }
            } else {
                return Err(IntentError::InvalidSessionState);
            }
        }
        if self.locked {
            kernel.lock()?;
        }
        self.kernel = kernel;
        self.retention = retention;
        self.work = work;
        self.user_setup = user_setup;
        self.control_work = control_work;
        self.protection = protection;
        self.custody = custody;
        self.control_evidence = control_evidence;
        self.outbox = outbox;
        self.pairing = pairing;
        self.invitations = invitations;
        self.seal_cache = seal_cache;
        self.key_shards = key_shards;
        self.frontier = frontier;
        self.kernel_replay = kernel_replay;
        self.effects = effects;
        self.retention_events = committed_retention_events;
        self.last_snapshot_sequence = last_snapshot_sequence;
        self.snapshot_revision = snapshot_revision;
        if self.pending.is_some() {
            self.persist_pending(entropy)
        } else {
            self.blocked = false;
            Ok(())
        }
    }

    /// Durably retain validated metadata, including closed-phase candidates.
    /// Neither retention nor its receipt grants current service qualification.
    pub fn retain_history_candidate(
        &mut self,
        fact: &SignedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.check_ready()?;
        let opened = crate::facts::open_original(&self.kernel, &self.store, fact)?;
        self.retain_opened_history_candidate(&opened, entropy)
    }

    fn retain_opened_history_candidate(
        &mut self,
        fact: &OpenedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.retain_opened_history_candidate_with_guard(fact, entropy, &mut |_| Ok(()))
    }

    fn retain_opened_history_candidate_with_guard(
        &mut self,
        fact: &OpenedResourceFact,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
    ) -> Result<FactId, IntentError> {
        guard(&self.kernel)?;
        let id = self.kernel.retain_history_candidate(fact)?;
        self.persist_event_with_guard(
            SessionEvent::RetainHistory(fact.original().clone()),
            Vec::new(),
            None,
            entropy,
            guard,
        )?;
        Ok(id)
    }

    /// Publishes metadata only after its durable transaction. Body and recovery
    /// closure availability are separate; this is never a file-save receipt.
    pub fn commit_admission(
        &mut self,
        prepared: PreparedAdmission,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.commit_admission_with_writes(prepared, Vec::new(), entropy)
    }

    pub(crate) fn commit_admission_with_writes(
        &mut self,
        prepared: PreparedAdmission,
        writes: Vec<RecordWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.check_ready()?;
        self.kernel.check_prepared_admission(&prepared)?;
        let fact = prepared.fact().clone();
        // A runtime view may have been prepared outside this installation.
        // Persisting its original must remain replayable without that caller's
        // external secret, so require the original confirmed local material.
        drop(crate::facts::load_fact_secret(
            &self.kernel,
            &self.store,
            &fact.original().encrypted.header.context,
        )?);
        let facts = self.kernel.retained_fact_count();
        let generation = self.retention.generation();
        let id = self.kernel.commit_admission(prepared)?;
        self.blocked = true;
        SessionEvent::protect_original(&fact, &mut self.retention)?;
        if facts == self.kernel.retained_fact_count()
            && generation == self.retention.generation()
            && writes.is_empty()
        {
            self.blocked = false;
            return Ok(id);
        }
        let is_file = fact.original().encrypted.header.context.kind == ResourceKind::File;
        let result = self.persist_event(
            SessionEvent::Admit(fact.original().clone()),
            writes,
            entropy,
        );
        if is_file {
            self.protection_changes.changed_all();
        }
        result?;
        Ok(id)
    }

    /// Logical output fence only. ResourceHost also drops settled session
    /// secrets and coordinates failures with the original recovery path.
    pub fn lock(&mut self) -> Result<(), IntentError> {
        // Locking must remain possible while storage is uncertain. Recovery
        // may reopen IO barriers, never a session the host has since locked.
        self.recovery_request = None;
        self.locked = true;
        self.fetch_changes = FetchChanges::default();
        self.protection_changes = ProtectionChanges::default();
        self.body_demands = BodyDemands::default();
        Ok(self.kernel.lock()?)
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked
    }

    pub(crate) fn can_close(&self) -> bool {
        self.pending.is_none() && self.check_ready().is_ok()
    }

    pub(crate) fn store_id(&self) -> LocalStoreId {
        self.store.store_id()
    }

    pub(crate) fn into_closed(self) -> ClosedStore<R> {
        assert!(self.can_close(), "close only a settled session");
        self.store.close()
    }

    /// A reopened session can acquire a read barrier during authentication,
    /// but immutable authentication cannot leave a transition to reconcile.
    pub(crate) fn into_closed_after_failed_unlock(self) -> ClosedStore<R> {
        assert!(
            self.pending.is_none() && !self.blocked,
            "failed unlock must not discard a pending transition"
        );
        self.store.close()
    }

    pub fn cache_resource_seal_proofs(
        &mut self,
        domain: AccessDomainId,
        proofs: &[(DomainControlId, ResourceSealProof)],
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        for (control, proof) in proofs {
            if self.seal_cache.contains(domain, proof.resource, *control) {
                continue;
            }
            if !ResourceSealProofIndex::validate_for_cache(domain, *control, proof, &self.kernel)? {
                continue;
            }
            let item = CachedResourceSealProof {
                domain,
                control: *control,
                proof: proof.clone(),
            };
            self.seal_cache.apply(&item, &self.kernel)?;
            self.persist_event(
                SessionEvent::CacheResourceSealProof(Box::new(item)),
                Vec::new(),
                entropy,
            )?;
        }
        Ok(())
    }

    pub fn cached_resource_seal_proofs(
        &self,
        target: ResourceRef,
    ) -> Result<Vec<(DomainControlId, ResourceSealProof)>, IntentError> {
        Ok(self.seal_cache.cached_for_target(target, self.kernel()?))
    }

    pub(crate) fn cached_seal_context(
        &self,
        domain: AccessDomainId,
    ) -> Result<Option<crate::seal_cache::DomainSealProofContext<'_>>, IntentError> {
        Ok(self.seal_cache.for_domain(domain, self.kernel()?))
    }

    pub fn replica_domain_catalog_page_response(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        after: Option<protocol_types::ResourceId>,
        limit: usize,
    ) -> Result<ReplicaDomainCatalogResponse, IntentError> {
        let kernel = self.kernel()?;
        let ctx = self.seal_cache.for_domain(domain, kernel);
        Ok(kernel.replica_domain_catalog_page_with_proofs(
            session,
            connection,
            domain,
            after,
            limit,
            &|resource| {
                ctx.as_ref()
                    .map(|c| c.cached_for_resource(resource))
                    .unwrap_or_default()
            },
        )?)
    }

    /// Reauthenticate a retained low-level session, not a platform unseal.
    /// ResourceHost never uses this to reopen a pending locked session.
    pub fn unlock(
        &mut self,
        subject: Subject,
        signer: &impl DeviceSigner,
    ) -> Result<Caller, IntentError> {
        self.check_ready()?;
        let caller = self.kernel.unlock(subject, signer)?;
        self.locked = false;
        Ok(caller)
    }

    /// Raw teardown, not a lock/reopen lifecycle: discards in-process pending
    /// transitions and known frontiers. ResourceHost preserves both instead.
    pub fn into_repository(self) -> R {
        self.store.into_repository()
    }
}

impl<R: replica_kernel::repository::InstallationRepository> ResourceSession<R> {
    pub(crate) fn publish_startup_completion(
        &mut self,
        plan: protocol_types::LocalBootstrapPlanId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        self.store.publish_startup_completion(plan)
    }
}
