use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::EntropySource;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, FactId, LocalRecordId, ObjectId, ResourceKind,
};
use replica_kernel::files::{OpenedResourceFact, SignedResourceFact};
use replica_kernel::repository::{ObjectRepository, RecordWrite, Repository, RepositoryError};
use replica_kernel::retention::ObjectDescriptor;
use replica_kernel::{ControlTransition, Kernel, PreparedAdmission};

use super::{ControlGuardStage, DeferredWrite, PendingTransition, ResourceSession};
use crate::IntentError;
use crate::journal::{
    FRONTIER_LOCATOR, SessionCheckpoint, SessionEntry, SessionEvent, SessionFrontier,
};
use crate::operation::FileOperation;
use crate::snapshot::{
    KernelReplayEntry, SESSION_SNAPSHOT_INTERVAL, SNAPSHOT_LOCATOR, SessionReplaySegmentRef,
    SessionSnapshotRef, replay_segment_locator,
};
use crate::store::{EncryptedStore, GuardedCommitError};

impl<R: Repository> ResourceSession<R> {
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

    pub(super) fn persist_event(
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

    /// Returns true when the uncompacted journal tail has reached the automatic
    /// snapshot compaction interval.
    pub fn needs_compaction(&self) -> bool {
        !self.locked
            && !self.blocked
            && self.pending.is_none()
            && self
                .frontier
                .count
                .saturating_sub(self.last_snapshot_sequence)
                >= SESSION_SNAPSHOT_INTERVAL
    }

    /// Encrypt and persist a compacted snapshot of the current session state at
    /// `self.frontier.count`. Any unflushed kernel replay entries and record
    /// effects are written once to a new immutable append-only replay segment
    /// bound by ciphertext digest inside the root snapshot, keeping compaction
    /// `O(delta)` instead of rewriting the full history on every cycle.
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

        let mut writes = Vec::with_capacity(2);
        let mut next_segments = self.replay_segments.clone();
        let flushed_segment =
            if !self.unflushed_replay.is_empty() || !self.unflushed_effects.is_empty() {
                let seg_index = self.replay_segments.len() as u64;
                let seg_locator = replay_segment_locator(seg_index);
                let seg_key = self
                    .store
                    .record_key(LocalRecordPurpose::SessionSnapshot, &seg_locator)?;
                let segment = SessionReplaySegmentRef {
                    index: seg_index,
                    up_to_sequence: self.frontier.count,
                    kernel_replay: &self.unflushed_replay,
                    effects: &self.unflushed_effects,
                };
                let seg_write = self.store.prepare_write(
                    seg_key,
                    LocalRecordPurpose::SessionSnapshot,
                    None,
                    &segment,
                    entropy,
                )?;
                let seg_fp = EncryptedStore::<R>::fingerprint(&seg_write.value);
                next_segments.push(seg_fp);
                writes.push(seg_write);
                true
            } else {
                false
            };

        let empty_effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)> = BTreeMap::new();
        let snapshot = SessionSnapshotRef {
            sequence: self.frontier.count,
            tail,
            checkpoint: &self.frontier.checkpoint,
            retention_events: self.retention_events,
            effects: &empty_effects,
            kernel_replay: &[],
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
            write_grants: &self.write_grants,
            replay_segments: &next_segments,
        };
        let key = self
            .store
            .record_key(LocalRecordPurpose::SessionSnapshot, SNAPSHOT_LOCATOR)?;
        let snap_write = self.store.prepare_write(
            key,
            LocalRecordPurpose::SessionSnapshot,
            self.snapshot_revision,
            &snapshot,
            entropy,
        )?;
        let prune_start = self.last_snapshot_sequence.saturating_add(1);
        let prune_end = self.frontier.count;
        let next_revision = snap_write.revision()?;
        writes.push(snap_write);
        if let Err(error) = self.store.commit(writes) {
            self.blocked = true;
            return Err(error);
        }
        if flushed_segment {
            self.unflushed_replay.clear();
            self.unflushed_effects.clear();
            self.replay_segments = next_segments;
        }
        self.last_snapshot_sequence = prune_end;
        self.snapshot_revision = Some(next_revision);
        let retained_control_seqs = self.control_evidence.retained_sequences();
        let obsolete_count =
            usize::try_from(prune_end.saturating_sub(prune_start) + 1).unwrap_or(0);
        let mut obsolete_keys = Vec::with_capacity(obsolete_count);
        for seq in prune_start..=prune_end {
            if retained_control_seqs.contains(&seq) {
                continue;
            }
            obsolete_keys.push(
                self.store
                    .record_key(LocalRecordPurpose::SessionEntry, &seq.to_be_bytes())?,
            );
        }
        if let Err(error) = self.store.prune_obsolete_records(&obsolete_keys) {
            self.blocked = true;
            return Err(error);
        }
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
            SessionEvent::PrepareFileCandidate(Arc::new(fact)),
            Vec::new(),
            Some(DeferredWrite::FileCandidate {
                key,
                revision,
                operation: Box::new(operation),
            }),
            entropy,
        )
    }

    pub(super) fn persist_event_with_deferred(
        &mut self,
        event: SessionEvent,
        writes: Vec<RecordWrite>,
        deferred: Option<DeferredWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.persist_event_with_guard(event, writes, deferred, entropy, &mut |_| Ok(()))
    }

    pub(super) fn persist_event_with_guard(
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
                    | SessionEvent::WriteResourceGrant(_)
                    | SessionEvent::CommitBundle { .. }
                    | SessionEvent::RetainReplicaBatch(_)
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

    pub(super) fn persist_pending(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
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
        let mut entry_write = entry_write?;
        entry_write.prunable = !matches!(entry.event, SessionEvent::Control(_));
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
        KernelReplayEntry::extend_from_session_event(
            count,
            entry_id,
            &entry.event,
            &mut self.unflushed_replay,
        );
        self.unflushed_effects.extend(entry.effects);
        self.retention_events = frontier.checkpoint.retention;
        self.frontier = frontier;
        self.pending = None;
        self.blocked = false;
        Ok(())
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

    pub(super) fn retain_opened_history_candidate(
        &mut self,
        fact: &OpenedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, IntentError> {
        self.retain_opened_history_candidate_with_guard(fact, entropy, &mut |_| Ok(()))
    }

    pub(super) fn retain_opened_history_candidate_with_guard(
        &mut self,
        fact: &OpenedResourceFact,
        entropy: &mut impl EntropySource,
        guard: &mut impl FnMut(&Kernel) -> Result<(), IntentError>,
    ) -> Result<FactId, IntentError> {
        guard(&self.kernel)?;
        let id = self.kernel.retain_history_candidate(fact)?;
        self.persist_event_with_guard(
            SessionEvent::RetainHistory(fact.original_arc()),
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
        let is_file = matches!(
            fact.original().encrypted.header.context.kind,
            ResourceKind::File | ResourceKind::AppendLog
        );
        let result = self.persist_event(SessionEvent::Admit(fact.original_arc()), writes, entropy);
        if is_file {
            self.protection_changes.changed_all();
        }
        result?;
        Ok(id)
    }

    /// Atomically publish objects and admit one or more prepared resource facts
    /// alongside their idempotency operation records in a single journal/SQLite commit.
    pub(crate) fn commit_bundle(
        &mut self,
        objects: &mut impl ObjectRepository,
        cipher_objects: &[&CipherObjectV1],
        prepared_admissions: Vec<PreparedAdmission>,
        writes: Vec<RecordWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<Vec<FactId>, IntentError> {
        self.check_ready()?;
        self.check_object_repository(objects)?;
        if cipher_objects.is_empty() && prepared_admissions.is_empty() {
            return Err(IntentError::InvalidSessionState);
        }
        for prepared in &prepared_admissions {
            self.kernel.check_prepared_admission(prepared)?;
            drop(crate::facts::load_fact_secret(
                &self.kernel,
                &self.store,
                &prepared.fact().original().encrypted.header.context,
            )?);
        }
        let mut descriptors = Vec::with_capacity(cipher_objects.len());
        for &object in cipher_objects {
            let descriptor = ObjectDescriptor::of(object)?;
            self.retention.check_publication(&descriptor)?;
            descriptors.push(descriptor);
        }

        if !cipher_objects.is_empty() {
            objects.recover()?;
            let published = objects.publish_batch(cipher_objects)?;
            if published.len() != descriptors.len()
                || published
                    .iter()
                    .zip(&descriptors)
                    .any(|(id, desc)| *id != desc.id())
            {
                return Err(RepositoryError::Corrupt.into());
            }
        }

        self.blocked = true;
        for descriptor in &descriptors {
            self.retention.record_descriptor(descriptor)?;
        }
        let mut admitted_ids = Vec::with_capacity(prepared_admissions.len());
        let mut originals = Vec::with_capacity(prepared_admissions.len());
        let mut any_file = false;
        for prepared in prepared_admissions {
            let fact = prepared.fact().clone();
            let id = self.kernel.commit_admission(prepared)?;
            SessionEvent::protect_original(&fact, &mut self.retention)?;
            if matches!(
                fact.original().encrypted.header.context.kind,
                ResourceKind::File | ResourceKind::AppendLog
            ) {
                any_file = true;
            }
            admitted_ids.push(id);
            originals.push(fact.original_arc());
        }
        let result = self.persist_event(
            SessionEvent::CommitBundle {
                objects: descriptors.clone(),
                admitted: originals,
            },
            writes,
            entropy,
        );
        for descriptor in &descriptors {
            self.body_demands.published(descriptor.id());
        }
        if any_file {
            self.protection_changes.changed_all();
        }
        result?;
        Ok(admitted_ids)
    }
}
