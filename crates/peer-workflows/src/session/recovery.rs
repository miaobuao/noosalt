use std::collections::BTreeMap;

use protocol_crypto::{EntropySource, LocalStoreKey};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{LocalRecordId, LocalStoreId};
use replica_kernel::Kernel;
use replica_kernel::repository::{Repository, RepositoryError};
use replica_kernel::retention::Retention;

use super::ResourceSession;
use crate::IntentError;
use crate::control_evidence::ControlEvidenceIndex;
use crate::control_work::DomainControlWorkIndex;
use crate::custody::CustodyIndex;
use crate::fetch::FetchChanges;
use crate::invitation::InvitationIndex;
use crate::journal::{
    FRONTIER_LOCATOR, SessionCheckpoint, SessionEntry, SessionFrontier, check_frontier,
};
use crate::key_shards::InstalledKeyShardIndex;
use crate::onboarding::UserSetupState;
use crate::outbox::ManagementOutboxIndex;
use crate::pairing::PairingIndex;
use crate::protection::{ProtectionChanges, ProtectionIndex};
use crate::replication::BodyDemands;
use crate::seal_cache::ResourceSealProofIndex;
use crate::snapshot::{
    KernelReplayEntry, SNAPSHOT_LOCATOR, SessionReplaySegmentV1, SessionSnapshotV1,
    replay_segment_locator,
};
use crate::store::{ClosedStore, EncryptedStore};
use crate::work::WorkIndex;
use crate::write_grants::WriteResourceGrantIndex;

impl<R: Repository> ResourceSession<R> {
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
            write_grants: WriteResourceGrantIndex::default(),
            body_demands: BodyDemands::default(),
            fetch_changes: FetchChanges::default(),
            protection_changes: ProtectionChanges::default(),
            recovery_request: None,
            frontier: SessionFrontier::default(),
            pending: None,
            blocked: true,
            locked: false,
            unflushed_replay: Vec::new(),
            unflushed_effects: BTreeMap::new(),
            replay_segments: Vec::new(),
            retention_events: 0,
            last_snapshot_sequence: 0,
            snapshot_revision: None,
        };
        match session.recover(entropy) {
            Ok(()) => Ok(session),
            Err(error) => Err(Box::new((session.store, error))),
        }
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
        let mut write_grants;
        let mut retention_events;
        let mut previous;
        let mut unflushed_effects;
        let mut unflushed_replay;
        let replay_segments;
        let last_snapshot_sequence;
        let snapshot_revision;

        let mut phase_cache = crate::facts::PhaseSecretCache::new();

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

            // Load and authenticate all immutable replay segments referenced by
            // the snapshot before verifying effects and replaying kernel state.
            let mut loaded_segments = Vec::with_capacity(snapshot.replay_segments.len());
            let mut prev_up_to = 0_u64;
            let mut all_snapshot_effects = BTreeMap::new();
            for (idx, &expected_fp) in snapshot.replay_segments.iter().enumerate() {
                let seg_locator = replay_segment_locator(idx as u64);
                let seg_key = self
                    .store
                    .record_key(LocalRecordPurpose::SessionSnapshot, &seg_locator)?;
                let (segment, seg_record) = self
                    .store
                    .read::<SessionReplaySegmentV1>(seg_key, LocalRecordPurpose::SessionSnapshot)?
                    .ok_or(IntentError::InvalidSessionState)?;
                if seg_record.revision != RecordRevision::FIRST
                    || EncryptedStore::<R>::fingerprint(&seg_record.value) != expected_fp
                    || segment.index != idx as u64
                    || segment.up_to_sequence > snapshot.sequence
                    || segment.up_to_sequence < prev_up_to
                {
                    return Err(IntentError::InvalidSessionState);
                }
                prev_up_to = segment.up_to_sequence;
                all_snapshot_effects.extend(segment.effects.iter().map(|(&k, &v)| (k, v)));
                loaded_segments.push(segment);
            }
            all_snapshot_effects.extend(snapshot.effects.iter().map(|(&k, &v)| (k, v)));

            // Confirm snapshot effects not overwritten by the tail before
            // replaying kernel entries that read immutable stored material.
            let mut to_verify = Vec::new();
            for (&key, &(revision, fingerprint)) in &all_snapshot_effects {
                if let Some(&tail_rev) = tail_overridden.get(&key) {
                    if tail_rev.get() <= revision.get() {
                        return Err(IntentError::InvalidSessionState);
                    }
                } else {
                    to_verify.push((key, revision, fingerprint));
                }
            }
            self.store.verify_effects(&to_verify)?;
            drop(all_snapshot_effects);

            let replay_entries = |entries: &[KernelReplayEntry],
                                  kernel: &mut Kernel,
                                  control_evidence: &mut ControlEvidenceIndex,
                                  phase_cache: &mut crate::facts::PhaseSecretCache|
             -> Result<(), IntentError> {
                for replay_item in entries {
                    match replay_item {
                        KernelReplayEntry::Control {
                            sequence,
                            entry_id,
                            transition,
                        } => {
                            if *sequence > snapshot.sequence {
                                return Err(IntentError::InvalidSessionState);
                            }
                            crate::facts::apply_control_cached(
                                kernel,
                                &self.store,
                                transition,
                                phase_cache,
                            )?;
                            control_evidence.observe_transition(*sequence, *entry_id, transition);
                        }
                        KernelReplayEntry::Admit(fact) => {
                            let opened = crate::facts::open_original_from_snapshot_cached(
                                kernel,
                                &self.store,
                                fact,
                                phase_cache,
                            )?;
                            kernel.replay_admission(&opened)?;
                        }
                        KernelReplayEntry::RetainHistory(fact) => {
                            let opened = crate::facts::open_original_from_snapshot_cached(
                                kernel,
                                &self.store,
                                fact,
                                phase_cache,
                            )?;
                            kernel.retain_history_candidate(&opened)?;
                        }
                        KernelReplayEntry::PrepareFileCandidate(fact) => {
                            let opened = crate::facts::open_original_from_snapshot_cached(
                                kernel,
                                &self.store,
                                fact,
                                phase_cache,
                            )?;
                            kernel.replay_file_preparation(&opened)?;
                        }
                    }
                }
                Ok(())
            };
            for segment in &loaded_segments {
                replay_entries(
                    &segment.kernel_replay,
                    &mut kernel,
                    &mut control_evidence,
                    &mut phase_cache,
                )?;
            }
            drop(loaded_segments);
            replay_entries(
                &snapshot.kernel_replay,
                &mut kernel,
                &mut control_evidence,
                &mut phase_cache,
            )?;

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
            write_grants = snapshot.write_grants;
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
            unflushed_effects = snapshot.effects;
            unflushed_replay = snapshot.kernel_replay;
            replay_segments = snapshot.replay_segments;
            last_snapshot_sequence = snapshot.sequence;
            snapshot_revision = Some(snapshot_record.revision);

            let mut tail_effects = BTreeMap::new();
            for (sequence, entry_id, entry) in tail_entries {
                entry.event.apply_cached(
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
                    &mut write_grants,
                    &self.store,
                    &mut phase_cache,
                )?;
                user_setup.observe_local_initialization(&entry, &self.store)?;
                self.confirm_replayed_phase_material(&entry)?;
                self.confirm_replayed_recovery_bundle(&entry)?;
                self.confirm_replayed_custody_bundle(&entry)?;
                self.confirm_replayed_pairing_ceremony(&entry)?;
                self.confirm_replayed_invitation(&entry)?;
                self.confirm_replayed_write_grant(&entry)?;
                control_evidence.observe(sequence, entry_id, &entry.event);
                KernelReplayEntry::extend_from_session_event(
                    sequence,
                    entry_id,
                    &entry.event,
                    &mut unflushed_replay,
                );
                retention_events = retention_events
                    .checked_add(u64::from(entry.event.has_retention_effect()))
                    .ok_or(RepositoryError::CounterExhausted)?;
                tail_effects.extend(entry.effects.iter().map(|(&k, &v)| (k, v)));
                unflushed_effects.extend(entry.effects);
            }
            check_frontier(&kernel, &frontier, retention_events)?;
            let tail_verify: Vec<_> = tail_effects
                .into_iter()
                .map(|(k, (rev, fp))| (k, rev, fp))
                .collect();
            self.store.verify_effects(&tail_verify)?;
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
            write_grants = WriteResourceGrantIndex::default();
            retention_events = 0_u64;
            previous = None;
            unflushed_effects = BTreeMap::new();
            unflushed_replay = Vec::new();
            replay_segments = Vec::new();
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
                entry.event.apply_cached(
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
                    &mut write_grants,
                    &self.store,
                    &mut phase_cache,
                )?;
                user_setup.observe_local_initialization(&entry, &self.store)?;
                // Later metadata may need this immutable material. Confirm its
                // original effect before advancing, not from a later observation.
                self.confirm_replayed_phase_material(&entry)?;
                self.confirm_replayed_recovery_bundle(&entry)?;
                self.confirm_replayed_custody_bundle(&entry)?;
                self.confirm_replayed_pairing_ceremony(&entry)?;
                self.confirm_replayed_invitation(&entry)?;
                self.confirm_replayed_write_grant(&entry)?;
                let entry_id = entry.id();
                control_evidence.observe(sequence, entry_id, &entry.event);
                KernelReplayEntry::extend_from_session_event(
                    sequence,
                    entry_id,
                    &entry.event,
                    &mut unflushed_replay,
                );
                retention_events = retention_events
                    .checked_add(u64::from(entry.event.has_retention_effect()))
                    .ok_or(RepositoryError::CounterExhausted)?;
                previous = Some(entry_id);
                unflushed_effects.extend(entry.effects);
            }
            if previous != frontier.tail {
                return Err(IntentError::InvalidSessionState);
            }
            check_frontier(&kernel, &frontier, retention_events)?;
            let all_verify: Vec<_> = unflushed_effects
                .iter()
                .map(|(&k, &(rev, fp))| (k, rev, fp))
                .collect();
            self.store.verify_effects(&all_verify)?;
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
                    &mut write_grants,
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
        self.write_grants = write_grants;
        self.frontier = frontier;
        self.unflushed_replay = unflushed_replay;
        self.unflushed_effects = unflushed_effects;
        self.replay_segments = replay_segments;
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
}
