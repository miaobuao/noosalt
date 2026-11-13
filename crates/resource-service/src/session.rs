use resource_core::files::SignedResourceFact;
use resource_core::repository::{Repository, RepositoryError};
use resource_core::{
    Caller, ControlCheckpoint, ControlTransition, Kernel, PreparedAdmission, Subject,
};
use resource_crypto::{DeviceSigner, EntropySource, LocalStoreKey};
use resource_types::codec::WireValue;
use resource_types::local::{LocalRecordPurpose, RecordRevision};
use resource_types::{AccessDomainId, DomainControlId, FactId, LocalStoreId};

use crate::IntentError;
use crate::control::{ControlEntry, ControlFrontier, FRONTIER_LOCATOR, check_frontier};
use crate::store::EncryptedStore;

/// One unlocked host owns control, workflows and the repository writer. No
/// kernel output escapes an uncertain transaction or incomplete control replay.
pub struct ResourceSession<R: Repository> {
    store: EncryptedStore<R>,
    kernel: Kernel,
    frontier: ControlFrontier,
    pending: Option<(ControlTransition, ControlCheckpoint)>,
    blocked: bool,
    locked: bool,
}

impl<R: Repository> ResourceSession<R> {
    /// K_store must already be protected by the platform host.
    pub fn create(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        let frontier = ControlFrontier::default().to_canonical_bytes();
        let store = EncryptedStore::create(
            repository,
            store,
            key,
            &[(
                LocalRecordPurpose::ControlFrontier,
                FRONTIER_LOCATOR,
                &frontier,
            )],
            entropy,
        )?;
        Self::restore(store, entropy)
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
        let mut session = Self {
            store,
            kernel: Kernel::new(entropy)?,
            frontier: ControlFrontier::default(),
            pending: None,
            blocked: true,
            locked: false,
        };
        session.recover(entropy)?;
        Ok(session)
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
        self.check_ready()?;
        self.kernel.apply_control(&transition)?;
        let checkpoint = self.kernel.control_checkpoint();
        if checkpoint == self.frontier.checkpoint {
            return Ok(());
        }
        self.pending = Some((transition, checkpoint));
        self.blocked = true;
        self.persist_pending(entropy)
    }

    pub fn finish_domain(
        &mut self,
        domain: AccessDomainId,
        control: DomainControlId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let transition = self.kernel()?.plan_domain_completion(domain, control)?;
        self.apply_control(transition, entropy)
    }

    fn persist_pending(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        let (transition, checkpoint) = self
            .pending
            .as_ref()
            .ok_or(IntentError::InvalidControlState)?;
        let entry = ControlEntry {
            previous: self.frontier.tail,
            transition: transition.clone(),
        };
        let count = self
            .frontier
            .count
            .checked_add(1)
            .ok_or(RepositoryError::CounterExhausted)?;
        let frontier = ControlFrontier {
            count,
            tail: Some(entry.id()),
            checkpoint: checkpoint.clone(),
        };
        let revision = RecordRevision::from_u64(count).ok_or(IntentError::InvalidControlState)?;
        let entry_key = self
            .store
            .record_key(LocalRecordPurpose::ControlTransition, &count.to_be_bytes())?;
        let frontier_key = self
            .store
            .record_key(LocalRecordPurpose::ControlFrontier, FRONTIER_LOCATOR)?;
        let writes = vec![
            self.store.prepare_write(
                entry_key,
                LocalRecordPurpose::ControlTransition,
                None,
                &entry,
                entropy,
            )?,
            self.store.prepare_write(
                frontier_key,
                LocalRecordPurpose::ControlFrontier,
                Some(revision),
                &frontier,
                entropy,
            )?,
        ];
        self.store.commit(writes)?;
        self.frontier = frontier;
        self.pending = None;
        self.blocked = false;
        Ok(())
    }

    /// Reestablish durability, reverify original evidence in observation order,
    /// and rotate the instance before making any service available. A verified
    /// narrowing observed before an IO failure is retried, never forgotten.
    pub fn recover(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        self.blocked = true;
        self.store.recover()?;
        let frontier_key = self
            .store
            .record_key(LocalRecordPurpose::ControlFrontier, FRONTIER_LOCATOR)?;
        let (frontier, stored) = self
            .store
            .read::<ControlFrontier>(frontier_key, LocalRecordPurpose::ControlFrontier)?
            .ok_or(IntentError::InvalidControlState)?;
        if frontier.count.checked_add(1) != Some(stored.revision.get()) {
            return Err(IntentError::InvalidControlState);
        }
        let mut kernel = Kernel::new(entropy)?;
        let mut previous = None;
        for sequence in 1..=frontier.count {
            let key = self.store.record_key(
                LocalRecordPurpose::ControlTransition,
                &sequence.to_be_bytes(),
            )?;
            let (entry, record) = self
                .store
                .read::<ControlEntry>(key, LocalRecordPurpose::ControlTransition)?
                .ok_or(IntentError::InvalidControlState)?;
            if record.revision != RecordRevision::FIRST || entry.previous != previous {
                return Err(IntentError::InvalidControlState);
            }
            kernel.apply_control(&entry.transition)?;
            previous = Some(entry.id());
        }
        if previous != frontier.tail {
            return Err(IntentError::InvalidControlState);
        }
        check_frontier(&kernel, &frontier)?;
        if let Some((transition, checkpoint)) = &self.pending {
            let entry = ControlEntry {
                previous: self.frontier.tail,
                transition: transition.clone(),
            };
            if frontier.count
                == self
                    .frontier
                    .count
                    .checked_add(1)
                    .ok_or(RepositoryError::CounterExhausted)?
                && frontier.tail == Some(entry.id())
                && frontier.checkpoint == *checkpoint
            {
                self.pending = None;
            } else if frontier == self.frontier {
                kernel.apply_control(transition)?;
                if kernel.control_checkpoint() != *checkpoint {
                    return Err(IntentError::InvalidControlState);
                }
            } else {
                return Err(IntentError::InvalidControlState);
            }
        }
        if self.locked {
            kernel.lock()?;
        }
        self.kernel = kernel;
        self.frontier = frontier;
        if self.pending.is_some() {
            self.persist_pending(entropy)
        } else {
            self.blocked = false;
            Ok(())
        }
    }

    /// In-memory metadata only, not durable file publication. Seal completion
    /// persists just its validation closure, not arbitrary local work.
    pub fn retain_history_candidate(
        &mut self,
        fact: &SignedResourceFact,
    ) -> Result<FactId, IntentError> {
        self.check_ready()?;
        Ok(self.kernel.retain_history_candidate(fact)?)
    }

    /// Admits metadata in memory; this never acknowledges a durable file save.
    pub fn commit_admission(&mut self, prepared: PreparedAdmission) -> Result<FactId, IntentError> {
        self.check_ready()?;
        Ok(self.kernel.commit_admission(prepared)?)
    }

    pub fn lock(&mut self) -> Result<(), IntentError> {
        self.check_ready()?;
        self.locked = true;
        Ok(self.kernel.lock()?)
    }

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

    pub fn into_repository(self) -> R {
        self.store.into_repository()
    }
}
