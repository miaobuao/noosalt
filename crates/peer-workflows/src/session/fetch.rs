use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::{CanonicalSet, FileFetchId};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{LocalWorkHandle, ReplicaFileIntake, ReplicaIntake, RuleError};

use crate::fetch::FetchBinding;
use crate::{
    FileFetchChanged, FileFetchIntent, FileFetchPhase, FileFetchRound, FileFetchStatus,
    ReplicaMetadataRound,
};

use super::{IntentError, ResourceSession, SessionEvent};

impl<R: Repository> ResourceSession<R> {
    /// Persist a fixed, cancellable wish even when its metadata/source is not
    /// available. Local work authority grants no shared fetch qualification.
    /// Remote cache progress is disposable: this creates no persistent root.
    pub fn request_file_fetch(
        &mut self,
        handle: &LocalWorkHandle,
        id: FileFetchId,
        intent: FileFetchIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        if let Some(status) = self.work.fetches.get(subject, id) {
            return if status.intent == intent {
                Ok(status.clone())
            } else {
                Err(IntentError::FileFetchConflict)
            };
        }
        self.record_file_fetch(
            FetchBinding {
                subject,
                status: FileFetchStatus {
                    id,
                    intent,
                    phase: FileFetchPhase::Pending,
                },
            },
            entropy,
        )
    }

    /// Historical local workflow data, never proof of current body presence.
    pub fn file_fetch_status(
        &self,
        handle: &LocalWorkHandle,
        id: FileFetchId,
    ) -> Result<&FileFetchStatus, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        self.work
            .fetches
            .get(subject, id)
            .ok_or(IntentError::UnknownFileFetch)
    }

    pub fn file_fetches(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<impl Iterator<Item = &FileFetchStatus>, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        Ok(self.work.fetches.statuses(subject))
    }

    pub fn pending_file_fetches(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<impl Iterator<Item = &FileFetchStatus>, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        Ok(self.work.fetches.pending(subject))
    }

    /// Count the original pending index without enumerating historical wishes.
    /// This is a local scheduling hint, not an attempt reservation.
    pub fn pending_file_fetch_count(&self, handle: &LocalWorkHandle) -> Result<usize, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        Ok(self.work.fetches.pending_count(subject))
    }

    /// Register before inspecting pending work to avoid a lost wake between
    /// the empty check and sleep. Ready only asks the host to recheck through
    /// this service; uncertain writes and session invalidation also wake it.
    pub fn file_fetch_changed(
        &self,
        handle: &LocalWorkHandle,
    ) -> Result<FileFetchChanged, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        Ok(self.fetch_changes.subscribe(subject))
    }

    /// Select one private pending wish and move it behind the other waiters.
    /// New wishes append; completion/cancellation removes only that wish.
    /// Selection is an allocation-free indexed hint: no IO, entropy,
    /// permission, attempt reservation or change to the durable task phase.
    /// The host must continue selecting without awaiting one task to finish;
    /// actual attempts still independently qualify through begin_file_fetch.
    /// Recovery resets rotation to authenticated journal request order.
    pub fn next_file_fetch(
        &mut self,
        handle: &LocalWorkHandle,
    ) -> Result<Option<&FileFetchStatus>, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        Ok(self.work.fetches.next(subject))
    }

    /// Fetch this exact wish's metadata and causal dependencies through the
    /// original receiver round. No second durable metadata task is needed:
    /// restart derives missing work again from this wish and retained facts.
    /// Metadata completion never changes the wish's phase, establishes body
    /// qualification or overrides missing source/control/secret prerequisites.
    /// The host drops its attempt separately when cancelling the wish.
    pub fn begin_file_fetch_metadata(
        &self,
        handle: &LocalWorkHandle,
        id: FileFetchId,
        intake: ReplicaIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaMetadataRound, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        let status = self.file_fetch_status(handle, id)?;
        if status.phase != FileFetchPhase::Pending {
            return Err(IntentError::InvalidFileFetch);
        }
        self.kernel()?.check_replica_intake(&intake, connection)?;
        if intake.subject() != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if intake.target() != status.intent.target {
            return Err(RuleError::WrongScope.into());
        }
        self.begin_replica_metadata(
            intake,
            connection,
            &CanonicalSet::new(vec![status.intent.version]),
        )
    }

    /// Begin from actual cache bytes with a newly qualified exact intake.
    /// Neither a previous attempt nor a persisted result revives credentials.
    pub fn begin_file_fetch<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: FileFetchId,
        intake: ReplicaFileIntake,
        connection: &AuthenticatedConnection,
        index: &'a DomainIndexKey,
    ) -> Result<FileFetchRound<'a>, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        let status = self.file_fetch_status(handle, id)?.clone();
        if status.phase != FileFetchPhase::Pending {
            return Err(IntentError::InvalidFileFetch);
        }
        self.kernel()?
            .replica_file_intake_content(&intake, connection)?;
        if intake.subject() != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if intake.target() != status.intent.target || intake.version() != status.intent.version {
            return Err(RuleError::WrongScope.into());
        }
        let round =
            self.begin_replica_body(objects, intake, connection, index, status.intent.selection)?;
        Ok(FileFetchRound { id, round })
    }

    /// Persist only the original validator's completed selection. If a parallel
    /// attempt or cancellation already ended this wish, return that unchanged
    /// historical result, not a claim about the supplied round's availability.
    pub fn finish_file_fetch(
        &mut self,
        objects: &impl ObjectRepository,
        handle: &LocalWorkHandle,
        connection: &AuthenticatedConnection,
        round: FileFetchRound<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        if round.round.subject() != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let mut status = self.file_fetch_status(handle, round.id)?.clone();
        if status.intent.target != round.round.target()
            || status.intent.version != round.round.version()
            || status.intent.selection != round.round.selection()
        {
            return Err(IntentError::InvalidFileFetch);
        }
        if status.phase != FileFetchPhase::Pending {
            return Ok(status);
        }
        self.finish_replica_body_fetch(objects, connection, round.round)?;
        status.phase = FileFetchPhase::Acquired;
        self.record_file_fetch(FetchBinding { subject, status }, entropy)
    }

    /// End only this wish. Existing shared consumers and runtime rounds retain
    /// their own leases/demand; the host drops its attempt to stop network work.
    /// Already acquired work is historical and is never rewritten as cancelled.
    pub fn cancel_file_fetch(
        &mut self,
        handle: &LocalWorkHandle,
        id: FileFetchId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, IntentError> {
        let subject = self.kernel()?.local_work_subject(handle)?;
        let mut status = self.file_fetch_status(handle, id)?.clone();
        if status.phase != FileFetchPhase::Pending {
            return Ok(status);
        }
        status.phase = FileFetchPhase::Cancelled;
        self.record_file_fetch(FetchBinding { subject, status }, entropy)
    }

    fn record_file_fetch(
        &mut self,
        binding: FetchBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<FileFetchStatus, IntentError> {
        self.work.fetches.apply(&binding)?;
        self.blocked = true;
        let status = binding.status.clone();
        let subject = binding.subject;
        let result = self.persist_event(SessionEvent::FileFetch(binding), Vec::new(), entropy);
        self.fetch_changes.changed(subject);
        result?;
        Ok(status)
    }
}
