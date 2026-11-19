use protocol_crypto::EntropySource;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::{CanonicalSet, ObjectId, RetentionRootId};
use replica_kernel::files::ResourceMetadata;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};
use replica_kernel::retention::{
    CollectionPlan, DeletionTicket, ObjectDescriptor, ObjectLease, ObjectState, ProtectionRoot,
    Retention, RetentionError, RetentionTransition,
};
use replica_kernel::{
    FileReadHandle, PreparedAdmission, ReplicaFileIntake, ReplicaFileView, RuleError,
};

use super::{IntentError, ResourceSession, SessionEvent};

impl<R: Repository> ResourceSession<R> {
    pub(crate) fn check_object_repository(
        &self,
        objects: &impl ObjectRepository,
    ) -> Result<(), IntentError> {
        if self.store.store_id() != objects.store_id() {
            return Err(IntentError::InvalidStore);
        }
        Ok(())
    }

    /// No access is granted here. The host must check the exact capability and
    /// live lease first; physical crash leftovers are not published objects.
    pub(crate) fn read_indexed_object(
        &self,
        objects: &impl ObjectRepository,
        id: ObjectId,
    ) -> Result<CipherObjectV1, IntentError> {
        self.check_ready()?;
        self.check_object_repository(objects)?;
        match self.retention.object_state(id) {
            ObjectState::Missing => return Err(RetentionError::MissingObject(id).into()),
            ObjectState::Deleting => return Err(RetentionError::ObjectDeleting(id).into()),
            ObjectState::Present => {}
        }
        objects.read(id)?.ok_or(IntentError::MissingFileObject(id))
    }

    /// Host-only retention state, never a read capability or a backup receipt.
    pub fn retention(&self) -> Result<&Retention, IntentError> {
        self.check_ready()?;
        Ok(&self.retention)
    }

    pub fn protect_objects(
        &mut self,
        root: ProtectionRoot,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::Protect(root), entropy)
    }

    pub fn extend_protection(
        &mut self,
        root: RetentionRootId,
        objects: CanonicalSet<ObjectId>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::Extend { root, objects }, entropy)
    }

    pub fn complete_work_protection(
        &mut self,
        root: RetentionRootId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.apply_retention(RetentionTransition::CompleteOperation(root), entropy)
    }

    fn apply_retention(
        &mut self,
        transition: RetentionTransition,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        let generation = self.retention.generation();
        transition.apply(&mut self.retention)?;
        if self.retention.generation() == generation {
            return Ok(());
        }
        self.blocked = true;
        self.persist_event(SessionEvent::Retention(transition), Vec::new(), entropy)
    }

    /// This lease prevents local collection only. Every data output still
    /// requires its current kernel read handle; the lease grants no access.
    pub fn acquire_file_lease(
        &mut self,
        handle: &FileReadHandle,
    ) -> Result<ObjectLease, IntentError> {
        self.check_ready()?;
        let file = self.kernel.read_file_version(handle)?;
        Ok(self.retention.acquire(file.content.root_id())?)
    }

    pub fn release_object_lease(&mut self, lease: ObjectLease) -> Result<(), IntentError> {
        self.check_ready()?;
        Ok(self.retention.release(lease)?)
    }

    pub(crate) fn acquire_replica_file_lease(
        &mut self,
        view: &ReplicaFileView,
        connection: &AuthenticatedConnection,
    ) -> Result<ObjectLease, IntentError> {
        self.check_ready()?;
        let content = self.kernel.replica_file_content(view, connection)?;
        Ok(self.retention.acquire(content.root_id())?)
    }

    pub(crate) fn acquire_replica_intake_lease(
        &mut self,
        intake: &ReplicaFileIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<ObjectLease, IntentError> {
        self.check_ready()?;
        let content = self
            .kernel
            .replica_file_intake_content(intake, connection)?;
        Ok(self.retention.acquire(content.root_id())?)
    }

    pub(crate) fn cache_replica_body_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        intake: &ReplicaFileIntake,
        connection: &AuthenticatedConnection,
        object: &CipherObjectV1,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.publish_ciphertext_checked(objects, object, false, entropy, |session| {
            session
                .kernel()?
                .replica_file_intake_content(intake, connection)?;
            Ok(())
        })
    }

    pub(crate) fn acquire_prepared_file_lease(
        &mut self,
        prepared: &PreparedAdmission,
    ) -> Result<ObjectLease, IntentError> {
        self.check_ready()?;
        self.kernel.check_prepared_admission(prepared)?;
        let ResourceMetadata::File(file) = &prepared.fact().body().metadata else {
            return Err(RuleError::WrongResourceKind.into());
        };
        Ok(self.retention.acquire(file.content.root_id())?)
    }

    /// Release abandoned runtime readers before planning. This is host-only
    /// collection work: no material IO, journal entry, entropy or read right.
    pub fn plan_collection(
        &mut self,
        candidates: &CanonicalSet<ObjectId>,
    ) -> Result<CollectionPlan, IntentError> {
        self.check_ready()?;
        self.retention.reap_dropped_leases()?;
        Ok(self.retention.evaluate(candidates)?)
    }

    /// Rechecks the process-local plan, then durably marks its exact selection
    /// before returning any deletion tickets to the host.
    pub fn begin_collection(
        &mut self,
        plan: CollectionPlan,
        entropy: &mut impl EntropySource,
    ) -> Result<Vec<DeletionTicket>, IntentError> {
        self.check_ready()?;
        let objects = CanonicalSet::new(plan.objects().collect());
        let tickets = self.retention.begin_collection(plan)?;
        if tickets.is_empty() {
            return Ok(tickets);
        }
        self.blocked = true;
        self.persist_event(
            SessionEvent::Retention(RetentionTransition::BeginCollection(objects)),
            Vec::new(),
            entropy,
        )?;
        Ok(tickets)
    }

    /// The mutable session serializes the check, IO and completion. Old tasks
    /// cannot unlink a republished object by replaying a stale ticket.
    pub fn evict_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        ticket: DeletionTicket,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        self.retention.check_deletion(&ticket)?;
        self.check_object_repository(objects)?;
        objects.recover()?;
        let id = ticket.object();
        objects.remove(id)?;
        self.retention.finish_deletion(ticket)?;
        self.blocked = true;
        self.persist_event(
            SessionEvent::Retention(RetentionTransition::FinishDeletion(id)),
            Vec::new(),
            entropy,
        )
    }

    /// One recoverable scheduler step, without asking the user to reconstruct
    /// a plan or carry a ticket across a restart. No new deletion is selected.
    pub fn advance_collection(
        &mut self,
        objects: &mut impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<ObjectId>, IntentError> {
        self.check_ready()?;
        let Some(id) = self.retention.pending_deletions().next() else {
            return Ok(None);
        };
        let ticket = self.retention.resume_deletion(id)?;
        self.evict_object(objects, ticket, entropy)?;
        Ok(Some(id))
    }

    /// Publish ciphertext only under a previously durable protection root.
    /// The caller retains the DEK in encrypted work; this is not a saved file.
    pub fn publish_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.publish_ciphertext(objects, object, true, entropy)
    }

    /// Host-internal ingress for disposable, already-authorized remote cache
    /// bytes, never locally authored work. It grants no read/download ability
    /// and makes no offline, original-save or backup promise. Unindexed crash
    /// leftovers remain outside the collector's candidate inventory.
    pub fn cache_object(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.publish_ciphertext(objects, object, false, entropy)
    }

    fn publish_ciphertext(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        require_protection: bool,
        entropy: &mut impl EntropySource,
    ) -> Result<ObjectId, IntentError> {
        self.publish_ciphertext_checked(objects, object, require_protection, entropy, |_| Ok(()))
    }

    pub(crate) fn publish_ciphertext_checked(
        &mut self,
        objects: &mut impl ObjectRepository,
        object: &CipherObjectV1,
        require_protection: bool,
        entropy: &mut impl EntropySource,
        check: impl Fn(&Self) -> Result<(), IntentError>,
    ) -> Result<ObjectId, IntentError> {
        self.check_ready()?;
        check(self)?;
        self.check_object_repository(objects)?;
        let descriptor = ObjectDescriptor::of(object)?;
        let id = descriptor.id();
        self.retention.check_publication(&descriptor)?;
        if require_protection && !self.retention.is_protected(id) {
            return Err(IntentError::UnprotectedObject);
        }
        let recovered = objects.recover();
        check(self)?;
        recovered?;
        let published = objects.publish(object);
        check(self)?;
        if published? != id {
            return Err(RepositoryError::Corrupt.into());
        }
        self.apply_retention(RetentionTransition::RecordObject(descriptor), entropy)?;
        self.body_demands.published(id);
        check(self)?;
        Ok(id)
    }
}
