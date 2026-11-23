use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::{DeviceSigner, EntropySource, LocalStoreKey};
use protocol_types::local::RecordRevision;
use protocol_types::seal::ResourceSealProof;
use protocol_types::{
    AccessDomainId, DomainControlId, LocalRecordId, LocalStoreId, ObjectId, ResourceRef,
};
use replica_kernel::replication::{AuthenticatedConnection, ReplicaDomainCatalogResponse};
use replica_kernel::repository::{RecordWrite, Repository};
use replica_kernel::retention::Retention;
use replica_kernel::{Caller, DeviceSession, Kernel, Subject};

use crate::control_evidence::ControlEvidenceIndex;
use crate::control_work::DomainControlWorkIndex;
use crate::custody::CustodyIndex;
use crate::fetch::FetchChanges;
use crate::invitation::InvitationIndex;
use crate::journal::{SessionCheckpoint, SessionEvent, SessionFrontier};
use crate::key_shards::InstalledKeyShardIndex;
use crate::onboarding::UserSetupState;
use crate::operation::FileOperation;
use crate::outbox::ManagementOutboxIndex;
use crate::pairing::PairingIndex;
use crate::protection::{ProtectionChanges, ProtectionIndex};
use crate::replication::BodyDemands;
use crate::seal_cache::{CachedResourceSealProof, ResourceSealProofIndex};
use crate::snapshot::KernelReplayEntry;
use crate::store::{ClosedStore, EncryptedStore};
use crate::work::WorkIndex;
use crate::write_grants::WriteResourceGrantIndex;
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
mod persistence;
mod private_keys;
pub use private_keys::LocalUserKeys;
mod domain_seal;
mod protection;
mod public_read;
mod recovery;
mod replication;
mod rotation;
mod seals;
mod secrets;
pub use domain_seal::{ReplicaDomainSealRound, ReplicaDomainSealRoundInput, ReplicaDomainSealStep};
mod convergence;
pub use convergence::DomainMaterialReconciliation;
mod work;
mod write_grants;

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
    write_grants: WriteResourceGrantIndex,
    pub(crate) body_demands: BodyDemands,
    fetch_changes: FetchChanges,
    protection_changes: ProtectionChanges,
    recovery_request: Option<Arc<()>>,
    frontier: SessionFrontier,
    pending: Option<PendingTransition>,
    blocked: bool,
    locked: bool,
    unflushed_replay: Vec<KernelReplayEntry>,
    unflushed_effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
    replay_segments: Vec<ObjectId>,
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

    pub fn seal_cache_generation(&self) -> u64 {
        self.seal_cache.generation()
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
