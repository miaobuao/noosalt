use std::collections::BTreeSet;

use protocol_crypto::EntropySource;
use protocol_types::{CanonicalSet, DomainControlId, FactId, ResourceRef};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::Repository;
use replica_kernel::{ReplicaCandidateStatus, ReplicaIntake, ReplicaInvalidated, RuleError};

use crate::{IntentError, ResourceSession};

mod body;
pub use body::{ReplicaBodyStep, ReplicaBodyStream};
mod causal;
mod custody;
pub use custody::{
    ColdCustodyBodyInput, ColdCustodyBodyRound, ColdCustodyBodyStep, ReplicaCustodyUploadInput,
    ReplicaCustodyUploadRound, ReplicaCustodyUploadStep, open_cold_custody_bundle,
};
mod demands;
pub(crate) use demands::BodyDemands;
pub use demands::{ReplicaBodyTransfer, ReplicaBodyWait};
mod domain_control;
pub use domain_control::{
    DomainControlDiscovery, ReplicaDomainControlRound, ReplicaDomainControlRoundInput,
    ReplicaDomainControlStep,
};
mod domain_sync;
pub use domain_sync::{DomainBodyBatchOutcome, DomainBodyIntake, DomainFactBatchOutcome};
mod fetch;
pub use fetch::{ReplicaBodyFetchStep, ReplicaBodyInput, ReplicaBodyRound};
mod inventory;
pub use inventory::{ReplicaInventoryInput, ReplicaInventoryRound, ReplicaInventoryStep};
mod seals;
pub use seals::ReplicaResourceSealSource;
mod source;
pub use source::ReplicaMetadataSource;
mod user_control;
pub use user_control::{
    DomainUserControlDiscovery, RecoveryUserControlDiscovery, ReplicaUserControlInput,
    ReplicaUserControlRound, ReplicaUserControlRoundInput, ReplicaUserControlStep,
};
mod traversal;
pub use traversal::ReplicaBodySelection;

/// A bounded-step fetch of explicitly requested metadata and its dependencies.
/// Pending originals are ciphertext in memory, not accepted metadata. Durable
/// candidates remain solely in the ordinary session journal. A fresh round
/// rederives missing work after reconnect/restart; this state restores no right.
pub struct ReplicaMetadataRound {
    intake: ReplicaIntake,
    remaining: Vec<FactId>,
    pending: Vec<PendingOriginal>,
    pending_ids: BTreeSet<FactId>,
    requested: Option<FactId>,
    requested_ids: BTreeSet<FactId>,
}

struct PendingOriginal {
    id: FactId,
    original: SignedResourceFact,
    dependencies: Vec<FactId>,
}

impl ReplicaMetadataRound {
    pub fn target(&self) -> ResourceRef {
        self.intake.target()
    }

    /// Original kernel-scope invalidation, not progress or storage readiness.
    /// Dropping this wait does not cancel the round or its persistent wish.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.intake.invalidated()
    }
}

/// Fetches require the sender's independent output qualification. Retained and
/// Complete describe only durable metadata for this round, not current shared
/// eligibility, full inventory discovery, bodies, keys, saving or protection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaMetadataStep {
    Fetch(FactId),
    Retained(FactId),
    Complete,
}

/// WaitingDependencies is not a durable acknowledgement: dropping the round
/// loses that buffered original. Its sender must retain it until acknowledged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaMetadataInput {
    Retained,
    WaitingDependencies,
}

impl<R: Repository> ResourceSession<R> {
    /// Current receiver qualification only; no material IO, dependency walk,
    /// candidate transaction or progress is implied by a successful check.
    pub fn check_replica_metadata_round(
        &self,
        round: &ReplicaMetadataRound,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .check_replica_intake(&round.intake, connection)
            .map_err(Into::into)
    }

    /// Locate the policy named by this round's exact outstanding response,
    /// without reading material or accepting metadata. The policy is a fetch
    /// hint: receiving its envelope still requires independent current caller,
    /// selected ancestry and recipient checks. Already retained facts need no
    /// material and return None.
    pub fn replica_metadata_candidate_policy(
        &self,
        round: &ReplicaMetadataRound,
        connection: &AuthenticatedConnection,
        expected: FactId,
        original: &SignedResourceFact,
    ) -> Result<Option<DomainControlId>, IntentError> {
        self.check_replica_metadata_round(round, connection)?;
        if round.requested != Some(expected) {
            return Err(RuleError::WrongScope.into());
        }
        let status = self.kernel()?.check_replica_candidate(
            &round.intake,
            connection,
            expected,
            original,
        )?;
        Ok((status == ReplicaCandidateStatus::Missing)
            .then_some(original.encrypted.header.context.policy))
    }

    /// Seeds are untrusted fetch hints, not a complete inventory certificate.
    /// Planning uses retained metadata only, without material IO or entropy.
    pub fn begin_replica_metadata(
        &self,
        intake: ReplicaIntake,
        connection: &AuthenticatedConnection,
        seeds: &CanonicalSet<FactId>,
    ) -> Result<ReplicaMetadataRound, IntentError> {
        let missing = self
            .kernel()?
            .missing_replica_facts(&intake, connection, seeds)?;
        Ok(ReplicaMetadataRound {
            intake,
            remaining: missing.as_slice().iter().rev().copied().collect(),
            pending: Vec::new(),
            pending_ids: BTreeSet::new(),
            requested: None,
            requested_ids: BTreeSet::new(),
        })
    }

    /// One scheduler step reports at most one retained fact, including facts
    /// received elsewhere since planning. Missing parents are fetched
    /// depth-first. Without a response, calls repeat the same request unless
    /// another intake has durably retained it.
    /// Even empty/completed rounds recheck the original live qualification.
    pub fn advance_replica_metadata(
        &mut self,
        round: &mut ReplicaMetadataRound,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaMetadataStep, IntentError> {
        self.check_replica_metadata_round(round, connection)?;
        if let Some(id) = round.requested {
            // Another live intake may have retained this original while the
            // network response was in flight. Do not await redundant bytes.
            if self
                .kernel()?
                .missing_replica_facts(&round.intake, connection, &CanonicalSet::new(vec![id]))?
                .as_slice()
                .is_empty()
            {
                round.requested = None;
                return Ok(ReplicaMetadataStep::Retained(id));
            }
            return Ok(ReplicaMetadataStep::Fetch(id));
        }
        loop {
            let next = if let Some(pending) = round.pending.last_mut() {
                pending.dependencies.pop()
            } else {
                round.remaining.pop()
            };
            if let Some(id) = next {
                if self
                    .kernel()?
                    .missing_replica_facts(&round.intake, connection, &CanonicalSet::new(vec![id]))?
                    .as_slice()
                    .is_empty()
                {
                    return Ok(ReplicaMetadataStep::Retained(id));
                }
                round.requested = Some(id);
                round.requested_ids.insert(id);
                return Ok(ReplicaMetadataStep::Fetch(id));
            }
            let Some(pending) = round.pending.last() else {
                return Ok(ReplicaMetadataStep::Complete);
            };
            let id = pending.id;
            match self.receive_replica_candidate(
                &round.intake,
                connection,
                id,
                &pending.original,
                entropy,
            ) {
                Ok(id) => {
                    round.pending.pop();
                    round.pending_ids.remove(&id);
                    return Ok(ReplicaMetadataStep::Retained(id));
                }
                Err(IntentError::Rule(RuleError::MissingFact(id))) => {
                    if let Some(pending) = round.pending.last_mut() {
                        pending.dependencies.push(id);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Feed only a requested exact original through the existing receiver.
    /// Only a validated missing-dependency result buffers an original; invalid
    /// metadata is not staged as a candidate. Duplicate retained or buffered
    /// responses do no material IO, write no journal and consume no entropy.
    pub fn supply_replica_metadata(
        &mut self,
        round: &mut ReplicaMetadataRound,
        connection: &AuthenticatedConnection,
        expected: FactId,
        original: &SignedResourceFact,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaMetadataInput, IntentError> {
        self.check_replica_metadata_round(round, connection)?;
        if !round.requested_ids.contains(&expected) {
            return Err(RuleError::WrongScope.into());
        }
        if round.requested != Some(expected) {
            let status = self.kernel()?.check_replica_candidate(
                &round.intake,
                connection,
                expected,
                original,
            )?;
            return if status == ReplicaCandidateStatus::Retained {
                Ok(ReplicaMetadataInput::Retained)
            } else if round.pending_ids.contains(&expected) {
                Ok(ReplicaMetadataInput::WaitingDependencies)
            } else {
                Err(RuleError::WrongScope.into())
            };
        }
        match self.receive_replica_candidate(&round.intake, connection, expected, original, entropy)
        {
            Ok(_) => {
                round.requested = None;
                Ok(ReplicaMetadataInput::Retained)
            }
            Err(IntentError::Rule(RuleError::MissingFact(id))) => {
                let mut dependencies = self
                    .kernel()?
                    .missing_replica_facts(
                        &round.intake,
                        connection,
                        &original.encrypted.header.context.parents,
                    )?
                    .as_slice()
                    .to_vec();
                if !dependencies.contains(&id) {
                    dependencies.push(id);
                }
                dependencies.sort_unstable_by(|a, b| b.cmp(a));
                round.pending.push(PendingOriginal {
                    id: expected,
                    original: original.clone(),
                    dependencies,
                });
                round.pending_ids.insert(expected);
                round.requested = None;
                Ok(ReplicaMetadataInput::WaitingDependencies)
            }
            Err(error) => Err(error),
        }
    }
}
