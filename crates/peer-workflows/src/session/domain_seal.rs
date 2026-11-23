use std::collections::{BTreeMap, VecDeque};

use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaDomainSealRequest;
use protocol_types::seal::HistorySealIndex;
use protocol_types::{AccessDomainId, DomainControlId, FactId};
use replica_kernel::authority::SealBoundaryPlan;
use replica_kernel::files::OpenedResourceFact;
use replica_kernel::replication::{AuthenticatedConnection, ReplicaDomainSealResponse};
use replica_kernel::repository::Repository;
use replica_kernel::{
    DeviceSession, ReplicaDomainControlView, ReplicaDomainSealIntake, ReplicaInvalidated, RuleError,
};

use super::{ControlGuardStage, ResourceSession};
use crate::IntentError;

/// One selected control's seal intake. Staged originals do not grant access or
/// confirmation until each candidate and the complete seal are committed.
///
/// ```compile_fail
/// use peer_workflows::ReplicaDomainSealRound;
/// fn copy(round: &ReplicaDomainSealRound) -> ReplicaDomainSealRound { round.clone() }
/// ```
#[must_use = "advance or drop this domain-seal round"]
pub struct ReplicaDomainSealRound {
    intake: ReplicaDomainSealIntake,
    index: Option<HistorySealIndex>,
    missing: VecDeque<FactId>,
    staged: BTreeMap<FactId, OpenedResourceFact>,
    phase_cache: crate::facts::PhaseSecretCache,
    requested: Option<ReplicaDomainSealRequest>,
}

impl ReplicaDomainSealRound {
    pub fn domain(&self) -> AccessDomainId {
        self.intake.domain()
    }

    pub fn control(&self) -> DomainControlId {
        self.intake.control()
    }

    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.intake.invalidated()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaDomainSealStep {
    FetchIndex(DomainControlId),
    FetchFact {
        control: DomainControlId,
        fact: FactId,
    },
    RetainedFact(FactId),
    Settled(DomainControlId),
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaDomainSealRoundInput {
    AcceptedIndex,
    StagedFact,
    RetainedFact,
    Unavailable,
}

impl<R: Repository> ResourceSession<R> {
    pub fn replica_domain_seal_response(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        request: ReplicaDomainSealRequest,
    ) -> Result<ReplicaDomainSealResponse, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let kernel = self.kernel()?;
        kernel.check_replica_domain_control_view(view, connection)?;
        let control = request.control();
        match kernel.check_replica_domain_seal_control(view, connection, control) {
            Ok(()) => {}
            Err(RuleError::NotAuthorized) => return Ok(ReplicaDomainSealResponse::Unavailable),
            Err(error) => return Err(error.into()),
        }
        let index =
            self.local_history_seal_index_with_guard(view.domain(), control, &mut || {
                self.kernel()?
                    .check_replica_domain_control_view(view, connection)?;
                Ok(())
            })?;
        let Some(index) = index else {
            return Ok(ReplicaDomainSealResponse::Unavailable);
        };
        let kernel = self.kernel()?;
        match kernel.check_replica_domain_seal_index(view, connection, control, &index) {
            Ok(()) => {}
            Err(RuleError::NotAuthorized) => return Ok(ReplicaDomainSealResponse::Unavailable),
            Err(error) => return Err(error.into()),
        }
        match request {
            ReplicaDomainSealRequest::Index(_) => {
                Ok(ReplicaDomainSealResponse::Index(Box::new(index)))
            }
            ReplicaDomainSealRequest::Fact { fact, .. } => {
                match kernel.replica_domain_seal_fact(view, connection, control, &index, fact) {
                    Ok(original) => Ok(ReplicaDomainSealResponse::Fact(Box::new(original.clone()))),
                    Err(RuleError::NotAuthorized) => Ok(ReplicaDomainSealResponse::Unavailable),
                    Err(error) => Err(error.into()),
                }
            }
        }
    }

    pub fn check_replica_domain_seal_facts(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        control: DomainControlId,
        facts: &[FactId],
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.kernel
            .check_replica_domain_seal_facts_in_memory(view, connection, control, facts)?;
        Ok(())
    }

    pub fn begin_replica_domain_seal_round(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<ReplicaDomainSealRound, IntentError> {
        let intake = self
            .kernel()?
            .open_replica_domain_seal_intake(session, connection, domain, control)?;
        Ok(ReplicaDomainSealRound {
            intake,
            index: None,
            missing: VecDeque::new(),
            staged: BTreeMap::new(),
            phase_cache: crate::facts::PhaseSecretCache::new(),
            requested: None,
        })
    }

    pub fn check_replica_domain_seal_round(
        &self,
        round: &ReplicaDomainSealRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .check_replica_domain_seal_intake(&round.intake, session, connection)?;
        Ok(())
    }

    pub fn supply_replica_domain_seal(
        &self,
        round: &mut ReplicaDomainSealRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        request: ReplicaDomainSealRequest,
        response: ReplicaDomainSealResponse,
    ) -> Result<ReplicaDomainSealRoundInput, IntentError> {
        self.check_replica_domain_seal_round(round, session, connection)?;
        if round.requested != Some(request) {
            return Err(RuleError::WrongScope.into());
        }
        if matches!(response, ReplicaDomainSealResponse::Unavailable) {
            return Ok(ReplicaDomainSealRoundInput::Unavailable);
        }
        let domain = round.domain();
        match (request, response) {
            (ReplicaDomainSealRequest::Index(_), ReplicaDomainSealResponse::Index(index)) => {
                if index.domain() != domain
                    || Some(index.commitment()) != round.intake.expected_seal()
                {
                    return Err(RuleError::NonClosedSeal.into());
                }
                round.missing = self
                    .kernel()?
                    .missing_domain_seal_facts(domain, &index)?
                    .into();
                round.index = Some(*index);
                round.requested = None;
                Ok(ReplicaDomainSealRoundInput::AcceptedIndex)
            }
            (
                ReplicaDomainSealRequest::Fact { fact, .. },
                ReplicaDomainSealResponse::Fact(original),
            ) => {
                let index = round.index.as_ref().ok_or(RuleError::WrongScope)?;
                let context = &original.encrypted.header.context;
                if original.id() != fact
                    || context.domain != domain
                    || !index
                        .claims()
                        .get(&context.resource)
                        .is_some_and(|ids| ids.as_slice().binary_search(&fact).is_ok())
                    || round.missing.front() != Some(&fact)
                {
                    return Err(RuleError::WrongScope.into());
                }
                if self
                    .kernel()?
                    .has_resource_fact(domain, context.resource, fact)?
                {
                    round.missing.pop_front();
                    round.requested = None;
                    return Ok(ReplicaDomainSealRoundInput::RetainedFact);
                }
                let opened = crate::facts::open_original_cached_with_guard(
                    &self.kernel,
                    &self.store,
                    &original,
                    &mut round.phase_cache,
                    &mut |kernel| {
                        kernel.check_replica_domain_seal_intake(
                            &round.intake,
                            session,
                            connection,
                        )?;
                        Ok(())
                    },
                )?;
                round.staged.insert(fact, opened);
                round.missing.pop_front();
                round.requested = None;
                Ok(ReplicaDomainSealRoundInput::StagedFact)
            }
            _ => Err(RuleError::WrongScope.into()),
        }
    }

    pub fn advance_replica_domain_seal(
        &mut self,
        round: &mut ReplicaDomainSealRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaDomainSealStep, IntentError> {
        self.check_replica_domain_seal_round(round, session, connection)?;
        let domain = round.domain();
        let control = round.control();
        let Some(seal) = round.intake.expected_seal() else {
            return Ok(ReplicaDomainSealStep::Complete);
        };
        if !seal.is_empty(domain) && round.index.is_none() {
            round.requested = Some(ReplicaDomainSealRequest::Index(control));
            return Ok(ReplicaDomainSealStep::FetchIndex(control));
        }
        if let Some(&fact) = round.missing.front() {
            round.requested = Some(ReplicaDomainSealRequest::Fact { control, fact });
            return Ok(ReplicaDomainSealStep::FetchFact { control, fact });
        }
        if !round.staged.is_empty() {
            let (id, opened) = round
                .staged
                .iter()
                .find_map(|(&id, opened)| {
                    (!opened
                        .body()
                        .parents
                        .as_slice()
                        .iter()
                        .any(|parent| round.staged.contains_key(parent)))
                    .then_some((id, opened))
                })
                .ok_or(RuleError::InvalidResourceMetadata)?;
            let opened = opened.clone();
            self.retain_opened_history_candidate_with_guard(&opened, entropy, &mut |kernel| {
                kernel.check_replica_domain_seal_intake(&round.intake, session, connection)?;
                Ok(())
            })?;
            round.staged.remove(&id);
            return Ok(ReplicaDomainSealStep::RetainedFact(id));
        }
        self.settle_replica_domain_seal(round, session, connection, entropy)
    }

    pub fn advance_replica_domain_seal_batched(
        &mut self,
        round: &mut ReplicaDomainSealRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaDomainSealStep, IntentError> {
        self.check_replica_domain_seal_round(round, session, connection)?;
        let domain = round.domain();
        let control = round.control();
        let Some(seal) = round.intake.expected_seal() else {
            return Ok(ReplicaDomainSealStep::Complete);
        };
        if !seal.is_empty(domain) && round.index.is_none() {
            round.requested = Some(ReplicaDomainSealRequest::Index(control));
            return Ok(ReplicaDomainSealStep::FetchIndex(control));
        }
        if let Some(&fact) = round.missing.front() {
            round.requested = Some(ReplicaDomainSealRequest::Fact { control, fact });
            return Ok(ReplicaDomainSealStep::FetchFact { control, fact });
        }
        if !round.staged.is_empty() {
            let ordered_ids = topo_sort_staged_facts(&round.staged)?;
            self.kernel
                .check_replica_domain_seal_intake(&round.intake, session, connection)?;
            let mut originals = Vec::with_capacity(ordered_ids.len());
            let mut last_id = None;
            for id in &ordered_ids {
                let opened = round
                    .staged
                    .get(id)
                    .ok_or(RuleError::InvalidResourceMetadata)?;
                match self.kernel.retain_history_candidate(opened) {
                    Ok(retained_id) => {
                        originals.push(opened.original_arc());
                        last_id = Some(retained_id);
                    }
                    Err(err) => {
                        if !originals.is_empty() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort flush of already-validated prefix before returning the primary history error"
                            )]
                            let _ = self.persist_event_with_guard(
                                super::SessionEvent::RetainReplicaBatch(originals),
                                Vec::new(),
                                None,
                                entropy,
                                &mut |kernel| {
                                    kernel.check_replica_domain_seal_intake(
                                        &round.intake,
                                        session,
                                        connection,
                                    )?;
                                    Ok(())
                                },
                            );
                        }
                        return Err(err.into());
                    }
                }
            }
            self.persist_event_with_guard(
                super::SessionEvent::RetainReplicaBatch(originals),
                Vec::new(),
                None,
                entropy,
                &mut |kernel| {
                    kernel.check_replica_domain_seal_intake(&round.intake, session, connection)?;
                    Ok(())
                },
            )?;
            round.staged.clear();
            let last_id = last_id.ok_or(RuleError::InvalidResourceMetadata)?;
            return Ok(ReplicaDomainSealStep::RetainedFact(last_id));
        }
        self.settle_replica_domain_seal(round, session, connection, entropy)
    }

    fn settle_replica_domain_seal(
        &mut self,
        round: &mut ReplicaDomainSealRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaDomainSealStep, IntentError> {
        let domain = round.domain();
        let control = round.control();
        let empty = HistorySealIndex::empty(domain);
        let index = round.index.as_ref().unwrap_or(&empty);
        let transition = self
            .kernel()?
            .plan_domain_completion(domain, control, index)?;
        self.apply_control_with_guard(transition, false, entropy, &mut |kernel, stage| {
            match stage {
                ControlGuardStage::Applied => kernel.record_replica_domain_seal_completion(
                    &mut round.intake,
                    session,
                    connection,
                )?,
                ControlGuardStage::Before | ControlGuardStage::Persist => {
                    kernel.check_replica_domain_seal_intake(&round.intake, session, connection)?
                }
            }
            Ok(())
        })?;
        Ok(ReplicaDomainSealStep::Settled(control))
    }

    pub fn finish_empty_domain_seal(
        &mut self,
        domain: AccessDomainId,
        control: DomainControlId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let seal = self.kernel()?.check_domain_seal_pending(domain, control)?;
        if !seal.is_empty(domain) {
            return Err(RuleError::NonClosedSeal.into());
        }
        let transition = self.kernel()?.plan_domain_completion(
            domain,
            control,
            &HistorySealIndex::empty(domain),
        )?;
        self.apply_control(transition, entropy)
    }

    pub fn seal_boundary_plan(
        &self,
        domain: AccessDomainId,
        through: DomainControlId,
    ) -> Result<SealBoundaryPlan, IntentError> {
        let authority = self.kernel()?.authority(domain)?;
        authority.qualified_control()?;
        Ok(authority.seal_boundary_plan(through)?)
    }
}

fn topo_sort_staged_facts(
    staged: &BTreeMap<FactId, OpenedResourceFact>,
) -> Result<Vec<FactId>, IntentError> {
    let mut in_degree: BTreeMap<FactId, usize> = BTreeMap::new();
    let mut children: BTreeMap<FactId, Vec<FactId>> = BTreeMap::new();
    for (&id, opened) in staged {
        let mut deg = 0_usize;
        for &parent in opened.body().parents.as_slice() {
            if staged.contains_key(&parent) {
                deg += 1;
                children.entry(parent).or_default().push(id);
            }
        }
        in_degree.insert(id, deg);
    }

    let mut queue = VecDeque::new();
    for (&id, &deg) in &in_degree {
        if deg == 0 {
            queue.push_back(id);
        }
    }

    let mut ordered = Vec::with_capacity(staged.len());
    while let Some(id) = queue.pop_front() {
        ordered.push(id);
        if let Some(deps) = children.get(&id) {
            for &child in deps {
                if let Some(deg) = in_degree.get_mut(&child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if ordered.len() != staged.len() {
        return Err(RuleError::InvalidResourceMetadata.into());
    }
    Ok(ordered)
}
