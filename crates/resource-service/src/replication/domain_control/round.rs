use std::collections::{BTreeMap, BTreeSet, VecDeque};

use resource_core::authority::{Authority, DomainGenesis, DomainProposal, DomainRecovery};
use resource_core::replication::{AuthenticatedConnection, ReplicaDomainControlResponse};
use resource_core::repository::Repository;
use resource_core::{
    ControlRecord, ControlTransition, DeviceSession, DomainControlIntakeInvalidated,
    DomainControlPreviewStep, ReplicaDomainControlIntake, RuleError,
};
use resource_crypto::EntropySource;
use resource_types::codec::WireValue;
use resource_types::replication::ReplicaDomainControlRequest;
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, UserControlId, UserId};

use crate::{IntentError, ResourceSession};

/// Before ReplicaDomainControlResponse::Head arrives, captures local
/// qualification and expected genesis anchor without mutating Kernel.
///
/// ```compile_fail
/// use resource_service::DomainControlDiscovery;
/// fn copy(d: &DomainControlDiscovery) -> DomainControlDiscovery { d.clone() }
/// ```
#[must_use = "supply discovered domain-control head or drop this discovery handle"]
pub struct DomainControlDiscovery {
    intake: ReplicaDomainControlIntake,
}

impl DomainControlDiscovery {
    pub fn domain(&self) -> AccessDomainId {
        self.intake.domain()
    }

    pub fn expected_genesis(&self) -> DomainControlId {
        self.intake.expected_genesis()
    }

    pub fn invalidated(&self) -> DomainControlIntakeInvalidated {
        self.intake.invalidated()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Frame {
    Visit(DomainControlId),
    Finish(DomainControlId),
}

#[derive(Clone)]
enum StagedEntry {
    Active {
        canonical: Vec<u8>,
        parents: Vec<DomainControlId>,
        transition: ControlTransition,
    },
    Ready(Vec<u8>),
}

impl StagedEntry {
    fn canonical(&self) -> &[u8] {
        match self {
            Self::Active { canonical, .. } | Self::Ready(canonical) => canonical,
        }
    }
}

/// Two-phase causal domain-control reconciliation round. Phase 1 fetches
/// missing domain ancestors, runs domain-level provenance checks, surfaces any
/// missing participant UserControlId dependencies, and simulates empty-seal
/// recovery settlement without mutating Kernel; Phase 2 commits topologically.
///
/// ```compile_fail
/// use resource_service::ReplicaDomainControlRound;
/// fn copy(r: &ReplicaDomainControlRound) -> ReplicaDomainControlRound { r.clone() }
/// ```
#[must_use = "advance or drop this domain-control reconciliation round"]
pub struct ReplicaDomainControlRound {
    intake: ReplicaDomainControlIntake,
    stack: Vec<Frame>,
    staged: BTreeMap<DomainControlId, StagedEntry>,
    staged_order: Vec<(DomainControlId, ControlTransition)>,
    preview_index: usize,
    pending_commits: VecDeque<(DomainControlId, ControlTransition)>,
    commit_queue: VecDeque<(DomainControlId, ControlTransition)>,
    requested: Option<DomainControlId>,
    requested_ids: BTreeSet<DomainControlId>,
    bootstrap_anchor: Option<DomainControlId>,
    awaiting_user: Option<(UserId, UserControlId)>,
}

impl ReplicaDomainControlRound {
    pub fn domain(&self) -> AccessDomainId {
        self.intake.domain()
    }

    pub fn expected_genesis(&self) -> DomainControlId {
        self.intake.expected_genesis()
    }

    pub fn invalidated(&self) -> DomainControlIntakeInvalidated {
        self.intake.invalidated()
    }
}

/// One bounded causal step. Fetch and NeedUserControl occur only in Phase 1
/// before any commits; Retained and Settled occur in Phase 2 after preview.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaDomainControlStep {
    Fetch(DomainControlId),
    NeedUserControl {
        user: UserId,
        control: UserControlId,
    },
    Retained(DomainControlId),
    Settled(DomainControlId),
    Complete,
}

/// Staged is non-durable in-memory buffering; Retained is durable journal state.
/// Unavailable never discards previously staged transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaDomainControlRoundInput {
    Staged,
    Retained,
    Unavailable,
}

enum OriginalInput {
    Genesis(Box<DomainGenesis>),
    Control(Box<ControlRecord<DomainProposal>>),
    Recovery(Box<DomainRecovery>),
    Unavailable,
}

impl<R: Repository> ResourceSession<R> {
    pub fn begin_domain_control_discovery(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        expected_genesis: Option<DomainControlId>,
    ) -> Result<DomainControlDiscovery, IntentError> {
        let intake = self.kernel()?.open_replica_domain_control_intake(
            session,
            connection,
            domain,
            expected_genesis,
        )?;
        Ok(DomainControlDiscovery { intake })
    }

    pub fn check_domain_control_discovery(
        &self,
        discovery: &DomainControlDiscovery,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?.check_replica_domain_control_intake(
            &discovery.intake,
            session,
            connection,
        )?;
        Ok(())
    }

    pub fn start_replica_domain_control_round(
        &self,
        discovery: DomainControlDiscovery,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        seeds: &CanonicalSet<DomainControlId>,
    ) -> Result<ReplicaDomainControlRound, IntentError> {
        self.check_domain_control_discovery(&discovery, session, connection)?;
        if discovery.intake.is_bootstrap() && seeds.as_slice().is_empty() {
            return Err(RuleError::InvalidChange.into());
        }
        let stack = seed_stack(self, discovery.intake.domain(), seeds);
        Ok(ReplicaDomainControlRound::new(discovery.intake, stack))
    }

    pub fn begin_replica_domain_control_round(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        expected_genesis: Option<DomainControlId>,
        seeds: &CanonicalSet<DomainControlId>,
    ) -> Result<ReplicaDomainControlRound, IntentError> {
        let discovery =
            self.begin_domain_control_discovery(session, connection, domain, expected_genesis)?;
        self.start_replica_domain_control_round(discovery, session, connection, seeds)
    }

    pub fn check_replica_domain_control_round(
        &self,
        round: &ReplicaDomainControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .check_replica_domain_control_intake(&round.intake, session, connection)?;
        Ok(())
    }

    pub fn supply_replica_domain_control(
        &self,
        round: &mut ReplicaDomainControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        expected: DomainControlId,
        response: ReplicaDomainControlResponse,
    ) -> Result<ReplicaDomainControlRoundInput, IntentError> {
        self.check_replica_domain_control_round(round, session, connection)?;
        if !response.matches_request(
            ReplicaDomainControlRequest::Original(expected),
            round.domain(),
        ) {
            return Err(RuleError::WrongScope.into());
        }
        let input = match response {
            ReplicaDomainControlResponse::Genesis(value) => OriginalInput::Genesis(value),
            ReplicaDomainControlResponse::Control(value) => OriginalInput::Control(value),
            ReplicaDomainControlResponse::Recovery(value) => OriginalInput::Recovery(value),
            ReplicaDomainControlResponse::Unavailable => OriginalInput::Unavailable,
            ReplicaDomainControlResponse::Head(_) => return Err(RuleError::WrongScope.into()),
        };
        if !round.requested_ids.contains(&expected) {
            return Err(RuleError::WrongScope.into());
        }
        if matches!(input, OriginalInput::Unavailable) {
            return if round.requested == Some(expected) {
                Ok(ReplicaDomainControlRoundInput::Unavailable)
            } else {
                Err(RuleError::WrongScope.into())
            };
        }
        let domain = round.domain();
        if round.requested != Some(expected) {
            let (canonical, _, _) = self.precheck_domain_original(round, expected, &input, true)?;
            if self.has_retained_domain_control(domain, expected) {
                return Ok(ReplicaDomainControlRoundInput::Retained);
            }
            if round
                .staged
                .get(&expected)
                .is_some_and(|entry| entry.canonical() == canonical.as_slice())
            {
                return Ok(ReplicaDomainControlRoundInput::Staged);
            }
            return Err(RuleError::WrongScope.into());
        }

        let (canonical, parents, transition) =
            self.precheck_domain_original(round, expected, &input, false)?;
        if parents.iter().any(|parent| {
            *parent == expected
                || matches!(round.staged.get(parent), Some(StagedEntry::Active { .. }))
        }) {
            return Err(RuleError::InvalidChange.into());
        }

        let mut stack = round.stack.clone();
        let mut staged = round.staged.clone();
        let mut staged_order = round.staged_order.clone();
        let bootstrap_anchor = if matches!(transition, ControlTransition::CreateDomain(_)) {
            Some(expected)
        } else {
            round.bootstrap_anchor
        };
        let missing_parents: Vec<_> = parents
            .iter()
            .copied()
            .filter(|parent| {
                !self.has_retained_domain_control(domain, *parent)
                    && !round.intake.preview_has_control(*parent)
                    && !matches!(staged.get(parent), Some(StagedEntry::Ready(_)))
            })
            .collect();
        staged.insert(
            expected,
            StagedEntry::Active {
                canonical,
                parents,
                transition,
            },
        );
        stack.push(Frame::Finish(expected));
        for parent in missing_parents.into_iter().rev() {
            stack.push(Frame::Visit(parent));
        }

        loop {
            match stack.last().copied() {
                Some(Frame::Finish(id)) => {
                    stack.pop();
                    let Some(StagedEntry::Active {
                        canonical,
                        parents,
                        transition,
                    }) = staged.get(&id).cloned()
                    else {
                        return Err(IntentError::InvalidSessionState);
                    };
                    for parent in parents {
                        if !self.has_retained_domain_control(domain, parent)
                            && !round.intake.preview_has_control(parent)
                            && !matches!(staged.get(&parent), Some(StagedEntry::Ready(_)))
                        {
                            return Err(RuleError::MissingControl(parent.object_id()).into());
                        }
                    }
                    staged.insert(id, StagedEntry::Ready(canonical));
                    staged_order.push((id, transition));
                }
                Some(Frame::Visit(id))
                    if self.has_retained_domain_control(domain, id)
                        || round.intake.preview_has_control(id)
                        || matches!(staged.get(&id), Some(StagedEntry::Ready(_))) =>
                {
                    stack.pop();
                }
                _ => break,
            }
        }

        round.stack = stack;
        round.staged = staged;
        round.staged_order = staged_order;
        round.bootstrap_anchor = bootstrap_anchor;
        round.requested = None;
        Ok(ReplicaDomainControlRoundInput::Staged)
    }

    pub fn advance_replica_domain_control(
        &mut self,
        round: &mut ReplicaDomainControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaDomainControlStep, IntentError> {
        if let Some((user, control)) = round.awaiting_user {
            let kernel = self.kernel()?;
            if self.has_retained_user_control(user, control) {
                kernel.reset_domain_control_intake_preview(
                    &mut round.intake,
                    session,
                    connection,
                )?;
                round.awaiting_user = None;
                round.preview_index = 0;
                round.pending_commits.clear();
            } else {
                self.check_replica_domain_control_round(round, session, connection)?;
                return Ok(ReplicaDomainControlStep::NeedUserControl { user, control });
            }
        } else {
            self.check_replica_domain_control_round(round, session, connection)?;
        }

        if let Some(id) = round.requested {
            return Ok(ReplicaDomainControlStep::Fetch(id));
        }

        let domain = round.domain();
        while let Some(frame) = round.stack.pop() {
            match frame {
                Frame::Visit(id) => {
                    if self.has_retained_domain_control(domain, id)
                        || matches!(round.staged.get(&id), Some(StagedEntry::Ready(_)))
                    {
                        continue;
                    }
                    if matches!(round.staged.get(&id), Some(StagedEntry::Active { .. })) {
                        return Err(RuleError::InvalidChange.into());
                    }
                    round.requested = Some(id);
                    round.requested_ids.insert(id);
                    return Ok(ReplicaDomainControlStep::Fetch(id));
                }
                Frame::Finish(_) => return Err(IntentError::InvalidSessionState),
            }
        }

        if round.commit_queue.is_empty() && !round.staged_order.is_empty() {
            let kernel = self.kernel()?;
            if round.preview_index == 0 && kernel.has_unabsorbed_domain_suspension(&round.intake) {
                kernel.reset_domain_control_intake_preview(
                    &mut round.intake,
                    session,
                    connection,
                )?;
            }
            while round.preview_index < round.staged_order.len() {
                let (id, transition) = round.staged_order[round.preview_index].clone();
                match self
                    .kernel()?
                    .preview_domain_control_transition(&mut round.intake, &transition)?
                {
                    DomainControlPreviewStep::NeedUserControl { user, control } => {
                        round.awaiting_user = Some((user, control));
                        return Ok(ReplicaDomainControlStep::NeedUserControl { user, control });
                    }
                    DomainControlPreviewStep::Ready { settled_before } => {
                        for control in settled_before {
                            round.pending_commits.push_back((
                                control,
                                ControlTransition::FinishDomain {
                                    domain,
                                    control,
                                    facts: Vec::new(),
                                },
                            ));
                        }
                        round.pending_commits.push_back((id, transition));
                        round.preview_index += 1;
                    }
                }
            }
            self.kernel()?
                .check_domain_control_intake_participant(&round.intake)?;
            round.commit_queue = std::mem::take(&mut round.pending_commits);
            round.staged_order.clear();
            round.preview_index = 0;
        }

        let Some((id, transition)) = round.commit_queue.front().cloned() else {
            return Ok(ReplicaDomainControlStep::Complete);
        };
        match &transition {
            ControlTransition::FinishDomain {
                domain, control, ..
            } => {
                if self.is_domain_control_ready(*domain, *control) {
                    round.commit_queue.pop_front();
                    return Ok(ReplicaDomainControlStep::Settled(id));
                }
                self.apply_control(transition, entropy)?;
                round.commit_queue.pop_front();
                self.kernel()?
                    .record_domain_control_intake_commit(&mut round.intake)?;
                Ok(ReplicaDomainControlStep::Settled(id))
            }
            _ => {
                if self.has_retained_domain_control(domain, id) {
                    round.commit_queue.pop_front();
                    return Ok(ReplicaDomainControlStep::Retained(id));
                }
                self.apply_control(transition, entropy)?;
                round.commit_queue.pop_front();
                self.kernel()?
                    .record_domain_control_intake_commit(&mut round.intake)?;
                Ok(ReplicaDomainControlStep::Retained(id))
            }
        }
    }

    fn has_retained_domain_control(&self, domain: AccessDomainId, id: DomainControlId) -> bool {
        self.kernel().is_ok_and(|kernel| {
            kernel
                .authority(domain)
                .is_ok_and(|authority| authority.has_control(id))
        })
    }

    fn is_domain_control_ready(&self, domain: AccessDomainId, id: DomainControlId) -> bool {
        self.kernel().is_ok_and(|kernel| {
            kernel
                .authority(domain)
                .is_ok_and(|authority| authority.is_control_ready(id).unwrap_or(false))
        })
    }

    fn precheck_domain_original(
        &self,
        round: &ReplicaDomainControlRound,
        expected: DomainControlId,
        input: &OriginalInput,
        allow_retained_bootstrap_genesis: bool,
    ) -> Result<(Vec<u8>, Vec<DomainControlId>, ControlTransition), IntentError> {
        let domain = round.domain();
        match input {
            OriginalInput::Genesis(genesis) => {
                let allowed = round.intake.is_bootstrap()
                    || (allow_retained_bootstrap_genesis
                        && round.bootstrap_anchor == Some(expected));
                if !allowed {
                    return Err(RuleError::NotAuthorized.into());
                }
                Authority::precheck_genesis(genesis, domain, round.expected_genesis())?;
                if round
                    .bootstrap_anchor
                    .is_some_and(|anchor| anchor != expected)
                {
                    return Err(RuleError::InvalidChange.into());
                }
                Ok((
                    genesis.to_canonical_bytes(),
                    Vec::new(),
                    ControlTransition::CreateDomain(genesis.clone()),
                ))
            }
            OriginalInput::Control(record) => {
                Authority::precheck_control(record, domain)?;
                Ok((
                    record.to_canonical_bytes(),
                    vec![record.request.body.predecessor],
                    ControlTransition::ObserveDomain(record.clone()),
                ))
            }
            OriginalInput::Recovery(recovery) => {
                Authority::precheck_recovery(recovery, domain)?;
                Ok((
                    recovery.to_canonical_bytes(),
                    recovery.parents.as_slice().to_vec(),
                    ControlTransition::RecoverDomain(recovery.clone()),
                ))
            }
            OriginalInput::Unavailable => Err(RuleError::WrongScope.into()),
        }
    }
}

impl ReplicaDomainControlRound {
    fn new(intake: ReplicaDomainControlIntake, stack: Vec<Frame>) -> Self {
        Self {
            intake,
            stack,
            staged: BTreeMap::new(),
            staged_order: Vec::new(),
            preview_index: 0,
            pending_commits: VecDeque::new(),
            commit_queue: VecDeque::new(),
            requested: None,
            requested_ids: BTreeSet::new(),
            bootstrap_anchor: None,
            awaiting_user: None,
        }
    }
}

fn seed_stack(
    session: &ResourceSession<impl Repository>,
    domain: AccessDomainId,
    seeds: &CanonicalSet<DomainControlId>,
) -> Vec<Frame> {
    seeds
        .as_slice()
        .iter()
        .rev()
        .copied()
        .filter(|id| !session.has_retained_domain_control(domain, *id))
        .map(Frame::Visit)
        .collect()
}
