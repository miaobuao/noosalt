use std::collections::{BTreeSet, VecDeque};

use resource_core::identity::{DeviceChanges, Identity, UserGenesis, UserRecovery};
use resource_core::replication::{
    AuthenticatedConnection, RecoveryUserControlResponse, ReplicaDomainUserControlResponse,
    ReplicaUserControlResponse,
};
use resource_core::repository::Repository;
use resource_core::{
    ControlRecord, ControlTransition, DeviceSession, ReplicaUserControlIntake, RuleError,
    UserControlIntakeInvalidated,
};
use resource_crypto::{EntropySource, VerifiedRecoveryMaterial};
use resource_types::codec::WireValue;
use resource_types::replication::{
    RecoveryUserControlRequest, ReplicaDomainUserControlRequest, ReplicaUserControlRequest,
};
use resource_types::{
    AccessDomainId, CanonicalSet, IdentityProfileId, UserControlId, UserId,
    recovery::RecoveryPublicKey,
};

use crate::session::ControlGuardStage;
use crate::{IntentError, ResourceSession};

use super::super::causal::CausalStaging;

/// Before RecoveryUserControlResponse::Heads arrives, captures local recovery
/// qualification (including UserSetupConflict checks) without mutating Kernel.
///
/// ```compile_fail
/// use resource_service::RecoveryUserControlDiscovery;
/// fn copy(d: &RecoveryUserControlDiscovery) -> RecoveryUserControlDiscovery { d.clone() }
/// ```
#[must_use = "supply discovered recovery heads or drop this discovery handle"]
pub struct RecoveryUserControlDiscovery {
    intake: ReplicaUserControlIntake,
}

impl RecoveryUserControlDiscovery {
    pub fn user(&self) -> UserId {
        self.intake.user()
    }

    pub fn invalidated(&self) -> UserControlIntakeInvalidated {
        self.intake.invalidated()
    }
}

/// Before ReplicaDomainUserControlResponse::Heads arrives, captures domain
/// participant reconciliation qualification without mutating Kernel.
///
/// ```compile_fail
/// use resource_service::DomainUserControlDiscovery;
/// fn copy(d: &DomainUserControlDiscovery) -> DomainUserControlDiscovery { d.clone() }
/// ```
#[must_use = "supply discovered domain-participant heads or drop this discovery handle"]
pub struct DomainUserControlDiscovery {
    intake: ReplicaUserControlIntake,
}

impl DomainUserControlDiscovery {
    pub fn domain(&self) -> AccessDomainId {
        self.intake.domain().expect("domain participant discovery")
    }

    pub fn user(&self) -> UserId {
        self.intake.user()
    }

    pub fn invalidated(&self) -> UserControlIntakeInvalidated {
        self.intake.invalidated()
    }
}

/// Two-phase causal own-user reconciliation round. Phase 1 stages missing
/// ancestors without mutating Kernel; Phase 2 commits in topological order.
///
/// ```compile_fail
/// use resource_service::ReplicaUserControlRound;
/// fn copy(r: &ReplicaUserControlRound) -> ReplicaUserControlRound { r.clone() }
/// ```
#[must_use = "advance or drop this user-control reconciliation round"]
pub struct ReplicaUserControlRound {
    intake: ReplicaUserControlIntake,
    staging: CausalStaging<UserControlId, ControlTransition>,
    commit_queue: VecDeque<(UserControlId, ControlTransition)>,
    requested: Option<UserControlId>,
    requested_ids: BTreeSet<UserControlId>,
    bootstrap_anchor: Option<UserControlId>,
}

impl ReplicaUserControlRound {
    pub fn domain(&self) -> Option<AccessDomainId> {
        self.intake.domain()
    }

    pub fn user(&self) -> UserId {
        self.intake.user()
    }

    pub fn invalidated(&self) -> UserControlIntakeInvalidated {
        self.intake.invalidated()
    }
}

/// One bounded causal step. Fetch occurs only in Phase 1 before any commits;
/// Retained occurs only in Phase 2 after all ancestors of the branch validate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaUserControlStep {
    Fetch(UserControlId),
    Retained(UserControlId),
    Complete,
}

/// Staged is non-durable in-memory buffering; Retained is durable journal state.
/// Unavailable never discards previously staged transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaUserControlRoundInput {
    Staged,
    Retained,
    Unavailable,
}

enum OriginalInput {
    Genesis(Box<UserGenesis>),
    Control(Box<ControlRecord<DeviceChanges>>),
    Recovery(Box<UserRecovery>),
    Unavailable,
}

#[derive(Clone, Copy)]
enum RoundMode<'a> {
    Device(&'a DeviceSession),
    Recovery,
    DomainParticipant {
        session: &'a DeviceSession,
        domain: AccessDomainId,
    },
}

impl<R: Repository> ResourceSession<R> {
    pub fn begin_replica_user_control_round(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, IntentError> {
        let intake = self
            .kernel()?
            .open_replica_user_control_intake(session, connection)?;
        let stack = seed_stack(self, intake.user(), seeds);
        Ok(ReplicaUserControlRound::new(intake, stack))
    }

    pub fn begin_recovery_user_control_discovery(
        &self,
        material: &VerifiedRecoveryMaterial,
        connection: &AuthenticatedConnection,
    ) -> Result<RecoveryUserControlDiscovery, IntentError> {
        let kernel = self.kernel()?;
        let intake = kernel.open_recovery_user_control_intake(material, connection)?;
        if kernel.identity(material.binding().user).is_err() && self.user_setup_status()?.is_some()
        {
            return Err(IntentError::UserSetupConflict);
        }
        Ok(RecoveryUserControlDiscovery { intake })
    }

    pub fn check_recovery_user_control_discovery(
        &self,
        discovery: &RecoveryUserControlDiscovery,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        kernel.check_recovery_user_control_intake(&discovery.intake, connection)?;
        if discovery.intake.is_recovery_bootstrap() && self.user_setup_status()?.is_some() {
            return Err(IntentError::UserSetupConflict);
        }
        Ok(())
    }

    pub fn start_recovery_user_control_round(
        &self,
        discovery: RecoveryUserControlDiscovery,
        connection: &AuthenticatedConnection,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, IntentError> {
        self.check_recovery_user_control_discovery(&discovery, connection)?;
        if discovery.intake.is_recovery_bootstrap() && seeds.as_slice().is_empty() {
            return Err(RuleError::InvalidChange.into());
        }
        let stack = seed_stack(self, discovery.intake.user(), seeds);
        Ok(ReplicaUserControlRound::new(discovery.intake, stack))
    }

    pub fn begin_recovery_user_control_round(
        &self,
        material: &VerifiedRecoveryMaterial,
        connection: &AuthenticatedConnection,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, IntentError> {
        let discovery = self.begin_recovery_user_control_discovery(material, connection)?;
        self.start_recovery_user_control_round(discovery, connection, seeds)
    }

    pub fn begin_domain_user_control_discovery(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<DomainUserControlDiscovery, IntentError> {
        let kernel = self.kernel()?;
        let intake = kernel.open_domain_user_control_intake(session, connection, domain, user)?;
        if intake.is_bootstrap()
            && self
                .user_setup_status()?
                .is_some_and(|status| status.identity.is_none())
        {
            return Err(IntentError::UserSetupConflict);
        }
        Ok(DomainUserControlDiscovery { intake })
    }

    pub fn check_domain_user_control_discovery(
        &self,
        discovery: &DomainUserControlDiscovery,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        kernel.check_domain_user_control_intake(&discovery.intake, session, connection, domain)?;
        if discovery.intake.is_bootstrap()
            && self
                .user_setup_status()?
                .is_some_and(|status| status.identity.is_none())
        {
            return Err(IntentError::UserSetupConflict);
        }
        Ok(())
    }

    pub fn start_domain_user_control_round(
        &self,
        discovery: DomainUserControlDiscovery,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, IntentError> {
        self.try_start_domain_user_control_round(discovery, session, connection, domain, seeds)
            .map_err(|failure| failure.0)
    }

    /// Keep the discovery handle when validation fails so callers can retry.
    pub fn try_start_domain_user_control_round(
        &self,
        discovery: DomainUserControlDiscovery,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, Box<(IntentError, DomainUserControlDiscovery)>> {
        if let Err(error) =
            self.check_domain_user_control_discovery(&discovery, session, connection, domain)
        {
            return Err(Box::new((error, discovery)));
        }
        if discovery.intake.is_bootstrap() && seeds.as_slice().is_empty() {
            return Err(Box::new((RuleError::InvalidChange.into(), discovery)));
        }
        let stack = seed_stack(self, discovery.intake.user(), seeds);
        Ok(ReplicaUserControlRound::new(discovery.intake, stack))
    }

    pub fn begin_domain_user_control_round(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        user: UserId,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, IntentError> {
        let discovery =
            self.begin_domain_user_control_discovery(session, connection, domain, user)?;
        self.start_domain_user_control_round(discovery, session, connection, domain, seeds)
    }

    pub fn check_replica_user_control_round(
        &self,
        round: &ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.check_round(round, RoundMode::Device(session), connection)
    }

    pub fn check_recovery_user_control_round(
        &self,
        round: &ReplicaUserControlRound,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.check_round(round, RoundMode::Recovery, connection)
    }

    pub fn check_domain_user_control_round(
        &self,
        round: &ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<(), IntentError> {
        self.check_round(
            round,
            RoundMode::DomainParticipant { session, domain },
            connection,
        )
    }

    pub fn supply_replica_user_control(
        &self,
        round: &mut ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        expected: UserControlId,
        response: ReplicaUserControlResponse,
    ) -> Result<ReplicaUserControlRoundInput, IntentError> {
        self.check_round(round, RoundMode::Device(session), connection)?;
        if !response.matches_request(ReplicaUserControlRequest::Original(expected), round.user()) {
            return Err(RuleError::WrongScope.into());
        }
        let input = match response {
            ReplicaUserControlResponse::Genesis(value) => OriginalInput::Genesis(value),
            ReplicaUserControlResponse::Control(value) => OriginalInput::Control(value),
            ReplicaUserControlResponse::Recovery(value) => OriginalInput::Recovery(value),
            ReplicaUserControlResponse::Unavailable => OriginalInput::Unavailable,
            ReplicaUserControlResponse::Head(_) => return Err(RuleError::WrongScope.into()),
        };
        self.supply_round_original(round, expected, input)
    }

    pub fn supply_recovery_user_control(
        &self,
        round: &mut ReplicaUserControlRound,
        connection: &AuthenticatedConnection,
        expected: UserControlId,
        response: RecoveryUserControlResponse,
    ) -> Result<ReplicaUserControlRoundInput, IntentError> {
        self.check_round(round, RoundMode::Recovery, connection)?;
        if !response.matches_request(RecoveryUserControlRequest::Original(expected), round.user()) {
            return Err(RuleError::WrongScope.into());
        }
        let input = match response {
            RecoveryUserControlResponse::Genesis(value) => OriginalInput::Genesis(value),
            RecoveryUserControlResponse::Control(value) => OriginalInput::Control(value),
            RecoveryUserControlResponse::Recovery(value) => OriginalInput::Recovery(value),
            RecoveryUserControlResponse::Unavailable => OriginalInput::Unavailable,
            RecoveryUserControlResponse::Heads(_) => return Err(RuleError::WrongScope.into()),
        };
        self.supply_round_original(round, expected, input)
    }

    pub fn supply_domain_user_control(
        &self,
        round: &mut ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        expected: UserControlId,
        response: ReplicaDomainUserControlResponse,
    ) -> Result<ReplicaUserControlRoundInput, IntentError> {
        self.check_round(
            round,
            RoundMode::DomainParticipant { session, domain },
            connection,
        )?;
        if !response.matches_request(
            ReplicaDomainUserControlRequest::Original(expected),
            round.user(),
        ) {
            return Err(RuleError::WrongScope.into());
        }
        let input = match response {
            ReplicaDomainUserControlResponse::Genesis(value) => OriginalInput::Genesis(value),
            ReplicaDomainUserControlResponse::Control(value) => OriginalInput::Control(value),
            ReplicaDomainUserControlResponse::Recovery(value) => OriginalInput::Recovery(value),
            ReplicaDomainUserControlResponse::Unavailable => OriginalInput::Unavailable,
            ReplicaDomainUserControlResponse::Heads(_) => return Err(RuleError::WrongScope.into()),
        };
        self.supply_round_original(round, expected, input)
    }

    pub fn advance_replica_user_control(
        &mut self,
        round: &mut ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaUserControlStep, IntentError> {
        self.advance_round(round, RoundMode::Device(session), connection, entropy)
    }

    pub fn advance_recovery_user_control(
        &mut self,
        round: &mut ReplicaUserControlRound,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaUserControlStep, IntentError> {
        self.advance_round(round, RoundMode::Recovery, connection, entropy)
    }

    pub fn advance_domain_user_control(
        &mut self,
        round: &mut ReplicaUserControlRound,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaUserControlStep, IntentError> {
        self.advance_round(
            round,
            RoundMode::DomainParticipant { session, domain },
            connection,
            entropy,
        )
    }

    pub(in crate::replication) fn has_retained_user_control(
        &self,
        user: UserId,
        id: UserControlId,
    ) -> bool {
        self.kernel().is_ok_and(|kernel| {
            kernel
                .identity(user)
                .is_ok_and(|identity| identity.has_control(id))
        })
    }

    fn check_round(
        &self,
        round: &ReplicaUserControlRound,
        mode: RoundMode<'_>,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        match mode {
            RoundMode::Device(session) => {
                kernel.check_replica_user_control_intake(&round.intake, session, connection)?
            }
            RoundMode::Recovery => {
                kernel.check_recovery_user_control_intake(&round.intake, connection)?
            }
            RoundMode::DomainParticipant { session, domain } => kernel
                .check_domain_user_control_intake(&round.intake, session, connection, domain)?,
        }
        Ok(())
    }

    fn recovery_genesis_binding(
        &self,
        round: &ReplicaUserControlRound,
        expected: UserControlId,
    ) -> Option<(IdentityProfileId, RecoveryPublicKey)> {
        if let Some(binding) = round.intake.expected_recovery_binding() {
            return Some(binding);
        }
        if round.intake.domain().is_none()
            && round.bootstrap_anchor == Some(expected)
            && let Ok(identity) = self.kernel().and_then(|k| Ok(k.identity(round.user())?))
        {
            return Some((identity.profile(), identity.recovery_public_key()));
        }
        None
    }

    fn foreign_genesis_profile(
        &self,
        round: &ReplicaUserControlRound,
        expected: UserControlId,
    ) -> Option<IdentityProfileId> {
        if let Some(profile) = round.intake.expected_foreign_profile() {
            return Some(profile);
        }
        if round.intake.domain().is_some()
            && round.bootstrap_anchor == Some(expected)
            && let Ok(identity) = self.kernel().and_then(|k| Ok(k.identity(round.user())?))
        {
            return Some(identity.profile());
        }
        None
    }

    fn precheck_original(
        &self,
        round: &ReplicaUserControlRound,
        expected: UserControlId,
        input: &OriginalInput,
        allow_retained_bootstrap_genesis: bool,
    ) -> Result<(Vec<u8>, Vec<UserControlId>, ControlTransition), IntentError> {
        let user = round.user();
        match input {
            OriginalInput::Genesis(genesis) => {
                let profile = if let Some((profile, public_key)) =
                    if allow_retained_bootstrap_genesis {
                        self.recovery_genesis_binding(round, expected)
                    } else {
                        round.intake.expected_recovery_binding()
                    } {
                    Identity::precheck_genesis(genesis, user, profile, public_key)?;
                    profile
                } else if let Some(profile) = if allow_retained_bootstrap_genesis {
                    self.foreign_genesis_profile(round, expected)
                } else {
                    round.intake.expected_foreign_profile()
                } {
                    Identity::precheck_foreign_genesis(genesis, user, profile)?;
                    profile
                } else {
                    return Err(RuleError::NotAuthorized.into());
                };
                if round
                    .bootstrap_anchor
                    .is_some_and(|anchor| anchor != expected)
                {
                    return Err(RuleError::InvalidChange.into());
                }
                Ok((
                    genesis.to_canonical_bytes(),
                    Vec::new(),
                    ControlTransition::InitializeUser {
                        genesis: genesis.clone(),
                        expected_user: user,
                        expected_profile: profile,
                    },
                ))
            }
            OriginalInput::Control(record) => {
                Identity::precheck_control(record, user)?;
                Ok((
                    record.to_canonical_bytes(),
                    vec![record.request.body.predecessor],
                    ControlTransition::ObserveUser(record.clone()),
                ))
            }
            OriginalInput::Recovery(recovery) => {
                Identity::precheck_recovery(recovery, user)?;
                Ok((
                    recovery.to_canonical_bytes(),
                    recovery.parents.as_slice().to_vec(),
                    ControlTransition::RecoverUser(recovery.clone()),
                ))
            }
            OriginalInput::Unavailable => Err(RuleError::WrongScope.into()),
        }
    }

    fn supply_round_original(
        &self,
        round: &mut ReplicaUserControlRound,
        expected: UserControlId,
        input: OriginalInput,
    ) -> Result<ReplicaUserControlRoundInput, IntentError> {
        if !round.requested_ids.contains(&expected) {
            return Err(RuleError::WrongScope.into());
        }
        if matches!(input, OriginalInput::Unavailable) {
            return if round.requested == Some(expected) {
                Ok(ReplicaUserControlRoundInput::Unavailable)
            } else {
                Err(RuleError::WrongScope.into())
            };
        }
        let user = round.user();
        if round.requested != Some(expected) {
            let (canonical, _, _) = self.precheck_original(round, expected, &input, true)?;
            if self.has_retained_user_control(user, expected) {
                return Ok(ReplicaUserControlRoundInput::Retained);
            }
            if round.staging.matches(expected, &canonical) {
                return Ok(ReplicaUserControlRoundInput::Staged);
            }
            return Err(RuleError::WrongScope.into());
        }

        let (canonical, parents, transition) =
            self.precheck_original(round, expected, &input, false)?;
        let bootstrap_anchor = if matches!(transition, ControlTransition::InitializeUser { .. }) {
            Some(expected)
        } else {
            round.bootstrap_anchor
        };
        let plan = round.staging.prepare(
            expected,
            canonical,
            parents,
            transition,
            |id| self.has_retained_user_control(user, id) || round.intake.preview_has_control(id),
            UserControlId::object_id,
        )?;
        let newly_ready: Vec<_> = round.staging.transitions(&plan).cloned().collect();
        if !newly_ready.is_empty() {
            round.intake.try_preview_chain(&newly_ready)?;
        }
        round.commit_queue.extend(round.staging.commit(plan));
        round.bootstrap_anchor = bootstrap_anchor;
        round.requested = None;
        Ok(ReplicaUserControlRoundInput::Staged)
    }

    fn advance_round(
        &mut self,
        round: &mut ReplicaUserControlRound,
        mode: RoundMode<'_>,
        connection: &AuthenticatedConnection,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaUserControlStep, IntentError> {
        self.check_round(round, mode, connection)?;
        if let Some(id) = round.requested {
            return Ok(ReplicaUserControlStep::Fetch(id));
        }
        let user = round.user();
        if let Some(id) = round
            .staging
            .next_missing(|id| self.has_retained_user_control(user, id))?
        {
            round.requested = Some(id);
            round.requested_ids.insert(id);
            return Ok(ReplicaUserControlStep::Fetch(id));
        }

        let Some((id, transition)) = round.commit_queue.front().cloned() else {
            return Ok(ReplicaUserControlStep::Complete);
        };
        if self.has_retained_user_control(user, id) {
            round.commit_queue.pop_front();
            return Ok(ReplicaUserControlStep::Retained(id));
        }
        if matches!(transition, ControlTransition::InitializeUser { .. })
            && let Some(setup) = self.user_setup_status()?
            && (round.intake.is_recovery_bootstrap() || setup.identity.is_none())
        {
            return Err(IntentError::UserSetupConflict);
        }
        self.apply_control_with_guard(transition, false, entropy, &mut |kernel, stage| {
            if matches!(stage, ControlGuardStage::Applied) {
                kernel.record_user_control_intake_commit(&mut round.intake)?;
            }
            match mode {
                RoundMode::Device(session) => {
                    kernel.check_replica_user_control_intake(&round.intake, session, connection)?
                }
                RoundMode::Recovery => {
                    kernel.check_recovery_user_control_intake(&round.intake, connection)?
                }
                RoundMode::DomainParticipant { session, domain } => kernel
                    .check_domain_user_control_intake(&round.intake, session, connection, domain)?,
            }
            Ok(())
        })?;
        round.commit_queue.pop_front();
        Ok(ReplicaUserControlStep::Retained(id))
    }
}

impl ReplicaUserControlRound {
    fn new(intake: ReplicaUserControlIntake, seeds: Vec<UserControlId>) -> Self {
        Self {
            intake,
            staging: CausalStaging::new(seeds),
            commit_queue: VecDeque::new(),
            requested: None,
            requested_ids: BTreeSet::new(),
            bootstrap_anchor: None,
        }
    }
}

fn seed_stack(
    session: &ResourceSession<impl Repository>,
    user: UserId,
    seeds: &CanonicalSet<UserControlId>,
) -> Vec<UserControlId> {
    seeds
        .as_slice()
        .iter()
        .rev()
        .copied()
        .filter(|id| !session.has_retained_user_control(user, *id))
        .collect()
}
