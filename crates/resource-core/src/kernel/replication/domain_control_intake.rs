use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use resource_types::control::ControlScope;
use resource_types::seal::HistorySealIndex;
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, UserControlId, UserId};

use super::sessions::SessionGuard;
use crate::authority::{Authority, DomainChange};
use crate::kernel::ControlTransition;
use crate::lifetime::{Invalidated, Revision};
use crate::replication::{AuthenticatedConnection, ConnectionBinding};
use crate::{DeviceSession, Kernel, RuleError};

enum DomainTarget {
    Bootstrap {
        expected_genesis: DomainControlId,
        bootstrap: Revision,
    },
    Established {
        expected_genesis: DomainControlId,
        expected_generation: u64,
        expected_heads: CanonicalSet<DomainControlId>,
        was_suspended: bool,
        authority: Revision,
    },
}

/// Passive cancellation of one domain-control intake's qualification context.
/// Ready asks the host to abandon and recheck the round, never to accept bytes.
#[must_use = "await or drop this disposable domain-control qualification notification"]
pub struct DomainControlIntakeInvalidated {
    changes: [Option<Invalidated>; 6],
}

impl Future for DomainControlIntakeInvalidated {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self
            .get_mut()
            .changes
            .iter_mut()
            .flatten()
            .any(|change| Pin::new(change).poll(cx).is_ready())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Phase-1 preview outcome for a single domain-control transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainControlPreviewStep {
    NeedUserControl {
        user: UserId,
        control: UserControlId,
    },
    Ready {
        settled_before: Vec<DomainControlId>,
    },
}

/// Qualification handle for one causal domain-control reconciliation round.
/// Tracks the isolated Phase-1 Authority preview without mutating Kernel,
/// live member latches, or storage, and without granting read or key access.
///
/// ```compile_fail
/// use resource_core::ReplicaDomainControlIntake;
/// fn copy(intake: &ReplicaDomainControlIntake) -> ReplicaDomainControlIntake { intake.clone() }
/// ```
#[must_use = "advance or drop this domain-control intake qualification handle"]
pub struct ReplicaDomainControlIntake {
    instance: [u8; 32],
    lock: u64,
    kernel: Revision,
    domain: AccessDomainId,
    connection: Weak<ConnectionBinding>,
    session: Weak<SessionGuard>,
    local_user: UserId,
    expected_local_generation: u64,
    peer_user: UserId,
    expected_peer_generation: u64,
    identity_revisions: [Revision; 2],
    target: DomainTarget,
    preview: Option<Authority>,
}

impl ReplicaDomainControlIntake {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn expected_genesis(&self) -> DomainControlId {
        match &self.target {
            DomainTarget::Bootstrap {
                expected_genesis, ..
            }
            | DomainTarget::Established {
                expected_genesis, ..
            } => *expected_genesis,
        }
    }

    pub fn local_user(&self) -> UserId {
        self.local_user
    }

    pub fn is_bootstrap(&self) -> bool {
        matches!(self.target, DomainTarget::Bootstrap { .. })
    }

    pub fn preview_has_control(&self, id: DomainControlId) -> bool {
        self.preview
            .as_ref()
            .is_some_and(|authority| authority.has_control(id))
    }

    pub fn invalidated(&self) -> DomainControlIntakeInvalidated {
        let connection = self
            .connection
            .upgrade()
            .map(|binding| binding.closure.closed())
            .unwrap_or_else(Invalidated::expired);
        let session = self
            .session
            .upgrade()
            .map(|guard| guard.lifetime.closed())
            .unwrap_or_else(Invalidated::expired);
        let peer_revision = if self.peer_user != self.local_user {
            Some(self.identity_revisions[1].closed())
        } else {
            None
        };
        let target_revision = match &self.target {
            DomainTarget::Bootstrap { bootstrap, .. } => bootstrap.closed(),
            DomainTarget::Established { authority, .. } => authority.closed(),
        };
        DomainControlIntakeInvalidated {
            changes: [
                Some(self.kernel.closed()),
                Some(connection),
                Some(session),
                Some(self.identity_revisions[0].closed()),
                peer_revision,
                Some(target_revision),
            ],
        }
    }
}

impl Kernel {
    /// Qualify causal domain-control reconciliation for an authenticated device
    /// session. Uninitialized domains require an explicit `expected_genesis`
    /// trust anchor; established domains verify any supplied `expected_genesis`.
    pub fn open_replica_domain_control_intake(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        expected_genesis: Option<DomainControlId>,
    ) -> Result<ReplicaDomainControlIntake, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        let local_user = session.local_subject().user;
        let local_identity = self.identity(local_user)?;
        let peer_identity = self.identity(peer.user)?;
        let (target, preview) = if let Some(authority) = self.domains.get(&domain) {
            let genesis = authority.domain_index_binding().genesis;
            if expected_genesis.is_some_and(|expected| expected != genesis) {
                return Err(RuleError::WrongScope);
            }
            (
                DomainTarget::Established {
                    expected_genesis: genesis,
                    expected_generation: authority.generation(),
                    expected_heads: authority.heads(),
                    was_suspended: authority.management_suspended(),
                    authority: authority.control_revision().clone(),
                },
                Some(authority.clone_snapshot()),
            )
        } else {
            let expected_genesis = expected_genesis.ok_or(RuleError::NotAuthorized)?;
            (
                DomainTarget::Bootstrap {
                    expected_genesis,
                    bootstrap: self.domain_bootstrap.revision().clone(),
                },
                None,
            )
        };
        Ok(ReplicaDomainControlIntake {
            instance: self.instance,
            lock: self.lock_generation,
            kernel: self.lifetime.revision().clone(),
            domain,
            connection: session.guard.connection.clone(),
            session: Arc::downgrade(&session.guard),
            local_user,
            expected_local_generation: local_identity.generation(),
            peer_user: peer.user,
            expected_peer_generation: peer_identity.generation(),
            identity_revisions: [
                local_identity.revision().clone(),
                peer_identity.revision().clone(),
            ],
            target,
            preview,
        })
    }

    pub fn check_replica_domain_control_intake(
        &self,
        intake: &ReplicaDomainControlIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_domain_intake_session(intake, Some(session), Some(connection))?;
        match &intake.target {
            DomainTarget::Bootstrap { .. } => {
                if self.domains.contains_key(&intake.domain) {
                    return Err(RuleError::StaleGeneration);
                }
                Ok(())
            }
            DomainTarget::Established {
                expected_genesis,
                expected_generation,
                expected_heads,
                was_suspended,
                ..
            } => {
                let authority = self
                    .domains
                    .get(&intake.domain)
                    .ok_or(RuleError::StaleGeneration)?;
                let matches_expected = authority.domain_index_binding().genesis
                    == *expected_genesis
                    && authority.generation() == *expected_generation;
                if matches_expected
                    || has_unabsorbed_suspension(
                        authority,
                        *expected_genesis,
                        *expected_generation,
                        expected_heads,
                        *was_suspended,
                    )
                {
                    Ok(())
                } else {
                    Err(RuleError::StaleGeneration)
                }
            }
        }
    }

    pub fn has_unabsorbed_domain_suspension(&self, intake: &ReplicaDomainControlIntake) -> bool {
        let DomainTarget::Established {
            expected_genesis,
            expected_generation,
            expected_heads,
            was_suspended,
            ..
        } = &intake.target
        else {
            return false;
        };
        self.domains.get(&intake.domain).is_some_and(|authority| {
            has_unabsorbed_suspension(
                authority,
                *expected_genesis,
                *expected_generation,
                expected_heads,
                *was_suspended,
            )
        })
    }

    /// Re-anchor `intake`'s isolated preview onto the current `Kernel` after a
    /// third-party participant user-control update, absorbing only a newly
    /// triggered management-suspension barrier when `heads` did not change.
    pub fn reset_domain_control_intake_preview(
        &self,
        intake: &mut ReplicaDomainControlIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_domain_intake_session(intake, Some(session), Some(connection))?;
        if let DomainTarget::Established {
            expected_genesis,
            expected_generation,
            expected_heads,
            was_suspended,
            authority: authority_revision,
        } = &mut intake.target
        {
            let authority = self
                .domains
                .get(&intake.domain)
                .ok_or(RuleError::StaleGeneration)?;
            if authority.domain_index_binding().genesis != *expected_genesis {
                return Err(RuleError::StaleGeneration);
            }
            if has_unabsorbed_suspension(
                authority,
                *expected_genesis,
                *expected_generation,
                expected_heads,
                *was_suspended,
            ) {
                *expected_generation = authority.generation();
                *was_suspended = true;
                *authority_revision = authority.control_revision().clone();
            }
        }
        self.check_replica_domain_control_intake(intake, session, connection)?;
        intake.preview = self
            .domains
            .get(&intake.domain)
            .map(Authority::clone_snapshot);
        Ok(())
    }

    /// Verify domain-level provenance first, then check required participant
    /// user-control dependencies, and finally advance the isolated snapshot.
    pub fn preview_domain_control_transition(
        &self,
        intake: &mut ReplicaDomainControlIntake,
        transition: &ControlTransition,
    ) -> Result<DomainControlPreviewStep, RuleError> {
        self.check_local_session(intake.instance, intake.lock)?;
        let (settled_before, mut next_authority) = match transition {
            ControlTransition::CreateDomain(genesis) => {
                if intake.preview.is_some() {
                    return Err(RuleError::NotAuthorized);
                }
                let DomainTarget::Bootstrap {
                    expected_genesis, ..
                } = &intake.target
                else {
                    return Err(RuleError::NotAuthorized);
                };
                Authority::precheck_genesis(genesis, intake.domain, *expected_genesis)?;
                if let Some((user, control)) = self.missing_user_control(transition) {
                    return Ok(DomainControlPreviewStep::NeedUserControl { user, control });
                }
                let owner = self.current_bound(genesis.owner)?;
                let host = self.current_bound(genesis.host)?;
                (Vec::new(), Authority::initialize(genesis, &owner, &host)?)
            }
            ControlTransition::ObserveDomain(record) => {
                if record.request.body.scope != ControlScope::Domain(intake.domain) {
                    return Err(RuleError::WrongScope);
                }
                let authority = intake.preview.as_ref().ok_or_else(|| {
                    RuleError::MissingControl(record.request.body.predecessor_id())
                })?;
                authority.precheck_observe(record)?;
                if let Some((user, control)) = self.missing_user_control(transition) {
                    return Ok(DomainControlPreviewStep::NeedUserControl { user, control });
                }
                let devices =
                    self.domain_control_devices_at(authority, &record.request.body, record.host)?;
                let mut next_authority = authority.clone_snapshot();
                next_authority.observe(
                    record,
                    &devices.requester,
                    &devices.host,
                    devices.next_host.as_ref(),
                )?;
                (Vec::new(), next_authority)
            }
            ControlTransition::RecoverDomain(recovery) => {
                let authority = intake
                    .preview
                    .as_ref()
                    .ok_or_else(|| RuleError::MissingControl(recovery.selected.object_id()))?;
                let settled_before = authority.precheck_recover(recovery)?;
                if let Some((user, control)) = self.missing_user_control(transition) {
                    return Ok(DomainControlPreviewStep::NeedUserControl { user, control });
                }
                let host = self.current_bound(recovery.host)?;
                let mut next_authority = authority.clone_snapshot();
                let additions = HistorySealIndex::empty(intake.domain);
                for &control_id in &settled_before {
                    let base = next_authority
                        .pending(control_id)
                        .ok_or(RuleError::ClosedPhase)?
                        .request
                        .body
                        .predecessor;
                    let seal = self
                        .files
                        .validate_seal(next_authority.domain_seal_basis(base)?, &additions)?;
                    next_authority.finish(control_id, &seal)?;
                }
                next_authority.recover(recovery, &host)?;
                (settled_before, next_authority)
            }
            _ => return Err(RuleError::WrongScope),
        };
        for host in next_authority.management_hosts() {
            if let Some(identity) = self.identities.get(&host.user)
                && identity.current_device(host.device).is_err()
            {
                next_authority.suspend_management()?;
                break;
            }
        }
        intake.preview = Some(next_authority);
        Ok(DomainControlPreviewStep::Ready { settled_before })
    }

    pub fn check_domain_control_intake_participant(
        &self,
        intake: &ReplicaDomainControlIntake,
    ) -> Result<(), RuleError> {
        self.check_local_session(intake.instance, intake.lock)?;
        if intake
            .preview
            .as_ref()
            .is_some_and(|authority| authority.has_participant(intake.local_user))
        {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    }

    /// Synchronize `intake` after ResourceSession commits one Phase-2 domain
    /// control transition. Domain commits preserve the live `DeviceSession`.
    pub fn record_domain_control_intake_commit(
        &self,
        intake: &mut ReplicaDomainControlIntake,
    ) -> Result<(), RuleError> {
        self.check_domain_intake_session(intake, None, None)?;
        let authority = self
            .domains
            .get(&intake.domain)
            .ok_or(RuleError::StaleGeneration)?;
        match &mut intake.target {
            DomainTarget::Bootstrap {
                expected_genesis, ..
            } => {
                if authority.generation() != 0
                    || authority.domain_index_binding().genesis != *expected_genesis
                {
                    return Err(RuleError::StaleGeneration);
                }
                intake.target = DomainTarget::Established {
                    expected_genesis: *expected_genesis,
                    expected_generation: 0,
                    expected_heads: authority.heads(),
                    was_suspended: authority.management_suspended(),
                    authority: authority.control_revision().clone(),
                };
                Ok(())
            }
            DomainTarget::Established {
                expected_genesis,
                expected_generation,
                expected_heads,
                was_suspended,
                authority: authority_revision,
            } => {
                if authority.domain_index_binding().genesis != *expected_genesis
                    || authority.generation()
                        != expected_generation
                            .checked_add(1)
                            .ok_or(RuleError::CounterExhausted)?
                {
                    return Err(RuleError::StaleGeneration);
                }
                *expected_generation = authority.generation();
                *expected_heads = authority.heads();
                *was_suspended = authority.management_suspended();
                *authority_revision = authority.control_revision().clone();
                Ok(())
            }
        }
    }

    fn missing_user_control(
        &self,
        transition: &ControlTransition,
    ) -> Option<(UserId, UserControlId)> {
        let mut required: Vec<(UserId, UserControlId)> = Vec::new();
        match transition {
            ControlTransition::CreateDomain(genesis) => {
                required.push((genesis.owner.subject.user, genesis.owner.control));
                required.push((genesis.host.subject.user, genesis.host.control));
            }
            ControlTransition::ObserveDomain(record) => {
                let request = &record.request.body;
                required.push((request.requester.subject.user, request.requester.control));
                required.push((record.host.subject.user, record.host.control));
                if let Some(next_host) = request.action.change.next_host() {
                    required.push((next_host.subject.user, next_host.control));
                }
                match &request.action.change {
                    DomainChange::RotateSecret { distribution } => {
                        for (&user, &control) in &distribution.plan.identities {
                            required.push((user, control));
                        }
                    }
                    DomainChange::GrantHistory { grant } => {
                        for (&user, &control) in &grant.plan.recipients.identities {
                            required.push((user, control));
                        }
                    }
                    _ => {}
                }
            }
            ControlTransition::RecoverDomain(recovery) => {
                required.push((recovery.host.subject.user, recovery.host.control));
            }
            _ => return None,
        }
        required.into_iter().find(|&(user, control)| {
            !self
                .identities
                .get(&user)
                .is_some_and(|identity| identity.has_control(control))
        })
    }

    fn check_domain_intake_session(
        &self,
        intake: &ReplicaDomainControlIntake,
        session: Option<&DeviceSession>,
        connection: Option<&AuthenticatedConnection>,
    ) -> Result<(), RuleError> {
        self.check_local_session(intake.instance, intake.lock)?;
        let binding = intake
            .connection
            .upgrade()
            .filter(|binding| binding.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if let Some(connection) = connection
            && !connection
                .binding
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        let guard = intake
            .session
            .upgrade()
            .filter(|guard| guard.lifetime.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if let Some(session) = session {
            if !Arc::ptr_eq(&guard, &session.guard) {
                return Err(RuleError::StaleGeneration);
            }
            if !Arc::ptr_eq(
                &session
                    .guard
                    .connection
                    .upgrade()
                    .ok_or(RuleError::StaleGeneration)?,
                &binding,
            ) {
                return Err(RuleError::StaleGeneration);
            }
        }
        if self.identity(intake.local_user)?.generation() != intake.expected_local_generation {
            return Err(RuleError::StaleGeneration);
        }
        if intake.peer_user != intake.local_user
            && self.identity(intake.peer_user)?.generation() != intake.expected_peer_generation
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }
}

fn has_unabsorbed_suspension(
    authority: &Authority,
    expected_genesis: DomainControlId,
    expected_generation: u64,
    expected_heads: &CanonicalSet<DomainControlId>,
    was_suspended: bool,
) -> bool {
    !was_suspended
        && authority.domain_index_binding().genesis == expected_genesis
        && authority.management_suspended()
        && expected_generation
            .checked_add(1)
            .is_some_and(|next| authority.generation() == next)
        && authority.heads() == *expected_heads
}
