use std::sync::{Arc, Weak};

use protocol_types::seal::HistorySeal;
use protocol_types::{AccessDomainId, DomainControlId};

use super::ReplicaInvalidated;
use super::sessions::SessionGuard;
use crate::lifetime::Revision;
use crate::replication::AuthenticatedConnection;
use crate::{DeviceSession, Kernel, RuleError};

/// A pending member may receive seal evidence without opening read admission.
/// The handle is tied to one session and one selected authority revision.
///
/// ```compile_fail
/// use replica_kernel::ReplicaDomainSealIntake;
/// fn copy(intake: &ReplicaDomainSealIntake) -> ReplicaDomainSealIntake { intake.clone() }
/// ```
#[must_use = "advance or drop this domain-seal intake"]
pub struct ReplicaDomainSealIntake {
    domain: AccessDomainId,
    control: DomainControlId,
    head: DomainControlId,
    expected_seal: Option<HistorySeal>,
    authority_generation: u64,
    authority: Revision,
    kernel: Revision,
    identities: [Revision; 2],
    session: Weak<SessionGuard>,
}

impl ReplicaDomainSealIntake {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn control(&self) -> DomainControlId {
        self.control
    }

    pub fn expected_seal(&self) -> Option<HistorySeal> {
        self.expected_seal
    }

    pub fn invalidated(&self) -> ReplicaInvalidated {
        ReplicaInvalidated::new(
            [
                self.kernel.closed(),
                self.authority.closed(),
                self.identities[0].closed(),
            ],
            &self.session,
        )
        .with_binding(self.identities[1].closed())
    }
}

impl Kernel {
    pub fn open_replica_domain_seal_intake(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<ReplicaDomainSealIntake, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        let authority = self.authority(domain)?;
        let head = authority.qualified_head()?.control();
        let expected_seal = if authority.is_control_ready(control)? {
            None
        } else {
            Some(self.check_domain_seal_pending(domain, control)?)
        };
        Ok(ReplicaDomainSealIntake {
            domain,
            control,
            head,
            expected_seal,
            authority_generation: authority.generation(),
            authority: authority.revision().clone(),
            kernel: self.lifetime.revision().clone(),
            identities: [
                self.identity(session.local_subject().user)?
                    .revision()
                    .clone(),
                self.identity(peer.user)?.revision().clone(),
            ],
            session: Arc::downgrade(&session.guard),
        })
    }

    pub fn check_replica_domain_seal_intake(
        &self,
        intake: &ReplicaDomainSealIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_seal_intake_session(intake, session, connection)?;
        let authority = self.authority(intake.domain)?;
        let head = authority.qualified_head()?.control();
        if head != intake.head
            || authority.generation() != intake.authority_generation
            || authority.revision() != &intake.authority
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }

    /// Re-anchor only the one completion committed by this round. Any other
    /// authority change, suspended host or changed session remains stale.
    pub fn record_replica_domain_seal_completion(
        &self,
        intake: &mut ReplicaDomainSealIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_seal_intake_session(intake, session, connection)?;
        let authority = self.authority(intake.domain)?;
        if authority.qualified_head()?.control() != intake.head
            || intake.expected_seal.is_none()
            || intake.authority_generation.checked_add(1) != Some(authority.generation())
            || !authority.is_control_ready(intake.control)?
        {
            return Err(RuleError::StaleGeneration);
        }
        intake.expected_seal = None;
        intake.authority_generation = authority.generation();
        intake.authority = authority.revision().clone();
        Ok(())
    }

    fn check_seal_intake_session(
        &self,
        intake: &ReplicaDomainSealIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_device_session(session, connection)?;
        if !intake
            .session
            .upgrade()
            .is_some_and(|guard| Arc::ptr_eq(&guard, &session.guard))
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }
}
