use std::sync::{Arc, Weak};

use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, UserControlId, UserId};

use super::sessions::SessionGuard;
use super::{ReplicaInvalidated, authenticated_device};
use crate::kernel::reading::DomainQualification;
use crate::replication::AuthenticatedConnection;
use crate::{DeviceSession, Kernel, RuleError};

/// Qualified domain-control output scope for one live device session and domain.
/// It requires both endpoints to remain established admitted readers and grants
/// neither resource reads, source secrets nor pending-member bootstrap.
///
/// ```compile_fail
/// use resource_core::ReplicaDomainControlView;
/// fn copy(view: &ReplicaDomainControlView) -> ReplicaDomainControlView { view.clone() }
/// ```
#[must_use = "use or drop this domain-control view"]
pub struct ReplicaDomainControlView {
    session: Weak<SessionGuard>,
    qualification: DomainQualification,
}

impl ReplicaDomainControlView {
    pub fn domain(&self) -> AccessDomainId {
        self.qualification.domain
    }

    pub fn invalidated(&self) -> ReplicaInvalidated {
        ReplicaInvalidated::new(self.qualification.invalidations(), &self.session)
    }
}

impl Kernel {
    /// Open a domain-control output view for one live device connection. Both
    /// participants must remain established admitted readers (`admitted` settled),
    /// rejecting pending un-admitted members, removed members, forks, and
    /// suspended management hosts.
    pub fn open_replica_domain_control(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<ReplicaDomainControlView, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        self.authority(domain)?
            .can_read(session.local_subject().user)?;
        let qualification = self.qualify_subject_domain(peer, domain)?;
        Ok(ReplicaDomainControlView {
            session: Arc::downgrade(&session.guard),
            qualification,
        })
    }

    pub fn check_replica_domain_control_view(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        let session = authenticated_device(&view.session)?;
        self.check_bound_device_session(&session, connection)?;
        let authority = self.check_domain_qualification(&view.qualification)?;
        authority.can_read(session.local().user)?;
        Ok(())
    }

    /// Return the current unique live domain-control head (settled or `WaitingSeal`),
    /// rechecking the original view qualification and connection first.
    pub fn replica_domain_control_head(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
    ) -> Result<DomainControlId, RuleError> {
        self.check_replica_domain_control_view(view, connection)?;
        Ok(self.authority(view.domain())?.qualified_head()?.control())
    }

    /// Recheck original view qualification and verify `control` is retained in
    /// the view's domain authority before reading/disclosing the original record.
    pub fn check_replica_domain_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        control: DomainControlId,
    ) -> Result<(), RuleError> {
        self.check_replica_domain_control_view(view, connection)?;
        if !self.authority(view.domain())?.has_control(control) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    /// Return all live user-control heads (including `ControlStatus::Fork`) for
    /// a user who has participated in the view's domain. Rejects non-participants
    /// and absent identities uniformly with `NotAuthorized`.
    pub fn replica_domain_user_control_heads(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
    ) -> Result<CanonicalSet<UserControlId>, RuleError> {
        self.check_replica_domain_control_view(view, connection)?;
        if !self.authority(view.domain())?.has_participant(user) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(self.identity(user)?.heads())
    }

    /// Recheck original domain view qualification, domain participant scope, and
    /// retention of `control` before reading or disclosing the signed original.
    pub fn check_replica_domain_user_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), RuleError> {
        self.check_replica_domain_control_view(view, connection)?;
        if !self.authority(view.domain())?.has_participant(user)
            || !self.identity(user)?.has_control(control)
        {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }
}
