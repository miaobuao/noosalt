use resource_core::authority::{DomainGenesis, DomainProposal, DomainRecovery};
use resource_core::identity::{DeviceChanges, UserGenesis, UserRecovery};
use resource_core::replication::{
    AuthenticatedConnection, RecoveryUserControlResponse, ReplicaDomainControlResponse,
    ReplicaDomainUserControlResponse, ReplicaUserControlResponse,
};
use resource_core::repository::Repository;
use resource_core::{
    ControlRecord, DeviceSession, RecoverySession, ReplicaDomainControlView, RuleError,
};
use resource_types::local::{LocalRecordPurpose, RecordRevision};
use resource_types::replication::{
    RecoveryUserControlRequest, ReplicaDomainControlRequest, ReplicaDomainUserControlRequest,
    ReplicaUserControlRequest,
};
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, UserControlId, UserId};

use super::ResourceSession;
use crate::control_evidence::{ControlEvidenceIndex, EvidenceLocation};
use crate::journal::{SessionEntry, SessionEvent};
use crate::{ControlEvidence, ControlEvidenceKey, IntentError};

fn map_user_original<T>(
    result: Result<ControlEvidence, IntentError>,
    genesis: impl FnOnce(Box<UserGenesis>) -> T,
    control: impl FnOnce(Box<ControlRecord<DeviceChanges>>) -> T,
    recovery: impl FnOnce(Box<UserRecovery>) -> T,
    unavailable: T,
) -> Result<T, IntentError> {
    match result {
        Ok(ControlEvidence::UserGenesis(value)) => Ok(genesis(value)),
        Ok(ControlEvidence::UserControl(value)) => Ok(control(value)),
        Ok(ControlEvidence::UserRecovery(value)) => Ok(recovery(value)),
        Ok(_) => Err(IntentError::InvalidSessionState),
        Err(IntentError::Rule(RuleError::NotAuthorized)) => Ok(unavailable),
        Err(error) => Err(error),
    }
}

fn map_domain_original<T>(
    result: Result<ControlEvidence, IntentError>,
    genesis: impl FnOnce(Box<DomainGenesis>) -> T,
    control: impl FnOnce(Box<ControlRecord<DomainProposal>>) -> T,
    recovery: impl FnOnce(Box<DomainRecovery>) -> T,
    unavailable: T,
) -> Result<T, IntentError> {
    match result {
        Ok(ControlEvidence::DomainGenesis(value)) => Ok(genesis(value)),
        Ok(ControlEvidence::DomainControl(value)) => Ok(control(value)),
        Ok(ControlEvidence::DomainRecovery(value)) => Ok(recovery(value)),
        Ok(_) => Err(IntentError::InvalidSessionState),
        Err(IntentError::Rule(RuleError::NotAuthorized)) => Ok(unavailable),
        Err(error) => Err(error),
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Root-qualified own-user heads, including forked branches, from the
    /// original kernel without repository IO. Storage uncertainty still blocks.
    pub fn recovery_user_control_heads(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
    ) -> Result<CanonicalSet<UserControlId>, IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .recovery_user_control_heads(session, connection)?)
    }

    /// Prepare a typed root-qualified own-user response through the same
    /// qualification and original-read path. Storage uncertainty blocks output.
    pub fn recovery_user_control_response(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
        request: RecoveryUserControlRequest,
    ) -> Result<RecoveryUserControlResponse, IntentError> {
        let user = self.kernel()?.check_recovery_session(session, connection)?;
        match request {
            RecoveryUserControlRequest::Heads => Ok(RecoveryUserControlResponse::Heads(
                self.recovery_user_control_heads(session, connection)?,
            )),
            RecoveryUserControlRequest::Original(id) => map_user_original(
                self.recovery_user_control(session, connection, user, id),
                RecoveryUserControlResponse::Genesis,
                RecoveryUserControlResponse::Control,
                RecoveryUserControlResponse::Recovery,
                RecoveryUserControlResponse::Unavailable,
            ),
        }
    }

    /// Root-qualified own-user original through the same committed journal.
    /// The host must recheck before each actual network write.
    pub fn recovery_user_control(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<ControlEvidence, IntentError> {
        self.check_recovery_user_control(session, connection, user, control)?;
        let original = self
            .local_control_evidence(ControlEvidenceKey::User(user, control))?
            .ok_or(RuleError::NotAuthorized)?;
        self.check_recovery_user_control(session, connection, user, control)?;
        Ok(original)
    }

    /// No IO. Storage uncertainty independently blocks recovery evidence.
    pub fn check_recovery_user_control(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .check_recovery_user_control(session, connection, user, control)?)
    }

    /// Prepare a typed own-user response through the same qualification and
    /// original-read path. No domain evidence or local approval is serializable
    /// through this response. Hosts must recheck before actual network output.
    pub fn replica_user_control_response(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        request: ReplicaUserControlRequest,
    ) -> Result<ReplicaUserControlResponse, IntentError> {
        let peer = self.kernel()?.check_device_session(session, connection)?;
        match request {
            ReplicaUserControlRequest::Head => Ok(ReplicaUserControlResponse::Head(
                self.replica_user_control_head(session, connection)?,
            )),
            ReplicaUserControlRequest::Original(id) => map_user_original(
                self.replica_user_control(session, connection, peer.user, id),
                ReplicaUserControlResponse::Genesis,
                ReplicaUserControlResponse::Control,
                ReplicaUserControlResponse::Recovery,
                ReplicaUserControlResponse::Unavailable,
            ),
        }
    }

    /// The peer's own current identity head, derived from the original kernel
    /// without repository IO. Storage uncertainty still blocks discovery.
    /// This hint grants no later output or control-acceptance qualification.
    pub fn replica_user_control_head(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<UserControlId, IntentError> {
        self.check_ready()?;
        Ok(self.kernel.replica_user_control_head(session, connection)?)
    }

    /// Retrieve the authenticated peer's own signed identity original through
    /// the committed journal. Recheck the original device qualification after
    /// repository callbacks. Returned data does not authorize later sends;
    /// hosts must repeat check_replica_user_control before each actual write.
    pub fn replica_user_control(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<ControlEvidence, IntentError> {
        self.check_replica_user_control(session, connection, user, control)?;
        let original = self
            .local_control_evidence(ControlEvidenceKey::User(user, control))?
            .ok_or(RuleError::NotAuthorized)?;
        self.check_replica_user_control(session, connection, user, control)?;
        Ok(original)
    }

    /// No repository IO or enumeration. Storage uncertainty remains an
    /// independent barrier even while the original device session is live.
    pub fn check_replica_user_control(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .check_replica_user_control(session, connection, user, control)?)
    }

    /// Open a domain-control output view for one live authenticated peer
    /// session and domain. Both participants must remain established admitted
    /// readers, independent of repository readiness barriers.
    pub fn open_replica_domain_control(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        domain: AccessDomainId,
    ) -> Result<ReplicaDomainControlView, IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .open_replica_domain_control(session, connection, domain)?)
    }

    /// Discover the domain's unique live head (settled or `WaitingSeal`) from
    /// the original kernel without repository IO. Storage uncertainty still blocks.
    pub fn replica_domain_control_head(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
    ) -> Result<DomainControlId, IntentError> {
        self.check_ready()?;
        Ok(self.kernel.replica_domain_control_head(view, connection)?)
    }

    /// Recheck domain-control output eligibility for `control` without IO.
    pub fn check_replica_domain_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        control: DomainControlId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .check_replica_domain_control(view, connection, control)?)
    }

    /// Retrieve one signed domain-control original through the committed
    /// journal, rechecking original view qualification before and after IO.
    pub fn replica_domain_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        control: DomainControlId,
    ) -> Result<ControlEvidence, IntentError> {
        self.check_replica_domain_control(view, connection, control)?;
        let original = self
            .local_control_evidence(ControlEvidenceKey::Domain(view.domain(), control))?
            .ok_or(RuleError::NotAuthorized)?;
        self.check_replica_domain_control(view, connection, control)?;
        Ok(original)
    }

    /// Prepare a typed domain-control response through the view's qualification
    /// and journal-read path. Storage uncertainty, lock, fork, suspended
    /// management, and stale views fail with an error rather than `Unavailable`.
    pub fn replica_domain_control_response(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        request: ReplicaDomainControlRequest,
    ) -> Result<ReplicaDomainControlResponse, IntentError> {
        self.check_ready()?;
        self.kernel
            .check_replica_domain_control_view(view, connection)?;
        match request {
            ReplicaDomainControlRequest::Head => Ok(ReplicaDomainControlResponse::Head(
                self.replica_domain_control_head(view, connection)?,
            )),
            ReplicaDomainControlRequest::Original(id) => map_domain_original(
                self.replica_domain_control(view, connection, id),
                ReplicaDomainControlResponse::Genesis,
                ReplicaDomainControlResponse::Control,
                ReplicaDomainControlResponse::Recovery,
                ReplicaDomainControlResponse::Unavailable,
            ),
        }
    }

    /// Discover all live user-control heads (including `ControlStatus::Fork`) for
    /// one participant in the view's domain without repository IO.
    pub fn replica_domain_user_control_heads(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
    ) -> Result<CanonicalSet<UserControlId>, IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .replica_domain_user_control_heads(view, connection, user)?)
    }

    /// Recheck domain participant user-control output eligibility without IO.
    pub fn check_replica_domain_user_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        Ok(self
            .kernel
            .check_replica_domain_user_control(view, connection, user, control)?)
    }

    /// Retrieve one signed user-control original for a domain participant through
    /// the committed journal, rechecking qualification before and after IO.
    pub fn replica_domain_user_control(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<ControlEvidence, IntentError> {
        self.check_replica_domain_user_control(view, connection, user, control)?;
        let original = self
            .local_control_evidence(ControlEvidenceKey::User(user, control))?
            .ok_or(RuleError::NotAuthorized)?;
        self.check_replica_domain_user_control(view, connection, user, control)?;
        Ok(original)
    }

    /// Prepare a typed domain-participant user-control response through the view's
    /// qualification and journal-read path. Lock, storage uncertainty, fork,
    /// suspended management, and stale views fail with an error rather than
    /// `Unavailable`; non-participants yield `Unavailable` without repository IO.
    pub fn replica_domain_user_control_response(
        &self,
        view: &ReplicaDomainControlView,
        connection: &AuthenticatedConnection,
        user: UserId,
        request: ReplicaDomainUserControlRequest,
    ) -> Result<ReplicaDomainUserControlResponse, IntentError> {
        self.check_ready()?;
        self.kernel
            .check_replica_domain_control_view(view, connection)?;
        match request {
            ReplicaDomainUserControlRequest::Heads => {
                match self.replica_domain_user_control_heads(view, connection, user) {
                    Ok(heads) => Ok(ReplicaDomainUserControlResponse::Heads(heads)),
                    Err(IntentError::Rule(RuleError::NotAuthorized)) => {
                        Ok(ReplicaDomainUserControlResponse::Unavailable)
                    }
                    Err(error) => Err(error),
                }
            }
            ReplicaDomainUserControlRequest::Original(id) => map_user_original(
                self.replica_domain_user_control(view, connection, user, id),
                ReplicaDomainUserControlResponse::Genesis,
                ReplicaDomainUserControlResponse::Control,
                ReplicaDomainUserControlResponse::Recovery,
                ReplicaDomainUserControlResponse::Unavailable,
            ),
        }
    }

    /// Read one committed original for the trusted local host. This is not a
    /// peer-output API: possession of a key or original grants no disclosure,
    /// bootstrap approval, membership or seal-completion qualification.
    /// Lookup is logarithmic and reads one encrypted journal entry.
    pub fn local_control_evidence(
        &self,
        key: ControlEvidenceKey,
    ) -> Result<Option<ControlEvidence>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let Some(location) = self.control_evidence.get(key) else {
            return Ok(None);
        };
        let transition = self.read_control_evidence(location)?;
        if !ControlEvidenceIndex::matches(key, &transition) {
            return Err(IntentError::InvalidSessionState);
        }
        ControlEvidence::from_transition(transition)
            .map(Some)
            .ok_or(IntentError::InvalidSessionState)
    }

    pub(super) fn read_control_evidence(
        &self,
        location: EvidenceLocation,
    ) -> Result<resource_core::ControlTransition, IntentError> {
        let record_key = self.store.record_key(
            LocalRecordPurpose::SessionEntry,
            &location.sequence.to_be_bytes(),
        )?;
        let (entry, record) = self
            .store
            .read::<SessionEntry>(record_key, LocalRecordPurpose::SessionEntry)?
            .ok_or(IntentError::InvalidSessionState)?;
        if record.revision != RecordRevision::FIRST || entry.id() != location.entry {
            return Err(IntentError::InvalidSessionState);
        }
        let SessionEvent::Control(transition) = entry.event else {
            return Err(IntentError::InvalidSessionState);
        };
        Ok(transition)
    }
}
