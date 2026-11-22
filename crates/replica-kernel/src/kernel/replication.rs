use std::sync::{Arc, Weak};

use protocol_types::seal::ResourceSealProof;
use protocol_types::{
    CanonicalSet, DomainControlId, FactId, ResourceKind, ResourceRef, UserControlId, UserId,
};

use crate::files::SignedResourceFact;
use crate::replication::AuthenticatedConnection;
use crate::{Kernel, ReadHandle, RuleError, Subject};

mod recovery;
mod sessions;
pub use recovery::{RecoverySession, RecoverySessionInvalidated, RecoverySessionStart};
use sessions::SessionGuard;
pub use sessions::{
    DeviceSession, DeviceSessionInvalidated, DeviceSessionStart, PendingDeviceSession,
};
mod domain_control;
pub use domain_control::ReplicaDomainControlView;
mod domain_control_intake;
pub use domain_control_intake::{
    DomainControlIntakeInvalidated, DomainControlPreviewStep, ReplicaDomainControlIntake,
};
mod domain_seal;
pub use domain_seal::ReplicaDomainSealIntake;
mod intake;
pub use intake::{ReplicaCandidateStatus, ReplicaIntake, ReplicaInvalidated};
mod inventory;
pub use inventory::{
    ReplicaInventoryChanged, ReplicaInventoryCursor, ReplicaInventoryPage, ReplicaInventorySnapshot,
};
mod body;
pub use body::{ReplicaFileIntake, ReplicaFileView};
mod catalog;
mod domain_sync;
mod management;
mod pairing;
mod public_read;
mod user_control;
pub use user_control::{ReplicaUserControlIntake, UserControlIntakeInvalidated};

fn authenticated_device(session: &Weak<SessionGuard>) -> Result<Arc<SessionGuard>, RuleError> {
    session.upgrade().ok_or(RuleError::StaleGeneration)
}

/// Current metadata output for one peer, resource and authenticated session.
/// It neither grants source secrets nor authenticates arbitrary stored objects.
/// Closing or dropping the issuing session invalidates this view too.
///
/// ```compile_fail
/// use replica_kernel::ReplicaView;
/// fn copy(view: &ReplicaView) -> ReplicaView { view.clone() }
/// ```
pub struct ReplicaView {
    session: Weak<SessionGuard>,
    read: ReadHandle,
}

impl ReplicaView {
    /// Scope metadata only; each output rechecks the view's qualification.
    pub fn target(&self) -> ResourceRef {
        self.read.target()
    }

    /// Original scope only, not qualification of a particular fact. A new
    /// genesis may change disclosure of an original without closing this view.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        ReplicaInvalidated::new(self.read.invalidations(), &self.session)
    }
}

impl Kernel {
    /// Discover the authenticated peer's own current identity head without
    /// enumerating history. Signed originals carry the predecessor links.
    /// This is a local head hint, not proof of complete remote history.
    /// Recheck the original session before each actual output.
    pub fn replica_user_control_head(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<UserControlId, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        self.identity(peer.user)?.current_control()
    }

    /// A currently authenticated device may retrieve its own user's signed
    /// identity history. This grants no other user's history, domain control,
    /// resource, key or bootstrap approval. Retired/unregistered devices must
    /// use a separately qualified recovery/bootstrap path.
    ///
    /// Recheck before every actual output, including after IO or backpressure.
    /// The original session's invalidation notification covers this scope.
    pub fn check_replica_user_control(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), RuleError> {
        let peer = self.check_device_session(session, connection)?;
        if peer.user != user || !self.identity(user)?.has_control(control) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    /// Cancel a prepared output if this present resource's original binding
    /// changes, even when a sealed winner stays readable. This does not qualify
    /// any fact or a complete inventory. Actual output must still use the
    /// original source-disclosure checks, including on every resumed write.
    pub fn replica_bound_output_invalidated(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaInvalidated, RuleError> {
        self.check_replica_view(view, connection)?;
        let target = view.target();
        let binding = self
            .files
            .binding_revision(target.domain, target.resource)
            .ok_or(RuleError::NotAuthorized)?;
        Ok(view.invalidated().with_binding(binding.closed()))
    }

    /// Ordinary member-to-member metadata replication, not a custodian grant.
    /// Both endpoints must remain admitted readers. Only the peer's own source
    /// disclosure rights may authorize each outgoing fact or complete inventory.
    pub fn open_replica_view(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        target: ResourceRef,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReplicaView, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        self.authority(target.domain)?
            .can_read_content(session.local_subject().user)?;
        let read = self.open_subject_read(peer, target.domain, target.resource, proofs)?;
        Ok(ReplicaView {
            session: Arc::downgrade(&session.guard),
            read,
        })
    }

    /// Exact original signed ciphertext, never private decoded metadata. A
    /// known hash grants no lookup outside the view or its source disclosure.
    /// Object-specific rejections deliberately share one error, not a presence
    /// oracle for other resources, domains or locally retained private work.
    /// Returned bytes are data, not a reusable permission for later publication.
    pub fn replica_fact(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
        id: FactId,
    ) -> Result<&SignedResourceFact, RuleError> {
        self.check_replica_view(view, connection)?;
        self.read_fact(&view.read, id)
            .map(|fact| fact.original())
            .map_err(|_| RuleError::NotAuthorized)
    }

    /// Canonical local IDs from the same causally eligible, fully disclosed
    /// history as a local read. No global scan or silently filtered inventory.
    /// For paged output, pin a ReplicaInventorySnapshot instead; neither form
    /// is a persistent index or a watch stream.
    pub fn replica_inventory(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
        kind: ResourceKind,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        Ok(self.qualified_replica_inventory(view, connection, kind)?.1)
    }

    fn qualified_replica_inventory(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
        kind: ResourceKind,
    ) -> Result<(Subject, CanonicalSet<FactId>), RuleError> {
        let peer = self.check_replica_view(view, connection)?;
        let facts = self
            .readable_history(&view.read, kind)
            .map(CanonicalSet::new)
            .map_err(|_| RuleError::NotAuthorized)?;
        Ok((peer, facts))
    }

    /// Recheck the original session and resource scope without enumerating its
    /// history. This does not establish disclosure of any particular fact or
    /// of the complete inventory; those remain independently qualified reads.
    pub fn check_replica_view(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
    ) -> Result<Subject, RuleError> {
        let session = view.session.upgrade().ok_or(RuleError::StaleGeneration)?;
        let peer = self.check_bound_device_session(&session, connection)?;
        self.check_read_handle(&view.read)?;
        Ok(peer)
    }
}
