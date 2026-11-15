use std::sync::{Arc, Weak};

use resource_types::seal::ResourceSealProof;
use resource_types::{CanonicalSet, DomainControlId, FactId, ResourceKind, ResourceRef};

use crate::files::SignedResourceFact;
use crate::replication::AuthenticatedConnection;
use crate::{Kernel, ReadHandle, RuleError, Subject};

mod sessions;
use sessions::SessionGuard;
pub use sessions::{DeviceSession, DeviceSessionStart, PendingDeviceSession};
mod intake;
pub use intake::{ReplicaCandidateStatus, ReplicaIntake, ReplicaInvalidated};
mod inventory;
pub use inventory::{ReplicaInventoryCursor, ReplicaInventoryPage, ReplicaInventorySnapshot};
mod body;
pub use body::{ReplicaFileIntake, ReplicaFileView};

/// Current metadata output for one peer, resource and authenticated session.
/// It neither grants source secrets nor authenticates arbitrary stored objects.
/// Closing or dropping the issuing session invalidates this view too.
///
/// ```compile_fail
/// use resource_core::ReplicaView;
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
}

impl Kernel {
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
            .can_read(session.local_subject().user)?;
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
