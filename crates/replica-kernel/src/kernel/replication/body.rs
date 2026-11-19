use std::sync::Weak;

use protocol_types::{FactId, ResourceRef};

use super::sessions::SessionGuard;
use super::{ReplicaIntake, ReplicaInvalidated, ReplicaView};
use crate::files::FileContentRef;
use crate::replication::AuthenticatedConnection;
use crate::{FileReadHandle, Kernel, RuleError, Subject};

/// One fixed, qualified file version, weakly bound to its original device
/// session. It is not a body traversal, object lookup permission or a lease.
///
/// ```compile_fail
/// use replica_kernel::ReplicaFileView;
/// fn copy(view: &ReplicaFileView) -> ReplicaFileView { view.clone() }
/// ```
pub struct ReplicaFileView {
    session: Weak<SessionGuard>,
    file: FileReadHandle,
}

/// A receiver's exact readable version, not the forwarding peer's source
/// rights. Consuming a metadata intake cannot make undisclosed history or
/// unavailable ciphertext eligible. This credential is runtime-only.
///
/// ```compile_fail
/// use replica_kernel::ReplicaFileIntake;
/// fn copy(intake: &ReplicaFileIntake) -> ReplicaFileIntake { intake.clone() }
/// ```
pub struct ReplicaFileIntake {
    pub(super) intake: ReplicaIntake,
    pub(super) file: FileReadHandle,
}

impl ReplicaFileIntake {
    /// Bound local receiver, not authority. Check this intake through the
    /// kernel before using it to associate private host work with a subject.
    pub fn subject(&self) -> Subject {
        self.file.subject()
    }

    pub fn target(&self) -> ResourceRef {
        self.file.target()
    }

    pub fn version(&self) -> FactId {
        self.file.version()
    }

    /// Original receiving qualification, including the fixed file's genesis
    /// binding. Ready cancels an attempt; it accepts no bytes and grants no
    /// rights. Storage and object-repository barriers remain separate.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.intake
            .invalidated()
            .with_binding(self.file.binding_invalidated())
    }
}

impl ReplicaFileView {
    pub fn target(&self) -> ResourceRef {
        self.file.target()
    }

    pub fn version(&self) -> FactId {
        self.file.version()
    }

    /// Passive original output-qualification invalidation, not permission to
    /// send. Actual output still rechecks the file, service and object store.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        ReplicaInvalidated::new(self.file.invalidations(), &self.session)
            .with_binding(self.file.binding_invalidated())
    }
}

impl Kernel {
    /// Consume the already proof-qualified scope and pin the exact version
    /// through the same ancestry and source-disclosure path as a local read.
    /// Object-specific failures share one error, not an existence oracle.
    pub fn open_replica_file_view(
        &self,
        view: ReplicaView,
        connection: &AuthenticatedConnection,
        version: FactId,
    ) -> Result<ReplicaFileView, RuleError> {
        self.check_replica_view(&view, connection)?;
        let file = self
            .pin_file_read(view.read, version)
            .map_err(|_| RuleError::NotAuthorized)?;
        let view = ReplicaFileView {
            session: view.session,
            file,
        };
        self.replica_file_content(&view, connection)?;
        Ok(view)
    }

    /// Private host-side traversal context, including keys; NEVER a wire
    /// response. Only the service's authenticated ciphertext stream may be
    /// exposed to a peer. Knowing any root/hash still grants no raw lookup.
    /// Each use checks the original session and compact fixed-version guard.
    pub fn replica_file_content(
        &self,
        view: &ReplicaFileView,
        connection: &AuthenticatedConnection,
    ) -> Result<&FileContentRef, RuleError> {
        let session = view.session.upgrade().ok_or(RuleError::StaleGeneration)?;
        self.check_bound_device_session(&session, connection)?;
        Ok(&self.read_file_version(&view.file)?.content)
    }

    /// Private receiver-side context, including keys; never a wire response.
    /// Both ordinary members and the local reader's original source rights
    /// remain required. No body availability or persistence is established.
    pub fn replica_file_intake_content(
        &self,
        intake: &ReplicaFileIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<&FileContentRef, RuleError> {
        self.check_replica_intake(&intake.intake, connection)?;
        Ok(&self.read_file_version(&intake.file)?.content)
    }
}
