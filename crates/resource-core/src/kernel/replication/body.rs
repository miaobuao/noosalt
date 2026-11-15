use std::sync::Weak;

use resource_types::{FactId, ResourceRef};

use super::ReplicaView;
use super::sessions::SessionGuard;
use crate::files::FileContentRef;
use crate::replication::AuthenticatedConnection;
use crate::{FileReadHandle, Kernel, RuleError};

/// One fixed, qualified file version, weakly bound to its original device
/// session. It is not a body traversal, object lookup permission or a lease.
///
/// ```compile_fail
/// use resource_core::ReplicaFileView;
/// fn copy(view: &ReplicaFileView) -> ReplicaFileView { view.clone() }
/// ```
pub struct ReplicaFileView {
    session: Weak<SessionGuard>,
    file: FileReadHandle,
}

impl ReplicaFileView {
    pub fn target(&self) -> ResourceRef {
        self.file.target()
    }

    pub fn version(&self) -> FactId {
        self.file.version()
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
}
