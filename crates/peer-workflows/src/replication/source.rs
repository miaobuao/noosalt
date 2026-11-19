use protocol_types::replication::{ReplicaMetadataRequest, ReplicaMetadataResponse};
use protocol_types::{FactId, ResourceKind, ResourceRef};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::Repository;
use replica_kernel::{
    ReplicaInvalidated, ReplicaInventoryChanged, ReplicaInventorySnapshot, ReplicaView, RuleError,
};

use crate::{IntentError, ResourceSession};

/// Output routing for one live peer, resource, kind and pinned inventory. The
/// transport binds this source to its stream and keeps the issuing device
/// session alive; this source holds only the original weak qualifications.
/// It owns no device session, request ledger, plaintext or persistent work.
///
/// ```compile_fail
/// use peer_workflows::ReplicaMetadataSource;
/// fn copy(source: &ReplicaMetadataSource) -> ReplicaMetadataSource { source.clone() }
/// ```
pub struct ReplicaMetadataSource {
    snapshot: ReplicaInventorySnapshot,
}

impl ReplicaMetadataSource {
    pub fn target(&self) -> ResourceRef {
        self.snapshot.target()
    }

    pub fn kind(&self) -> ResourceKind {
        self.snapshot.kind()
    }

    /// Original snapshot qualification, not a storage/progress notification
    /// or permission to disclose a response after it was prepared.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.snapshot.invalidated()
    }

    /// Local hint to requalify and compare a fresh inventory. This source
    /// stays fixed; never disclose the wake itself as a remote change event.
    pub fn changed(&self) -> ReplicaInventoryChanged {
        self.snapshot.changed()
    }
}

impl<R: Repository> ResourceSession<R> {
    /// A cheap live output check, including service recovery/lock status. No
    /// inventory hashing, metadata traversal, material IO or new credentials.
    pub fn check_replica_metadata_source(
        &self,
        source: &ReplicaMetadataSource,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .check_replica_inventory_snapshot(&source.snapshot, connection)
            .map_err(Into::into)
    }

    /// Reply to an exact request through the original view, without requiring
    /// a complete disclosed inventory. A resource may contain other history
    /// the peer cannot enumerate; that does not hide an independently eligible
    /// original. The transport owns and binds this view to its original stream.
    pub fn reply_replica_fact(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
        id: FactId,
    ) -> Result<ReplicaMetadataResponse, IntentError> {
        let kernel = self.kernel()?;
        let response = match kernel.replica_fact(view, connection, id) {
            Ok(original) => ReplicaMetadataResponse::Fact(Box::new(original.clone())),
            Err(RuleError::NotAuthorized) => ReplicaMetadataResponse::Unavailable,
            Err(error) => return Err(error.into()),
        };
        // Qualification failures are stream failures, not presence replies.
        kernel.check_replica_view(view, connection)?;
        Ok(response)
    }

    /// Consume an independently qualified view, not a remote scope claim.
    /// New arrivals require a fresh source; they never extend this inventory.
    pub fn open_replica_metadata_source(
        &self,
        view: ReplicaView,
        connection: &AuthenticatedConnection,
        kind: ResourceKind,
    ) -> Result<ReplicaMetadataSource, IntentError> {
        let snapshot = self
            .kernel()?
            .open_replica_inventory_snapshot(&view, connection, kind)?;
        Ok(ReplicaMetadataSource { snapshot })
    }

    /// Reply through the original qualified inventory and exact-original
    /// readers. No material IO, entropy, retention or writes. Object-specific
    /// misses share one response; a failed live qualification is an internal
    /// stream failure, never an object-presence reason to send to the peer.
    pub fn reply_replica_metadata(
        &self,
        source: &ReplicaMetadataSource,
        connection: &AuthenticatedConnection,
        request: ReplicaMetadataRequest,
    ) -> Result<ReplicaMetadataResponse, IntentError> {
        let kernel = self.kernel()?;
        match request {
            ReplicaMetadataRequest::Commitment => Ok(ReplicaMetadataResponse::Commitment(
                kernel.replica_inventory_commitment(&source.snapshot, connection)?,
            )),
            ReplicaMetadataRequest::Probe(prefix) => Ok(ReplicaMetadataResponse::Probe(
                kernel.replica_inventory_probe(&source.snapshot, connection, prefix)?,
            )),
            ReplicaMetadataRequest::Fact(id) => {
                let response = match kernel.replica_inventory_fact(&source.snapshot, connection, id)
                {
                    Ok(original) => ReplicaMetadataResponse::Fact(Box::new(original.clone())),
                    Err(RuleError::NotAuthorized) => ReplicaMetadataResponse::Unavailable,
                    Err(error) => return Err(error.into()),
                };
                kernel.replica_inventory_contains(&source.snapshot, connection, id)?;
                Ok(response)
            }
        }
    }
}
