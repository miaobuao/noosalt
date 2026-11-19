use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, ResourceRef};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::Repository;
use replica_kernel::{ReplicaInvalidated, ReplicaView, RuleError};

use crate::{IntentError, ResourceSession};

/// One exact committed leaf under the original resource output qualification.
/// Proof bytes are data; every publication must recheck this source. It owns no
/// device session, secret, completion credential or persistent work.
///
/// ```compile_fail
/// use peer_workflows::ReplicaResourceSealSource;
/// fn copy(source: &ReplicaResourceSealSource) -> ReplicaResourceSealSource { source.clone() }
/// ```
pub struct ReplicaResourceSealSource {
    view: ReplicaView,
    control: DomainControlId,
    proof: ResourceSealProof,
}

impl ReplicaResourceSealSource {
    pub fn target(&self) -> ResourceRef {
        self.view.target()
    }

    pub fn control(&self) -> DomainControlId {
        self.control
    }

    pub fn proof(&self) -> &ResourceSealProof {
        &self.proof
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Prepare inclusion or absence without requiring disclosure of unrelated
    /// resources or the whole inventory. Current membership alone cannot expose
    /// private historical IDs: each leaf fact uses the original metadata reader.
    /// This ordinary-member path does not bootstrap a pending member.
    pub fn open_replica_resource_seal_source(
        &self,
        view: ReplicaView,
        connection: &AuthenticatedConnection,
        control: DomainControlId,
    ) -> Result<ReplicaResourceSealSource, IntentError> {
        let kernel = self.kernel()?;
        kernel.check_replica_view(&view, connection)?;
        let target = view.target();
        let authority = kernel.authority(target.domain)?;
        if !authority.has_control(control) || !authority.is_control_ready(control)? {
            return Err(RuleError::NotAuthorized.into());
        }
        let index = self.local_history_seal_index(target.domain, control)?;
        // Repository callbacks may invalidate the device or resource view.
        kernel.check_replica_view(&view, connection)?;
        let index = index.ok_or(RuleError::NotAuthorized)?;
        let source = ReplicaResourceSealSource {
            view,
            control,
            proof: index.prove(target.resource),
        };
        self.check_replica_resource_seal_source(&source, connection)?;
        Ok(source)
    }

    /// Recheck before each actual write and after backpressure. No journal IO,
    /// proof hashing, new credentials or completion changes occur here.
    pub fn check_replica_resource_seal_source(
        &self,
        source: &ReplicaResourceSealSource,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        kernel.check_replica_view(&source.view, connection)?;
        for id in source.proof.facts.as_slice() {
            kernel.replica_fact(&source.view, connection, *id)?;
        }
        Ok(())
    }

    /// Wake a blocked output on the original session/resource invalidation,
    /// including changed genesis bindings for nonempty leaves. An absence
    /// authenticates no metadata binding, including for an unknown resource.
    /// The wait grants no output right.
    pub fn replica_resource_seal_source_invalidated(
        &self,
        source: &ReplicaResourceSealSource,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaInvalidated, IntentError> {
        self.check_replica_resource_seal_source(source, connection)?;
        if source.proof.facts.as_slice().is_empty() {
            return Ok(source.view.invalidated());
        }
        Ok(self
            .kernel()?
            .replica_bound_output_invalidated(&source.view, connection)?)
    }
}
