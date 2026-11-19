use peer_workflows::ResourceSession;
use protocol_types::replication::ReplicaResourceSealScope;
use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, ResourceRef};
use replica_kernel::authority::SealBoundaryPlan;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaIntake, ReplicaInvalidated};

use super::ResourceSealOpening;
use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

enum Phase {
    Local,
    Network(ReplicaResourceSealScope),
    Response(ResourceSealProof),
    Complete,
}

/// These results authenticate signed claims only. Complete neither validates
/// their metadata nor admits a member, completes a control or opens a read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ResourceSealFetchProgress {
    NeedsNetwork(ReplicaResourceSealScope),
    Authenticated(DomainControlId),
    Complete,
}

/// Obtain the exact pending suffix derived from local verified controls. Raw
/// proofs remain transient data; original intake and authority checks govern
/// every step. No inventory, candidate log or completion state is duplicated.
///
/// ```compile_fail
/// use peer_transport::ResourceSealFetch;
/// fn copy<'a>(fetch: &ResourceSealFetch<'a>) -> ResourceSealFetch<'a> { fetch.clone() }
/// ```
#[must_use = "finish or drop the fetch before replacing its original connection"]
pub struct ResourceSealFetch<'c> {
    owner: ConnectionOwner<'c>,
    intake: ReplicaIntake,
    plan: SealBoundaryPlan,
    proofs: Vec<(DomainControlId, ResourceSealProof)>,
    maximum_response: usize,
    phase: Phase,
}

impl DeviceConnection {
    /// Derive a proof request plan for one observed tip. The original ordinary
    /// intake checks both current participants, without requiring local metadata
    /// or accepting a remote-selected branch as the current read basis.
    pub fn begin_resource_seal_fetch(
        &self,
        kernel: &Kernel,
        target: ResourceRef,
        through: DomainControlId,
        maximum_response_bytes: usize,
    ) -> Result<ResourceSealFetch<'_>, TransportError> {
        ResourceSealFetch::begin(
            ConnectionOwner::Borrowed(self),
            kernel,
            target,
            through,
            maximum_response_bytes,
        )
    }
}

impl<'c> ResourceSealFetch<'c> {
    pub(crate) fn begin(
        owner: ConnectionOwner<'c>,
        kernel: &Kernel,
        target: ResourceRef,
        through: DomainControlId,
        maximum_response_bytes: usize,
    ) -> Result<Self, TransportError> {
        let intake = kernel.open_replica_intake(owner.session(), owner.observation(), target)?;
        let plan = kernel
            .authority(target.domain)?
            .seal_boundary_plan(through)?;
        Ok(Self {
            owner,
            intake,
            plan,
            proofs: Vec::new(),
            maximum_response: maximum_response_bytes,
            phase: Phase::Local,
        })
    }

    pub(crate) fn invalidated(&self) -> ReplicaInvalidated {
        self.intake.invalidated()
    }

    pub fn target(&self) -> ResourceRef {
        self.intake.target()
    }

    pub fn through(&self) -> DomainControlId {
        self.plan.through()
    }

    /// Authenticate at most one returned proof against its original signed
    /// boundary. No material IO, entropy or metadata transaction occurs here.
    /// A rejected response stays owned; retry cannot skip or substitute it.
    pub fn advance<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
    ) -> Result<ResourceSealFetchProgress, TransportError> {
        self.check(session)?;
        if matches!(self.phase, Phase::Complete) {
            return Ok(ResourceSealFetchProgress::Complete);
        }
        if let Phase::Response(proof) = &self.phase {
            let control = self.plan.controls()[self.proofs.len()];
            let target = self.target();
            let _missing = session.kernel()?.missing_resource_seal_facts(
                target.domain,
                control,
                target.resource,
                proof,
            )?;
            let Phase::Response(proof) = std::mem::replace(&mut self.phase, Phase::Local) else {
                unreachable!()
            };
            self.proofs.push((control, proof));
            return Ok(ResourceSealFetchProgress::Authenticated(control));
        }
        if let Some(control) = self.plan.controls().get(self.proofs.len()) {
            let scope = ReplicaResourceSealScope {
                target: self.target(),
                control: *control,
            };
            self.phase = Phase::Network(scope);
            return Ok(ResourceSealFetchProgress::NeedsNetwork(scope));
        }
        if !self.proofs.is_empty() {
            // Reuse the single full-path verifier, including absence boundaries
            // and already retained resource mappings. This accepts no metadata.
            let target = self.target();
            let _missing = session.kernel()?.missing_resource_seal_chain_facts(
                target.domain,
                target.resource,
                &self.proofs,
            )?;
        }
        self.phase = Phase::Complete;
        Ok(ResourceSealFetchProgress::Complete)
    }

    /// One exact stream, owned across its wait without a service/kernel borrow.
    /// Original intake invalidation cancels opening as well as receiving; a
    /// network failure consumes this attempt, never already committed metadata.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let Phase::Network(scope) = self.phase else {
            return Err(TransportError::WrongProtocol);
        };
        let proof = self
            .owner
            .transport
            .while_current(self.intake.invalidated(), async {
                ResourceSealOpening {
                    owner: self.owner.clone(),
                    scope,
                    maximum_response: self.maximum_response,
                }
                .open()
                .await?
                .receive()
                .await
            })
            .await?;
        self.phase = Phase::Response(proof);
        Ok(self)
    }

    /// Return ordinary proof data for the existing missing-metadata/causal
    /// receiver and resource-chain validator. An empty result means this local
    /// plan needed no pending boundaries, not that remote history was discovered.
    pub fn finish<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<Vec<(DomainControlId, ResourceSealProof)>, TransportError> {
        self.check(session)?;
        if !matches!(self.phase, Phase::Complete) {
            return Err(TransportError::WrongProtocol);
        }
        Ok(self.proofs)
    }

    fn check<R: Repository>(&self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        session
            .kernel()?
            .check_replica_intake(&self.intake, self.owner.observation())?;
        Ok(())
    }
}
