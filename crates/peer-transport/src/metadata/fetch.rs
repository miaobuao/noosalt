use peer_workflows::{
    ReplicaInventoryRound, ReplicaInventoryStep, ReplicaMetadataInput, ReplicaMetadataRound,
    ReplicaMetadataStep, ResourceSession,
};
use protocol_crypto::EntropySource;
use protocol_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{CanonicalSet, DomainControlId, FactId, FileFetchId, ResourceRef};
use replica_kernel::repository::Repository;
use replica_kernel::{
    LocalWorkHandle, ReplicaIntake, ReplicaInvalidated, ReplicaInventorySnapshot,
};

use super::MetadataClient;
use crate::TransportError;

enum Work {
    Commitment(ReplicaInventorySnapshot),
    Inventory(Box<ReplicaInventoryRound>),
    Facts(ReplicaMetadataRound),
}

enum Phase {
    Local,
    Network(ReplicaMetadataRequest),
    Response {
        request: ReplicaMetadataRequest,
        response: ReplicaMetadataResponse,
    },
    Unavailable,
    Complete,
}

/// Compared and WaitingDependencies accept no originals. Retained comes only
/// from the original candidate transaction or its already-retained retry.
/// Complete covers fixed hints and their dependencies, never global discovery,
/// current shared eligibility, bodies, keys, saving or independent protection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum MetadataFetchProgress {
    NeedsNetwork(ReplicaMetadataRequest),
    Compared,
    WaitingDependencies(FactId),
    Retained(FactId),
    /// This source did not supply the pending original. Repeated advance only
    /// rechecks separately retained progress; another network attempt requires
    /// an explicit retry_unavailable or a fresh independently qualified source.
    Unavailable(FactId),
    Complete,
}

/// Network ownership around the original inventory and causal fetch rounds.
/// It has no second validator, authority, candidate log or durable task state.
/// Cancellation loses buffered ciphertext, never already-committed originals.
#[must_use = "finish or drop the fetch before replacing its stream"]
pub struct MetadataFetch<'c> {
    client: MetadataClient<'c>,
    work: Option<Work>,
    phase: Phase,
}

impl<'c> MetadataClient<'c> {
    fn intake<R: Repository>(
        &self,
        session: &ResourceSession<R>,
    ) -> Result<ReplicaIntake, TransportError> {
        let owner = &self.channel.owner;
        Ok(session.kernel()?.open_replica_intake(
            owner.session(),
            owner.observation(),
            self.channel.scope.target(),
        )?)
    }

    fn receiving(self, round: ReplicaMetadataRound) -> MetadataFetch<'c> {
        MetadataFetch {
            client: self,
            work: Some(Work::Facts(round)),
            phase: Phase::Local,
        }
    }

    /// Fetch explicit untrusted hints through an independently qualified local
    /// intake. This also works without opening a complete disclosed inventory.
    pub fn begin_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        seeds: &CanonicalSet<FactId>,
    ) -> Result<MetadataFetch<'c>, TransportError> {
        let intake = self.intake(session)?;
        let round =
            session.begin_replica_metadata(intake, self.channel.owner.observation(), seeds)?;
        Ok(self.receiving(round))
    }

    /// Derive only the original private wish's exact metadata seed. Scope and
    /// receiving subject must match; no private task identifier crosses the
    /// wire. This is the ordinary causal driver, not a second durable workflow.
    /// Metadata completion never ends or rewrites the body-acquisition wish.
    pub fn begin_file_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        handle: &LocalWorkHandle,
        id: FileFetchId,
    ) -> Result<MetadataFetch<'c>, TransportError> {
        if !matches!(self.channel.scope, ReplicaMetadataScope::Facts { .. }) {
            return Err(TransportError::WrongProtocol);
        }
        let intake = self.intake(session)?;
        let round = session.begin_file_fetch_metadata(
            handle,
            id,
            intake,
            self.channel.owner.observation(),
        )?;
        Ok(self.receiving(round))
    }

    /// Pin the ordinary local inventory, compare one remote commitment, then
    /// feed its remote-only hints to the same causal fetch used by begin_fetch.
    /// Scope claims and proofs grant neither an intake nor metadata validity.
    pub fn begin_reconcile<R: Repository>(
        self,
        session: &ResourceSession<R>,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<MetadataFetch<'c>, TransportError> {
        let ReplicaMetadataScope::Inventory { target, kind } = self.channel.scope else {
            return Err(TransportError::WrongProtocol);
        };
        let owner = &self.channel.owner;
        let kernel = session.kernel()?;
        let view =
            kernel.open_replica_view(owner.session(), owner.observation(), target, proofs)?;
        let snapshot = kernel.open_replica_inventory_snapshot(&view, owner.observation(), kind)?;
        Ok(MetadataFetch {
            client: self,
            work: Some(Work::Commitment(snapshot)),
            phase: Phase::Local,
        })
    }
}

impl<'c> MetadataFetch<'c> {
    pub fn target(&self) -> ResourceRef {
        self.client.channel.scope.target()
    }

    /// Policy hint from the exact buffered fact response, useful after a
    /// missing-material error. Rechecks the original live intake and scope;
    /// performs no material IO and does not establish metadata validity or
    /// permission to receive an envelope. The host uses the ordinary material
    /// receiver, then retries advance on this same buffered response.
    pub fn pending_phase_material_policy<R: Repository>(
        &self,
        session: &ResourceSession<R>,
    ) -> Result<Option<DomainControlId>, TransportError> {
        self.check(session)?;
        match (self.work.as_ref(), &self.phase) {
            (
                Some(Work::Facts(round)),
                Phase::Response {
                    request: ReplicaMetadataRequest::Fact(id),
                    response: ReplicaMetadataResponse::Fact(original),
                },
            ) => Ok(session.replica_metadata_candidate_policy(
                round,
                self.client.channel.owner.observation(),
                *id,
                original,
            )?),
            _ => Ok(None),
        }
    }

    /// One original service step, response or phase handoff. On a retryable
    /// service failure the decoded response stays owned for exact retry; no
    /// new network request is sent and no second publication path is created.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<MetadataFetchProgress, TransportError> {
        self.check(session)?;
        let owner = &self.client.channel.owner;
        let connection = owner.observation();
        if let Phase::Response { request, response } = &self.phase {
            let progress = match (
                self.work.as_mut().ok_or(TransportError::Finished)?,
                request,
                response,
            ) {
                (
                    Work::Commitment(_),
                    ReplicaMetadataRequest::Commitment,
                    ReplicaMetadataResponse::Commitment(commitment),
                ) => {
                    let commitment = *commitment;
                    let Some(Work::Commitment(snapshot)) = self.work.take() else {
                        unreachable!()
                    };
                    // This non-IO handoff consumes a qualified snapshot. A bad
                    // claim cannot restore it or be retried as a different root.
                    self.work = Some(Work::Inventory(Box::new(
                        session.begin_replica_inventory(snapshot, connection, commitment)?,
                    )));
                    MetadataFetchProgress::Compared
                }
                (
                    Work::Inventory(round),
                    ReplicaMetadataRequest::Probe(prefix),
                    ReplicaMetadataResponse::Probe(proof),
                ) => {
                    let _input =
                        session.supply_replica_inventory(round, connection, *prefix, proof)?;
                    MetadataFetchProgress::Compared
                }
                (
                    Work::Facts(round),
                    ReplicaMetadataRequest::Fact(id),
                    ReplicaMetadataResponse::Fact(original),
                ) => match session
                    .supply_replica_metadata(round, connection, *id, original, entropy)?
                {
                    ReplicaMetadataInput::Retained => MetadataFetchProgress::Retained(*id),
                    ReplicaMetadataInput::WaitingDependencies => {
                        MetadataFetchProgress::WaitingDependencies(*id)
                    }
                },
                (
                    Work::Facts(_),
                    ReplicaMetadataRequest::Fact(id),
                    ReplicaMetadataResponse::Unavailable,
                ) => MetadataFetchProgress::Unavailable(*id),
                _ => return Err(TransportError::UnexpectedReply),
            };
            self.phase = if matches!(progress, MetadataFetchProgress::Unavailable(_)) {
                Phase::Unavailable
            } else {
                Phase::Local
            };
            return Ok(progress);
        }
        if matches!(self.phase, Phase::Complete) {
            return Ok(MetadataFetchProgress::Complete);
        }
        if !matches!(self.phase, Phase::Unavailable) {
            self.phase = Phase::Local;
        }
        let command = match self.work.as_mut().ok_or(TransportError::Finished)? {
            Work::Commitment(_) => ReplicaMetadataRequest::Commitment,
            Work::Inventory(round) => match session.advance_replica_inventory(round, connection)? {
                ReplicaInventoryStep::Probe(prefix) => ReplicaMetadataRequest::Probe(prefix),
                ReplicaInventoryStep::Complete => {
                    let seeds = session
                        .replica_inventory_difference(round, connection)?
                        .ok_or(TransportError::Finished)?;
                    let intake = self.client.intake(session)?;
                    let round = session.begin_replica_metadata(intake, connection, seeds)?;
                    self.work = Some(Work::Facts(round));
                    return Ok(MetadataFetchProgress::Compared);
                }
            },
            Work::Facts(round) => {
                match session.advance_replica_metadata(round, connection, entropy)? {
                    ReplicaMetadataStep::Fetch(id) => {
                        if matches!(self.phase, Phase::Unavailable) {
                            return Ok(MetadataFetchProgress::Unavailable(id));
                        }
                        ReplicaMetadataRequest::Fact(id)
                    }
                    ReplicaMetadataStep::Retained(id) => {
                        self.phase = Phase::Local;
                        return Ok(MetadataFetchProgress::Retained(id));
                    }
                    ReplicaMetadataStep::Complete => {
                        self.phase = Phase::Complete;
                        return Ok(MetadataFetchProgress::Complete);
                    }
                }
            }
        };
        self.phase = Phase::Network(command);
        Ok(MetadataFetchProgress::NeedsNetwork(command))
    }

    /// Let this source be tried again after the host's backoff/source decision.
    /// No IO, entropy, authority or progress is implied. The next advance still
    /// uses the original round's current qualification and durable candidates;
    /// it can skip the request if another intake has already retained it.
    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        if !matches!(self.phase, Phase::Unavailable) {
            return Err(TransportError::WrongProtocol);
        }
        self.phase = Phase::Local;
        Ok(())
    }

    /// No session borrow crosses the wait. Consuming the owner makes errors
    /// and half-frame cancellation terminal for this stream, not the journal.
    /// Original intake/snapshot invalidation stops the attempt, including an
    /// empty inventory's first genesis. Ready never accepts a network reply.
    pub async fn exchange(self) -> Result<Self, TransportError> {
        let Phase::Network(request) = self.phase else {
            return Err(TransportError::WrongProtocol);
        };
        let invalidated = self.invalidated()?;
        let (client, response) = self.client.exchange_while(request, invalidated).await?;
        Ok(Self {
            client,
            work: self.work,
            phase: Phase::Response { request, response },
        })
    }

    pub(crate) fn invalidated(&self) -> Result<ReplicaInvalidated, TransportError> {
        Ok(match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::Commitment(snapshot) => snapshot.invalidated(),
            Work::Inventory(round) => round.invalidated(),
            Work::Facts(round) => round.invalidated(),
        })
    }

    /// Only the original causal receiver can establish selected completion.
    /// FIN adds neither a remote acknowledgement nor a protection promise.
    pub fn finish<R: Repository>(self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        self.check(session)?;
        if !matches!(self.phase, Phase::Complete) {
            return Err(TransportError::WrongProtocol);
        }
        self.client.finish()
    }

    fn check<R: Repository>(&self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        let connection = self.client.channel.owner.observation();
        match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::Commitment(snapshot) => session
                .kernel()?
                .check_replica_inventory_snapshot(snapshot, connection)?,
            Work::Inventory(round) => session.check_replica_inventory_round(round, connection)?,
            Work::Facts(round) => session.check_replica_metadata_round(round, connection)?,
        }
        Ok(())
    }
}
