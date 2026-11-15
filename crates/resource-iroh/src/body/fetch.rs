use resource_core::repository::{ObjectRepository, Repository};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_service::{
    ReplicaBodyFetchStep, ReplicaBodyRound, ReplicaBodyTransfer, ReplicaBodyWait, ResourceSession,
};
use resource_types::replication::ReplicaBodyResponse;
use resource_types::seal::ResourceSealProof;
use resource_types::{DomainControlId, FactId, ObjectId, ResourceRef};

use super::BodyClient;
use crate::TransportError;

enum Phase {
    Local,
    Network(ObjectId),
    Waiting(ReplicaBodyWait),
    Response {
        expected: ObjectId,
        response: ReplicaBodyResponse,
    },
    Ended,
    Complete,
    Failed,
}

/// One bounded receiver step, not a persistent job or a saved-file receipt.
/// Only Retained comes from the ordinary authenticated cache/publication path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum BodyFetchProgress {
    Retained(ObjectId),
    Staged(ObjectId),
    /// Discard a nonmatching ordered-stream object without authenticating it,
    /// advancing the walker or probing any global cache-membership index.
    Discarded(ObjectId),
    NeedsNetwork,
    WaitingForShared,
    Complete,
}

/// Thin transport ownership around the original receiver round and shared
/// demand. There is no second authenticator, publication algorithm or ledger.
/// Network waits consume this owner without borrowing the session; cancellation
/// drops its pending bytes, demand and lease, never another consumer's work.
#[must_use = "finish or cancel the fetch to release its runtime work"]
pub struct BodyFetch<'c, 'k> {
    client: Option<BodyClient<'c>>,
    round: ReplicaBodyRound<'k>,
    transfer: Option<ReplicaBodyTransfer>,
    phase: Phase,
}

impl<'c> BodyClient<'c> {
    /// Independently qualify the local receiver for this exact stream scope.
    /// A peer's output view or decoded reply is not a receiver qualification.
    pub fn begin_fetch<'k, R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        index: &'k DomainIndexKey,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<BodyFetch<'c, 'k>, TransportError> {
        let channel = &self.channel;
        let connection = channel.owner.observation();
        let kernel = session.kernel()?;
        let intake = kernel.open_replica_intake(
            channel.owner.session(),
            connection,
            channel.scope.target,
        )?;
        let intake =
            kernel.open_replica_file_intake(intake, connection, channel.scope.version, proofs)?;
        let round = session.begin_replica_body(
            objects,
            intake,
            connection,
            index,
            channel.scope.selection.clone(),
        )?;
        Ok(BodyFetch {
            client: Some(self),
            round,
            transfer: None,
            phase: Phase::Local,
        })
    }
}

impl<'c, 'k> BodyFetch<'c, 'k> {
    pub fn target(&self) -> ResourceRef {
        self.round.target()
    }
    pub fn version(&self) -> FactId {
        self.round.version()
    }

    /// At most one original service step or one decoded input. Publication
    /// failure retains the original pending bytes and transfer for retry.
    /// Cache arrival can supersede a planned exchange without waiting on it.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        entropy: &mut impl EntropySource,
    ) -> Result<BodyFetchProgress, TransportError> {
        let owner = self
            .client
            .as_ref()
            .ok_or(TransportError::Finished)?
            .channel
            .owner;
        let connection = owner.observation();
        session.check_replica_body_round(objects, connection, &self.round)?;
        let phase = std::mem::replace(&mut self.phase, Phase::Local);
        match phase {
            Phase::Response {
                expected,
                response: ReplicaBodyResponse::Object(object),
            } => {
                let id = object.id();
                if id != expected {
                    self.phase = Phase::Network(expected);
                    return Ok(BodyFetchProgress::Discarded(id));
                }
                if let Err(error) =
                    session.supply_replica_body(connection, &mut self.round, expected, *object)
                {
                    self.fail();
                    return Err(error.into());
                }
                return Ok(BodyFetchProgress::Staged(id));
            }
            Phase::Response {
                response: ReplicaBodyResponse::Complete,
                ..
            }
            | Phase::Ended => self.phase = Phase::Ended,
            Phase::Complete => {
                self.phase = Phase::Complete;
                return Ok(BodyFetchProgress::Complete);
            }
            Phase::Failed => {
                self.phase = Phase::Failed;
                return Err(TransportError::Finished);
            }
            Phase::Local | Phase::Network(_) | Phase::Waiting(_) => {}
        }
        match session.advance_replica_body(objects, connection, &mut self.round, entropy)? {
            ReplicaBodyFetchStep::Retained(id) => {
                self.transfer = None;
                Ok(BodyFetchProgress::Retained(id))
            }
            ReplicaBodyFetchStep::Complete => {
                self.transfer = None;
                self.phase = Phase::Complete;
                Ok(BodyFetchProgress::Complete)
            }
            ReplicaBodyFetchStep::Fetch(id) => {
                if matches!(self.phase, Phase::Ended) {
                    self.fail();
                    return Err(TransportError::UnexpectedEnd);
                }
                if self.transfer.is_none() {
                    self.transfer = session.claim_replica_body_transfer(connection, &self.round)?;
                }
                if self.transfer.is_some() {
                    self.phase = Phase::Network(id);
                    Ok(BodyFetchProgress::NeedsNetwork)
                } else {
                    self.phase = Phase::Waiting(
                        session.wait_replica_body_transfer(connection, &self.round)?,
                    );
                    Ok(BodyFetchProgress::WaitingForShared)
                }
            }
        }
    }

    /// Only a round holding the existing shared-demand claim may issue Next.
    /// No product-session or object-repository borrow crosses the await. A
    /// cancelled/failed exchange cannot resume its half frame or old intake.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let Phase::Network(expected) = self.phase else {
            return Err(TransportError::WrongProtocol);
        };
        if !self
            .transfer
            .as_ref()
            .is_some_and(|transfer| transfer.object_id() == expected && transfer.is_needed())
        {
            return Err(TransportError::WrongProtocol);
        }
        let client = self.client.take().ok_or(TransportError::Finished)?;
        let (client, response) = client.next().await?;
        self.client = Some(client);
        self.phase = Phase::Response { expected, response };
        Ok(self)
    }

    /// Await only a disposable shared-work notification, with no session or
    /// repository borrow. It claims no transfer and accepts no data; advance
    /// must recheck the original qualification and authenticate the cache.
    /// Cancellation drops this round, never another consumer's transfer.
    pub async fn wait_for_shared(mut self) -> Result<Self, TransportError> {
        let Phase::Waiting(wait) = std::mem::replace(&mut self.phase, Phase::Local) else {
            return Err(TransportError::WrongProtocol);
        };
        wait.await;
        Ok(self)
    }

    /// Only the original receiver round can establish selected completion.
    /// Ending the network stream adds no remote durability or protection claim.
    pub fn finish<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &impl ObjectRepository,
    ) -> Result<(), TransportError> {
        let client = self.client.ok_or(TransportError::Finished)?;
        session.finish_replica_body_fetch(
            objects,
            client.channel.owner.observation(),
            self.round,
        )?;
        client.finish()
    }

    pub fn cancel<R: Repository>(
        self,
        session: &mut ResourceSession<R>,
    ) -> Result<(), TransportError> {
        session.cancel_replica_body_fetch(self.round)?;
        Ok(())
    }

    fn fail(&mut self) {
        self.client = None;
        self.transfer = None;
        self.phase = Phase::Failed;
    }
}
