use resource_core::RuleError;
use resource_core::repository::{ObjectRepository, Repository};
use resource_crypto::EntropySource;
use resource_service::{
    ReplicaBodyFetchStep, ReplicaBodyRound, ReplicaBodyTransfer, ReplicaBodyWait, ResourceSession,
};
use resource_types::ObjectId;
use resource_types::replication::ReplicaBodyResponse;

use super::super::BodyClient;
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

pub(super) struct FetchDriver<'c> {
    client: Option<BodyClient<'c>>,
    transfer: Option<ReplicaBodyTransfer>,
    phase: Phase,
}

impl<'c> FetchDriver<'c> {
    pub(super) fn new(client: BodyClient<'c>) -> Self {
        Self {
            client: Some(client),
            transfer: None,
            phase: Phase::Local,
        }
    }

    pub(super) fn into_client(self) -> Result<BodyClient<'c>, TransportError> {
        self.client.ok_or(TransportError::Finished)
    }

    /// At most one original service step or one decoded input. Publication
    /// failure retains the original pending bytes and transfer for retry.
    /// Cache arrival can supersede a planned exchange without waiting on it.
    pub(super) fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        round: &mut ReplicaBodyRound<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<BodyFetchProgress, TransportError> {
        let owner = self
            .client
            .as_ref()
            .ok_or(TransportError::Finished)?
            .channel
            .owner;
        let connection = owner.observation();
        session.check_replica_body_round(objects, connection, round)?;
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
                    session.supply_replica_body(connection, round, expected, *object)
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
        match session.advance_replica_body(objects, connection, round, entropy)? {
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
                    self.transfer = session.claim_replica_body_transfer(connection, round)?;
                }
                if self.transfer.is_some() {
                    self.phase = Phase::Network(id);
                    Ok(BodyFetchProgress::NeedsNetwork)
                } else {
                    self.phase =
                        Phase::Waiting(session.wait_replica_body_transfer(connection, round)?);
                    Ok(BodyFetchProgress::WaitingForShared)
                }
            }
        }
    }

    /// Only a round holding the existing shared-demand claim may issue Next.
    /// No product-session or object-repository borrow crosses the await. A
    /// cancelled/failed exchange cannot resume its half frame or old intake.
    pub(super) async fn exchange(mut self) -> Result<Self, TransportError> {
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

    /// Await a disposable shared-work notification, with no session or
    /// repository borrow. It claims no transfer and accepts no data; advance
    /// must recheck the original qualification and authenticate the cache.
    /// Cancellation, known transport closure or revocation of its trusted
    /// observation drops only this round, never another consumer's transfer.
    /// Both original lifetimes need no extra background watcher or session
    /// borrow to end a dead attempt.
    pub(super) async fn wait_for_shared(mut self) -> Result<Self, TransportError> {
        let Phase::Waiting(wait) = std::mem::replace(&mut self.phase, Phase::Local) else {
            return Err(TransportError::WrongProtocol);
        };
        let owner = self
            .client
            .as_ref()
            .ok_or(TransportError::Finished)?
            .channel
            .owner;
        let closed = owner.transport.connection.weak_handle().closed();
        let observed = owner.observation().closed();
        tokio::select! {
            biased;
            closed = closed => {
                owner.observation();
                Err(closed.map_or(
                    TransportError::Finished,
                    |closed| TransportError::Connection(closed.reason),
                ))
            }
            () = observed => Err(RuleError::StaleGeneration.into()),
            () = wait => Ok(self),
        }
    }

    fn fail(&mut self) {
        self.client = None;
        self.transfer = None;
        self.phase = Phase::Failed;
    }
}
