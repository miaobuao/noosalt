use peer_workflows::{ReplicaUserControlRound, ResourceSession};
use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaUserControlRequest;
use protocol_types::{CanonicalSet, UserControlId};
use replica_kernel::replication::ReplicaUserControlResponse;
use replica_kernel::repository::Repository;

use super::UserControlClient;
use crate::TransportError;
use crate::control_fetch::{FetchPhase, map_supply_progress, step_local};

enum Work {
    DiscoverHead,
    Round(Box<ReplicaUserControlRound>),
}

/// Phase 1 stages missing predecessors in memory; Phase 2 commits topologically
/// through ResourceSession. Complete means only the discovered head chain finished
/// committing, not domain control, key or backup readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum UserControlFetchProgress {
    NeedsNetwork(ReplicaUserControlRequest),
    DiscoveredHead(UserControlId),
    Staged(UserControlId),
    Retained(UserControlId),
    /// Peer returned Unavailable for this requested control. Repeated advance
    /// does not re-send over the wire until an explicit retry_unavailable.
    Unavailable(UserControlId),
    Complete,
}

/// Network driver over a qualified DeviceConnection own-user control stream.
/// Consumes `self` across `.await` so no ResourceSession borrow crosses IO.
///
/// ```compile_fail
/// use peer_transport::UserControlFetch;
/// fn copy<'a>(f: &UserControlFetch<'a>) -> UserControlFetch<'a> { f.clone() }
/// ```
#[must_use = "finish or drop the fetch before replacing its stream"]
pub struct UserControlFetch<'c> {
    client: UserControlClient<'c>,
    work: Option<Work>,
    phase: FetchPhase<ReplicaUserControlRequest, ReplicaUserControlResponse>,
}

impl<'c> UserControlClient<'c> {
    /// Discover the authenticated peer's own current user-control head first,
    /// then recursively stage and commit missing ancestors.
    pub fn begin_reconcile<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<UserControlFetch<'c>, TransportError> {
        let owner = &self.channel.owner;
        session
            .kernel()?
            .check_device_session(owner.session(), owner.observation())?;
        Ok(UserControlFetch {
            client: self,
            work: Some(Work::DiscoverHead),
            phase: FetchPhase::Local,
        })
    }

    /// Reconcile explicit untrusted user-control hints without requesting `Head`.
    pub fn begin_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<UserControlFetch<'c>, TransportError> {
        let owner = &self.channel.owner;
        let round = session.begin_replica_user_control_round(
            owner.session(),
            owner.observation(),
            seeds,
        )?;
        Ok(UserControlFetch {
            client: self,
            work: Some(Work::Round(Box::new(round))),
            phase: FetchPhase::Local,
        })
    }
}

impl<'c> UserControlFetch<'c> {
    /// Single-step progress against `session`. Retryable service errors preserve
    /// any already-decoded response for exact replay without re-requesting.
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<UserControlFetchProgress, TransportError> {
        self.check(session)?;
        let owner = &self.client.channel.owner;
        let device = owner.session();
        let connection = owner.observation();
        if let FetchPhase::Response { request, response } = &self.phase {
            match (
                self.work.as_mut().ok_or(TransportError::Finished)?,
                request,
                response,
            ) {
                (
                    Work::DiscoverHead,
                    ReplicaUserControlRequest::Head,
                    ReplicaUserControlResponse::Head(head),
                ) => {
                    let head = *head;
                    let round = session.begin_replica_user_control_round(
                        device,
                        connection,
                        &CanonicalSet::new(vec![head]),
                    )?;
                    self.work = Some(Work::Round(Box::new(round)));
                    self.phase = FetchPhase::Local;
                    return Ok(UserControlFetchProgress::DiscoveredHead(head));
                }
                (Work::DiscoverHead, ReplicaUserControlRequest::Head, _) => {
                    return Err(TransportError::UnexpectedReply);
                }
                (Work::Round(round), ReplicaUserControlRequest::Original(id), response) => {
                    let input = session.supply_replica_user_control(
                        round,
                        device,
                        connection,
                        *id,
                        response.clone(),
                    )?;
                    let (unavailable, progress) = map_supply_progress(
                        input,
                        *id,
                        UserControlFetchProgress::Staged,
                        UserControlFetchProgress::Retained,
                        UserControlFetchProgress::Unavailable,
                    );
                    self.phase = if unavailable {
                        FetchPhase::Unavailable
                    } else {
                        FetchPhase::Local
                    };
                    return Ok(progress);
                }
                _ => return Err(TransportError::UnexpectedReply),
            }
        }
        if self.phase.is_complete() {
            return Ok(UserControlFetchProgress::Complete);
        }
        if !matches!(self.phase, FetchPhase::Unavailable) {
            self.phase = FetchPhase::Local;
        }
        match self.work.as_mut().ok_or(TransportError::Finished)? {
            Work::DiscoverHead => {
                let request = ReplicaUserControlRequest::Head;
                self.phase = FetchPhase::Network(request);
                Ok(UserControlFetchProgress::NeedsNetwork(request))
            }
            Work::Round(round) => {
                let step =
                    session.advance_replica_user_control(round, device, connection, entropy)?;
                Ok(step_local(
                    &mut self.phase,
                    step,
                    ReplicaUserControlRequest::Original,
                    UserControlFetchProgress::NeedsNetwork,
                    UserControlFetchProgress::Retained,
                    UserControlFetchProgress::Unavailable,
                    UserControlFetchProgress::Complete,
                ))
            }
        }
    }

    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        self.phase.retry_unavailable()
    }

    /// Runs the single pending network request without borrowing `ResourceSession`.
    /// Cancels on transport closure or qualification invalidation.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let request = self.phase.take_network()?;
        let (client, response) = match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::DiscoverHead => {
                let invalidated = self.client.channel.owner.session().invalidated();
                self.client.exchange_while(request, invalidated).await?
            }
            Work::Round(round) => {
                let invalidated = round.invalidated();
                self.client.exchange_while(request, invalidated).await?
            }
        };
        Ok(Self {
            client,
            work: self.work,
            phase: FetchPhase::Response { request, response },
        })
    }

    pub fn finish<R: Repository>(self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        self.check(session)?;
        if !self.phase.is_complete() {
            return Err(TransportError::WrongProtocol);
        }
        self.client.finish()
    }

    fn check<R: Repository>(&self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        let owner = &self.client.channel.owner;
        match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::DiscoverHead => {
                session
                    .kernel()?
                    .check_device_session(owner.session(), owner.observation())?;
            }
            Work::Round(round) => {
                session.check_replica_user_control_round(
                    round,
                    owner.session(),
                    owner.observation(),
                )?;
            }
        }
        Ok(())
    }
}
