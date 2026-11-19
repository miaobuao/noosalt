use peer_workflows::{
    DomainControlDiscovery, ReplicaDomainControlRound, ReplicaDomainControlRoundInput,
    ReplicaDomainControlStep, ResourceSession,
};
use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaDomainControlRequest;
use protocol_types::{AccessDomainId, CanonicalSet, DomainControlId, UserControlId, UserId};
use replica_kernel::DomainControlIntakeInvalidated;
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::repository::Repository;

use crate::control_fetch::FetchPhase;
use crate::{DomainControlClient, DomainUserControlOpening, TransportError};

/// Host-observable progress from one causal domain-control reconciliation
/// round. Phase-1 discoveries and staged inputs never grant service read or key
/// access; Phase-2 commits advance durably inside the local session.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum DomainControlFetchProgress {
    NeedsNetwork(ReplicaDomainControlRequest),
    DiscoveredHead(DomainControlId),
    NeedUserControl {
        user: UserId,
        control: UserControlId,
    },
    Staged(DomainControlId),
    Retained(DomainControlId),
    Settled(DomainControlId),
    /// Peer returned Unavailable for this requested control. Repeated advance
    /// does not re-send over the wire until an explicit `retry_unavailable`.
    Unavailable(DomainControlId),
    Complete,
}

enum State {
    Head(Option<Box<DomainControlDiscovery>>),
    Round(Box<ReplicaDomainControlRound>),
}

/// Network driver over a stream-qualified `DomainControlClient`.
/// Borrows `ResourceSession` only synchronously in constructors, `advance`,
/// `begin_participant_user_control`, and `finish`; never holds session or
/// repository borrows across `.await`.
///
/// ```compile_fail
/// use peer_transport::DomainControlFetch;
/// fn copy<'a>(fetch: &DomainControlFetch<'a>) -> DomainControlFetch<'a> { fetch.clone() }
/// ```
#[must_use = "finish or drop the domain control fetch before replacing its stream"]
pub struct DomainControlFetch<'c> {
    client: DomainControlClient<'c>,
    state: State,
    expected_genesis: DomainControlId,
    phase: FetchPhase<ReplicaDomainControlRequest, ReplicaDomainControlResponse>,
}

impl<'c> DomainControlClient<'c> {
    /// Discover the peer's domain head and reconcile its causal control DAG.
    /// Uninitialized local domains require an explicit `expected_genesis` trust
    /// anchor; established domains verify any supplied `expected_genesis`.
    pub fn begin_reconcile<R: Repository>(
        self,
        session: &ResourceSession<R>,
        expected_genesis: Option<DomainControlId>,
    ) -> Result<DomainControlFetch<'c>, TransportError> {
        let discovery = session.begin_domain_control_discovery(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
            expected_genesis,
        )?;
        self.begin_discovery(session, discovery)
    }

    pub(crate) fn begin_discovery<R: Repository>(
        self,
        session: &ResourceSession<R>,
        discovery: DomainControlDiscovery,
    ) -> Result<DomainControlFetch<'c>, TransportError> {
        self.check_discovery(session, &discovery)?;
        Ok(self.with_discovery(discovery))
    }

    pub(crate) fn check_discovery<R: Repository>(
        &self,
        session: &ResourceSession<R>,
        discovery: &DomainControlDiscovery,
    ) -> Result<(), TransportError> {
        if self.domain != discovery.domain() {
            return Err(replica_kernel::RuleError::WrongScope.into());
        }
        let owner = &self.channel.owner;
        session.check_domain_control_discovery(discovery, owner.session(), owner.observation())?;
        Ok(())
    }

    pub(crate) fn with_discovery(
        self,
        discovery: DomainControlDiscovery,
    ) -> DomainControlFetch<'c> {
        let expected_genesis = discovery.expected_genesis();
        DomainControlFetch {
            client: self,
            state: State::Head(Some(Box::new(discovery))),
            expected_genesis,
            phase: FetchPhase::Local,
        }
    }

    /// Reconcile or bootstrap a domain from explicit untrusted control hints.
    pub fn begin_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        expected_genesis: Option<DomainControlId>,
        seeds: &CanonicalSet<DomainControlId>,
    ) -> Result<DomainControlFetch<'c>, TransportError> {
        let round = session.begin_replica_domain_control_round(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
            expected_genesis,
            seeds,
        )?;
        let expected_genesis = round.expected_genesis();
        Ok(DomainControlFetch {
            client: self,
            state: State::Round(Box::new(round)),
            expected_genesis,
            phase: FetchPhase::Local,
        })
    }
}

impl<'c> DomainControlFetch<'c> {
    pub(crate) fn invalidated(&self) -> Result<DomainControlIntakeInvalidated, TransportError> {
        match &self.state {
            State::Head(Some(discovery)) => Ok(discovery.invalidated()),
            State::Head(None) => Err(TransportError::Finished),
            State::Round(round) => Ok(round.invalidated()),
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.client.domain
    }

    pub fn expected_genesis(&self) -> DomainControlId {
        self.expected_genesis
    }

    /// Open a concurrent peer user-control stream on the same qualified
    /// `DeviceConnection` while this domain round remains open (for example at
    /// `DomainControlFetchProgress::NeedUserControl`).
    pub fn begin_participant_user_control<R: Repository>(
        &self,
        session: &ResourceSession<R>,
        user: UserId,
        maximum_response_bytes: usize,
    ) -> Result<DomainUserControlOpening<'c>, TransportError> {
        self.check(session)?;
        Ok(DomainUserControlOpening::from_owner(
            self.client.channel.owner.clone(),
            self.client.domain,
            user,
            maximum_response_bytes,
        ))
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainControlFetchProgress, TransportError> {
        self.check(session)?;
        let owner = &self.client.channel.owner;
        if let FetchPhase::Response { request, response } = &self.phase {
            match (&mut self.state, request, response) {
                (
                    State::Head(slot),
                    ReplicaDomainControlRequest::Head,
                    ReplicaDomainControlResponse::Head(head),
                ) => {
                    let head = *head;
                    let discovery = *slot.take().ok_or(TransportError::Finished)?;
                    let round = match session.try_start_replica_domain_control_round(
                        discovery,
                        owner.session(),
                        owner.observation(),
                        &CanonicalSet::new(vec![head]),
                    ) {
                        Ok(round) => round,
                        Err(failure) => {
                            let (error, discovery) = *failure;
                            *slot = Some(Box::new(discovery));
                            return Err(error.into());
                        }
                    };
                    self.state = State::Round(Box::new(round));
                    self.phase = FetchPhase::Local;
                    return Ok(DomainControlFetchProgress::DiscoveredHead(head));
                }
                (State::Head(_), ReplicaDomainControlRequest::Head, _) => {
                    return Err(TransportError::UnexpectedReply);
                }
                (State::Round(round), ReplicaDomainControlRequest::Original(id), response) => {
                    let expected = *id;
                    let input = session.supply_replica_domain_control(
                        round,
                        owner.session(),
                        owner.observation(),
                        expected,
                        response.clone(),
                    )?;
                    let (unavailable, progress) = match input {
                        ReplicaDomainControlRoundInput::Staged => {
                            (false, DomainControlFetchProgress::Staged(expected))
                        }
                        ReplicaDomainControlRoundInput::Retained => {
                            (false, DomainControlFetchProgress::Retained(expected))
                        }
                        ReplicaDomainControlRoundInput::Unavailable => {
                            (true, DomainControlFetchProgress::Unavailable(expected))
                        }
                    };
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
            return Ok(DomainControlFetchProgress::Complete);
        }
        if !matches!(self.phase, FetchPhase::Unavailable) {
            self.phase = FetchPhase::Local;
        }
        match &mut self.state {
            State::Head(_) => {
                let request = ReplicaDomainControlRequest::Head;
                self.phase = FetchPhase::Network(request);
                Ok(DomainControlFetchProgress::NeedsNetwork(request))
            }
            State::Round(round) => {
                match session.advance_replica_domain_control(
                    round,
                    owner.session(),
                    owner.observation(),
                    entropy,
                )? {
                    ReplicaDomainControlStep::Fetch(id) => {
                        if matches!(self.phase, FetchPhase::Unavailable) {
                            Ok(DomainControlFetchProgress::Unavailable(id))
                        } else {
                            let request = ReplicaDomainControlRequest::Original(id);
                            self.phase = FetchPhase::Network(request);
                            Ok(DomainControlFetchProgress::NeedsNetwork(request))
                        }
                    }
                    ReplicaDomainControlStep::NeedUserControl { user, control } => {
                        self.phase = FetchPhase::Local;
                        Ok(DomainControlFetchProgress::NeedUserControl { user, control })
                    }
                    ReplicaDomainControlStep::Retained(id) => {
                        self.phase = FetchPhase::Local;
                        Ok(DomainControlFetchProgress::Retained(id))
                    }
                    ReplicaDomainControlStep::Settled(id) => {
                        self.phase = FetchPhase::Local;
                        Ok(DomainControlFetchProgress::Settled(id))
                    }
                    ReplicaDomainControlStep::Complete => {
                        self.phase = FetchPhase::Complete;
                        Ok(DomainControlFetchProgress::Complete)
                    }
                }
            }
        }
    }

    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        self.phase.retry_unavailable()
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let request = self.phase.take_network()?;
        let (client, response) = match &self.state {
            State::Head(Some(discovery)) => {
                let invalidated = discovery.invalidated();
                self.client.exchange_while(request, invalidated).await?
            }
            State::Head(None) => return Err(TransportError::Finished),
            State::Round(round) => {
                let invalidated = round.invalidated();
                self.client.exchange_while(request, invalidated).await?
            }
        };
        Ok(Self {
            client,
            state: self.state,
            expected_genesis: self.expected_genesis,
            phase: FetchPhase::Response { request, response },
        })
    }

    pub fn finish<R: Repository>(
        mut self,
        session: &ResourceSession<R>,
    ) -> Result<(), TransportError> {
        self.finish_in_place(session)
    }

    pub(crate) fn finish_in_place<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
    ) -> Result<(), TransportError> {
        self.check(session)?;
        if !self.phase.is_complete() {
            return Err(TransportError::WrongProtocol);
        }
        self.client.channel.streams.finish()
    }

    pub(crate) fn check<R: Repository>(
        &self,
        session: &ResourceSession<R>,
    ) -> Result<(), TransportError> {
        let owner = &self.client.channel.owner;
        match &self.state {
            State::Head(Some(discovery)) => {
                session.check_domain_control_discovery(
                    discovery,
                    owner.session(),
                    owner.observation(),
                )?;
            }
            State::Head(None) => return Err(TransportError::Finished),
            State::Round(round) => {
                session.check_replica_domain_control_round(
                    round,
                    owner.session(),
                    owner.observation(),
                )?;
            }
        }
        Ok(())
    }
}
