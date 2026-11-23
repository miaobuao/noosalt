use peer_workflows::{DomainUserControlDiscovery, ReplicaUserControlRound, ResourceSession};
use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaDomainUserControlRequest;
use protocol_types::{CanonicalSet, UserControlId};
use replica_kernel::replication::ReplicaDomainUserControlResponse;
use replica_kernel::repository::Repository;

use super::DomainUserControlClient;
use crate::TransportError;
use crate::control_fetch::{FetchPhase, map_supply_progress, step_local};

enum Work {
    DiscoverHeads(Option<Box<DomainUserControlDiscovery>>),
    Round(Box<ReplicaUserControlRound>),
}

/// Progress of a domain-participant user-control reconciliation or foreign
/// identity bootstrap. Reaching Complete establishes committed participant
/// user-control records only; it creates no local keys or domain admission.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum DomainUserControlFetchProgress {
    NeedsNetwork(ReplicaDomainUserControlRequest),
    DiscoveredHeads(CanonicalSet<UserControlId>),
    /// Peer returned Unavailable for Heads. Repeated advance returns
    /// HeadsUnavailable without resending until an explicit retry_unavailable.
    HeadsUnavailable,
    Staged(UserControlId),
    Retained(UserControlId),
    /// Peer returned Unavailable for this requested control. Repeated advance
    /// does not re-send over the wire until an explicit retry_unavailable.
    Unavailable(UserControlId),
    Complete,
}

/// Network driver over a DomainUserControlClient stream.
/// Consumes `self` across `.await` so no ResourceSession borrow crosses IO.
///
/// ```compile_fail
/// use peer_transport::DomainUserControlFetch;
/// fn copy<'a>(f: &DomainUserControlFetch<'a>) -> DomainUserControlFetch<'a> { f.clone() }
/// ```
#[must_use = "finish or drop the domain-participant fetch before replacing its stream"]
pub struct DomainUserControlFetch<'c> {
    client: DomainUserControlClient<'c>,
    work: Option<Work>,
    phase: FetchPhase<ReplicaDomainUserControlRequest, ReplicaDomainUserControlResponse>,
}

impl<'c> DomainUserControlClient<'c> {
    /// Validate local session/profile qualification synchronously, discover the
    /// participant's user-control heads (including forks), and reconcile or
    /// bootstrap the causal cone.
    pub fn begin_reconcile<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainUserControlFetch<'c>, TransportError> {
        let owner = &self.channel.owner;
        let discovery = session.begin_domain_user_control_discovery(
            owner.session(),
            owner.observation(),
            self.domain,
            self.user,
        )?;
        Ok(DomainUserControlFetch {
            client: self,
            work: Some(Work::DiscoverHeads(Some(Box::new(discovery)))),
            phase: FetchPhase::Local,
        })
    }

    /// Reconcile or bootstrap a domain participant from explicit user-control
    /// hints without requesting `Heads`.
    pub fn begin_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<DomainUserControlFetch<'c>, TransportError> {
        let round = self.prepare_fetch(session, seeds)?;
        Ok(self.with_round(round))
    }

    pub(crate) fn prepare_fetch<R: Repository>(
        &self,
        session: &ResourceSession<R>,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<ReplicaUserControlRound, TransportError> {
        let owner = &self.channel.owner;
        let round = session.begin_domain_user_control_round(
            owner.session(),
            owner.observation(),
            self.domain,
            self.user,
            seeds,
        )?;
        Ok(round)
    }

    pub(crate) fn with_round(self, round: ReplicaUserControlRound) -> DomainUserControlFetch<'c> {
        DomainUserControlFetch {
            client: self,
            work: Some(Work::Round(Box::new(round))),
            phase: FetchPhase::Local,
        }
    }
}

impl<'c> DomainUserControlFetch<'c> {
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainUserControlFetchProgress, TransportError> {
        self.check(session)?;
        let owner = &self.client.channel.owner;
        let device = owner.session();
        let connection = owner.observation();
        let domain = self.client.domain;
        if let FetchPhase::Response { request, response } = &self.phase {
            match (
                self.work.as_mut().ok_or(TransportError::Finished)?,
                request,
                response,
            ) {
                (
                    Work::DiscoverHeads(slot),
                    ReplicaDomainUserControlRequest::Heads,
                    ReplicaDomainUserControlResponse::Heads(heads),
                ) => {
                    let heads = heads.clone();
                    let discovery = *slot.take().ok_or(TransportError::Finished)?;
                    let round = match session.try_start_domain_user_control_round(
                        discovery, device, connection, domain, &heads,
                    ) {
                        Ok(round) => round,
                        Err(failure) => {
                            let (error, discovery) = *failure;
                            *slot = Some(Box::new(discovery));
                            return Err(error.into());
                        }
                    };
                    self.work = Some(Work::Round(Box::new(round)));
                    self.phase = FetchPhase::Local;
                    return Ok(DomainUserControlFetchProgress::DiscoveredHeads(heads));
                }
                (
                    Work::DiscoverHeads(_),
                    ReplicaDomainUserControlRequest::Heads,
                    ReplicaDomainUserControlResponse::Unavailable,
                ) => {
                    self.phase = FetchPhase::Unavailable;
                    return Ok(DomainUserControlFetchProgress::HeadsUnavailable);
                }
                (Work::DiscoverHeads(_), ReplicaDomainUserControlRequest::Heads, _) => {
                    return Err(TransportError::UnexpectedReply);
                }
                (Work::Round(round), ReplicaDomainUserControlRequest::Original(id), response) => {
                    let input = session.supply_domain_user_control(
                        round,
                        device,
                        connection,
                        domain,
                        *id,
                        response.clone(),
                    )?;
                    let (unavailable, progress) = map_supply_progress(
                        input,
                        *id,
                        DomainUserControlFetchProgress::Staged,
                        DomainUserControlFetchProgress::Retained,
                        DomainUserControlFetchProgress::Unavailable,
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
            return Ok(DomainUserControlFetchProgress::Complete);
        }
        if !matches!(self.phase, FetchPhase::Unavailable) {
            self.phase = FetchPhase::Local;
        }
        match self.work.as_mut().ok_or(TransportError::Finished)? {
            Work::DiscoverHeads(_) => {
                if matches!(self.phase, FetchPhase::Unavailable) {
                    return Ok(DomainUserControlFetchProgress::HeadsUnavailable);
                }
                let request = ReplicaDomainUserControlRequest::Heads;
                self.phase = FetchPhase::Network(request);
                Ok(DomainUserControlFetchProgress::NeedsNetwork(request))
            }
            Work::Round(round) => {
                let step = session
                    .advance_domain_user_control(round, device, connection, domain, entropy)?;
                Ok(step_local(
                    &mut self.phase,
                    step,
                    ReplicaDomainUserControlRequest::Original,
                    DomainUserControlFetchProgress::NeedsNetwork,
                    DomainUserControlFetchProgress::Retained,
                    DomainUserControlFetchProgress::Unavailable,
                    DomainUserControlFetchProgress::Complete,
                ))
            }
        }
    }

    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        self.phase.retry_unavailable()
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let request = self.phase.take_network()?;
        let (client, response) = match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::DiscoverHeads(Some(discovery)) => {
                let invalidated = discovery.invalidated();
                self.client.exchange_while(request, invalidated).await?
            }
            Work::DiscoverHeads(None) => return Err(TransportError::Finished),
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

    fn check<R: Repository>(&self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        let owner = &self.client.channel.owner;
        match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::DiscoverHeads(Some(discovery)) => {
                session.check_domain_user_control_discovery(
                    discovery,
                    owner.session(),
                    owner.observation(),
                    self.client.domain,
                )?;
            }
            Work::DiscoverHeads(None) => return Err(TransportError::Finished),
            Work::Round(round) => {
                session.check_domain_user_control_round(
                    round,
                    owner.session(),
                    owner.observation(),
                    self.client.domain,
                )?;
            }
        }
        Ok(())
    }
}
