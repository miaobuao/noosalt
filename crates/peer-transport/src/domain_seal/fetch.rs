use peer_workflows::{
    ReplicaDomainSealRound, ReplicaDomainSealRoundInput, ReplicaDomainSealStep, ResourceSession,
};
use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaDomainSealRequest;
use protocol_types::{AccessDomainId, DomainControlId, FactId};
use replica_kernel::replication::ReplicaDomainSealResponse;
use replica_kernel::repository::Repository;

use super::DomainSealClient;
use crate::TransportError;
use crate::control_fetch::FetchPhase;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum DomainSealFetchProgress {
    NeedsNetwork(ReplicaDomainSealRequest),
    ReceivedIndex(DomainControlId),
    StagedFact(FactId),
    RetainedFact(FactId),
    Settled(DomainControlId),
    Unavailable(ReplicaDomainSealRequest),
    Complete,
}

/// One causal settlement round; network waits own no session or repository borrow.
///
/// ```compile_fail
/// use peer_transport::DomainSealFetch;
/// fn copy<'a>(fetch: &DomainSealFetch<'a>) -> DomainSealFetch<'a> { fetch.clone() }
/// ```
#[must_use = "finish or drop this domain-seal fetch"]
pub struct DomainSealFetch<'c> {
    client: DomainSealClient<'c>,
    round: ReplicaDomainSealRound,
    phase: FetchPhase<ReplicaDomainSealRequest, ReplicaDomainSealResponse>,
}

impl<'c> DomainSealClient<'c> {
    pub fn begin<R: Repository>(
        self,
        session: &ResourceSession<R>,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<DomainSealFetch<'c>, TransportError> {
        if self.domain != domain {
            return Err(replica_kernel::RuleError::WrongScope.into());
        }
        let owner = &self.channel.owner;
        let round = session.begin_replica_domain_seal_round(
            owner.session(),
            owner.observation(),
            domain,
            control,
        )?;
        self.begin_round(session, round)
    }

    pub(crate) fn begin_round<R: Repository>(
        self,
        session: &ResourceSession<R>,
        round: ReplicaDomainSealRound,
    ) -> Result<DomainSealFetch<'c>, TransportError> {
        self.check_round(session, &round)?;
        Ok(self.with_round(round))
    }

    pub(crate) fn check_round<R: Repository>(
        &self,
        session: &ResourceSession<R>,
        round: &ReplicaDomainSealRound,
    ) -> Result<(), TransportError> {
        if self.domain != round.domain() {
            return Err(replica_kernel::RuleError::WrongScope.into());
        }
        let owner = &self.channel.owner;
        session.check_replica_domain_seal_round(round, owner.session(), owner.observation())?;
        Ok(())
    }

    pub(crate) fn with_round(self, round: ReplicaDomainSealRound) -> DomainSealFetch<'c> {
        DomainSealFetch {
            client: self,
            round,
            phase: FetchPhase::Local,
        }
    }
}

impl<'c> DomainSealFetch<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.round.domain()
    }

    pub fn control(&self) -> DomainControlId {
        self.round.control()
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSealFetchProgress, TransportError> {
        self.check(session)?;
        let owner = &self.client.channel.owner;
        if let FetchPhase::Response { request, response } = &self.phase {
            let request = *request;
            let input = session.supply_replica_domain_seal(
                &mut self.round,
                owner.session(),
                owner.observation(),
                request,
                response.clone(),
            )?;
            let progress = match (input, request) {
                (
                    ReplicaDomainSealRoundInput::AcceptedIndex,
                    ReplicaDomainSealRequest::Index(id),
                ) => DomainSealFetchProgress::ReceivedIndex(id),
                (
                    ReplicaDomainSealRoundInput::StagedFact,
                    ReplicaDomainSealRequest::Fact { fact, .. },
                ) => DomainSealFetchProgress::StagedFact(fact),
                (
                    ReplicaDomainSealRoundInput::RetainedFact,
                    ReplicaDomainSealRequest::Fact { fact, .. },
                ) => DomainSealFetchProgress::RetainedFact(fact),
                (ReplicaDomainSealRoundInput::Unavailable, _) => {
                    DomainSealFetchProgress::Unavailable(request)
                }
                _ => return Err(TransportError::UnexpectedReply),
            };
            self.phase = if matches!(input, ReplicaDomainSealRoundInput::Unavailable) {
                FetchPhase::Unavailable
            } else {
                FetchPhase::Local
            };
            return Ok(progress);
        }
        if self.phase.is_complete() {
            return Ok(DomainSealFetchProgress::Complete);
        }
        if !matches!(self.phase, FetchPhase::Unavailable) {
            self.phase = FetchPhase::Local;
        }
        let step = session.advance_replica_domain_seal_batched(
            &mut self.round,
            owner.session(),
            owner.observation(),
            entropy,
        )?;
        match step {
            ReplicaDomainSealStep::FetchIndex(control) => {
                Ok(self.network_step(ReplicaDomainSealRequest::Index(control)))
            }
            ReplicaDomainSealStep::FetchFact { control, fact } => {
                Ok(self.network_step(ReplicaDomainSealRequest::Fact { control, fact }))
            }
            ReplicaDomainSealStep::RetainedFact(fact) => {
                self.phase = FetchPhase::Local;
                Ok(DomainSealFetchProgress::RetainedFact(fact))
            }
            ReplicaDomainSealStep::Settled(control) => {
                self.phase = FetchPhase::Local;
                Ok(DomainSealFetchProgress::Settled(control))
            }
            ReplicaDomainSealStep::Complete => {
                self.phase = FetchPhase::Complete;
                Ok(DomainSealFetchProgress::Complete)
            }
        }
    }

    fn network_step(&mut self, request: ReplicaDomainSealRequest) -> DomainSealFetchProgress {
        if matches!(self.phase, FetchPhase::Unavailable) {
            DomainSealFetchProgress::Unavailable(request)
        } else {
            self.phase = FetchPhase::Network(request);
            DomainSealFetchProgress::NeedsNetwork(request)
        }
    }

    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        self.phase.retry_unavailable()
    }

    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let request = self.phase.take_network()?;
        let invalidated = self.round.invalidated();
        let (client, response) = self.client.exchange_while(request, invalidated).await?;
        Ok(Self {
            client,
            round: self.round,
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
        session.check_replica_domain_seal_round(
            &self.round,
            owner.session(),
            owner.observation(),
        )?;
        Ok(())
    }
}
