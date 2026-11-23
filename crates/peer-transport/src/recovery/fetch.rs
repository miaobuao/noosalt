use peer_workflows::{RecoveryUserControlDiscovery, ReplicaUserControlRound, ResourceSession};
use protocol_crypto::{EntropySource, VerifiedRecoveryMaterial};
use protocol_types::replication::RecoveryUserControlRequest;
use protocol_types::{CanonicalSet, UserControlId};
use replica_kernel::RuleError;
use replica_kernel::replication::RecoveryUserControlResponse;
use replica_kernel::repository::Repository;

use super::user_control::RecoveryControlClient;
use crate::TransportError;
use crate::control_fetch::{FetchPhase, map_supply_progress, step_local};

enum Work {
    DiscoverHeads(Option<Box<RecoveryUserControlDiscovery>>),
    Round(Box<ReplicaUserControlRound>),
}

/// Progress of a root-qualified own-user reconciliation or anchor bootstrap.
/// Reaching Complete establishes committed user-control records only; it creates
/// no DeviceSession, Caller, domain membership or backup decryption keys.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum RecoveryControlFetchProgress {
    NeedsNetwork(RecoveryUserControlRequest),
    DiscoveredHeads(CanonicalSet<UserControlId>),
    Staged(UserControlId),
    Retained(UserControlId),
    /// Peer returned Unavailable for this requested control. Repeated advance
    /// does not re-send over the wire until an explicit retry_unavailable.
    Unavailable(UserControlId),
    Complete,
}

/// Network driver over a root-qualified RecoveryControlClient stream.
/// Borrows VerifiedRecoveryMaterial only synchronously at initialization; never
/// holds material or ResourceSession borrows across `.await`.
///
/// ```compile_fail
/// use peer_transport::RecoveryControlFetch;
/// fn copy<'a>(f: &RecoveryControlFetch<'a>) -> RecoveryControlFetch<'a> { f.clone() }
/// ```
#[must_use = "finish or drop the recovery fetch before replacing its stream"]
pub struct RecoveryControlFetch<'c> {
    client: RecoveryControlClient<'c>,
    work: Option<Work>,
    phase: FetchPhase<RecoveryUserControlRequest, RecoveryUserControlResponse>,
}

impl<'c> RecoveryControlClient<'c> {
    /// Validate local root material synchronously, discover the peer's non-empty
    /// heads (including forks), and fetch/bootstrap the causal cone.
    pub fn begin_reconcile<R: Repository>(
        self,
        session: &ResourceSession<R>,
        material: &VerifiedRecoveryMaterial,
    ) -> Result<RecoveryControlFetch<'c>, TransportError> {
        self.connection.ensure_open()?;
        if material.binding().user != self.connection.user() {
            return Err(RuleError::WrongSubject.into());
        }
        let discovery = session
            .begin_recovery_user_control_discovery(material, self.connection.observation())?;
        Ok(RecoveryControlFetch {
            client: self,
            work: Some(Work::DiscoverHeads(Some(Box::new(discovery)))),
            phase: FetchPhase::Local,
        })
    }

    /// Reconcile or bootstrap from explicit untrusted user-control hints.
    pub fn begin_fetch<R: Repository>(
        self,
        session: &ResourceSession<R>,
        material: &VerifiedRecoveryMaterial,
        seeds: &CanonicalSet<UserControlId>,
    ) -> Result<RecoveryControlFetch<'c>, TransportError> {
        self.connection.ensure_open()?;
        if material.binding().user != self.connection.user() {
            return Err(RuleError::WrongSubject.into());
        }
        let round = session.begin_recovery_user_control_round(
            material,
            self.connection.observation(),
            seeds,
        )?;
        Ok(RecoveryControlFetch {
            client: self,
            work: Some(Work::Round(Box::new(round))),
            phase: FetchPhase::Local,
        })
    }
}

impl<'c> RecoveryControlFetch<'c> {
    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryControlFetchProgress, TransportError> {
        self.check(session)?;
        let connection = self.client.connection.observation();
        if let FetchPhase::Response { request, response } = &self.phase {
            match (
                self.work.as_mut().ok_or(TransportError::Finished)?,
                request,
                response,
            ) {
                (
                    Work::DiscoverHeads(slot),
                    RecoveryUserControlRequest::Heads,
                    RecoveryUserControlResponse::Heads(heads),
                ) => {
                    let heads = heads.clone();
                    let discovery = *slot.take().ok_or(TransportError::Finished)?;
                    let round =
                        session.start_recovery_user_control_round(discovery, connection, &heads)?;
                    self.work = Some(Work::Round(Box::new(round)));
                    self.phase = FetchPhase::Local;
                    return Ok(RecoveryControlFetchProgress::DiscoveredHeads(heads));
                }
                (Work::DiscoverHeads(_), RecoveryUserControlRequest::Heads, _) => {
                    return Err(TransportError::UnexpectedReply);
                }
                (Work::Round(round), RecoveryUserControlRequest::Original(id), response) => {
                    let input = session.supply_recovery_user_control(
                        round,
                        connection,
                        *id,
                        response.clone(),
                    )?;
                    let (unavailable, progress) = map_supply_progress(
                        input,
                        *id,
                        RecoveryControlFetchProgress::Staged,
                        RecoveryControlFetchProgress::Retained,
                        RecoveryControlFetchProgress::Unavailable,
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
            return Ok(RecoveryControlFetchProgress::Complete);
        }
        if !matches!(self.phase, FetchPhase::Unavailable) {
            self.phase = FetchPhase::Local;
        }
        match self.work.as_mut().ok_or(TransportError::Finished)? {
            Work::DiscoverHeads(_) => {
                let request = RecoveryUserControlRequest::Heads;
                self.phase = FetchPhase::Network(request);
                Ok(RecoveryControlFetchProgress::NeedsNetwork(request))
            }
            Work::Round(round) => {
                let step = session.advance_recovery_user_control(round, connection, entropy)?;
                Ok(step_local(
                    &mut self.phase,
                    step,
                    RecoveryUserControlRequest::Original,
                    RecoveryControlFetchProgress::NeedsNetwork,
                    RecoveryControlFetchProgress::Retained,
                    RecoveryControlFetchProgress::Unavailable,
                    RecoveryControlFetchProgress::Complete,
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

    pub fn finish<R: Repository>(self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        self.check(session)?;
        if !self.phase.is_complete() {
            return Err(TransportError::WrongProtocol);
        }
        self.client.finish()
    }

    fn check<R: Repository>(&self, session: &ResourceSession<R>) -> Result<(), TransportError> {
        let connection = self.client.connection.observation();
        self.client.connection.ensure_open()?;
        match self.work.as_ref().ok_or(TransportError::Finished)? {
            Work::DiscoverHeads(Some(discovery)) => {
                session.check_recovery_user_control_discovery(discovery, connection)?;
            }
            Work::DiscoverHeads(None) => return Err(TransportError::Finished),
            Work::Round(round) => {
                session.check_recovery_user_control_round(round, connection)?;
            }
        }
        Ok(())
    }
}
