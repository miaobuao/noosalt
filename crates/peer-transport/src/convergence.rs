use std::collections::VecDeque;

use peer_workflows::{
    DomainControlDiscovery, DomainMaterialReconciliation, ReplicaDomainSealRound,
    ReplicaDomainSealStep, ResourceSession,
};
use protocol_crypto::EntropySource;
use protocol_types::replication::ReplicaKeyShardRequest;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, ObjectId, UserControlId, UserId,
};
use replica_kernel::replication::ReplicaKeyShardResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, RuleError};

use crate::control_fetch::FetchPhase;
use crate::{
    DeviceConnection, DomainControlClient, DomainControlFetch, DomainControlFetchProgress,
    DomainControlOpening, DomainSealClient, DomainSealFetch, DomainSealFetchProgress,
    DomainSealOpening, DomainUserControlClient, DomainUserControlFetch,
    DomainUserControlFetchProgress, DomainUserControlOpening, KeyShardClient,
    KeyShardFetchProgress, KeyShardOpening, TransportError,
};

/// Observable local work or a network step for one domain convergence.
/// Opening variants, `NeedUserControl`, and nested `NeedsNetwork` variants
/// require `exchange`; all other nonterminal variants require `advance`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum DomainConvergenceProgress {
    OpeningDomainControl,
    DomainControl(DomainControlFetchProgress),
    OpeningUserControl {
        user: UserId,
        control: UserControlId,
    },
    UserControl {
        user: UserId,
        control: UserControlId,
        progress: DomainUserControlFetchProgress,
    },
    OpeningKeyShards,
    KeyShard(KeyShardFetchProgress),
    FirstMaterialPass(DomainMaterialReconciliation),
    OpeningSeal(DomainControlId),
    Seal(DomainSealFetchProgress),
    SealDeferred(DomainControlId),
    SecondMaterialPass(DomainMaterialReconciliation),
    Complete,
}

enum State<'c> {
    ControlOpening {
        opening: DomainControlOpening<'c>,
        discovery: Box<DomainControlDiscovery>,
    },
    ControlStart {
        client: DomainControlClient<'c>,
        discovery: Box<DomainControlDiscovery>,
    },
    Control(Box<DomainControlFetch<'c>>),
    UserOpening {
        parent: Box<DomainControlFetch<'c>>,
        opening: DomainUserControlOpening<'c>,
        user: UserId,
        control: UserControlId,
    },
    UserStart {
        parent: Box<DomainControlFetch<'c>>,
        client: DomainUserControlClient<'c>,
        user: UserId,
        control: UserControlId,
    },
    User {
        parent: Box<DomainControlFetch<'c>>,
        fetch: Box<DomainUserControlFetch<'c>>,
        user: UserId,
        control: UserControlId,
    },
    SelectKeyShards,
    KeyShardOpening {
        opening: KeyShardOpening<'c>,
        pending: VecDeque<ObjectId>,
        user: UserId,
    },
    KeyShardStart {
        client: KeyShardClient<'c>,
        pending: VecDeque<ObjectId>,
        user: UserId,
    },
    KeyShardExchange {
        client: KeyShardClient<'c>,
        pending: VecDeque<ObjectId>,
        user: UserId,
        phase: FetchPhase<ReplicaKeyShardRequest, ReplicaKeyShardResponse>,
    },
    FirstMaterialPass,
    SelectSeal,
    SealOpening {
        opening: DomainSealOpening<'c>,
        round: Box<ReplicaDomainSealRound>,
    },
    SealStart {
        client: DomainSealClient<'c>,
        round: Box<ReplicaDomainSealRound>,
    },
    Seal(Box<DomainSealFetch<'c>>),
    SecondMaterialPass,
    Complete,
}

/// A composable driver; only `advance` borrows the session, synchronously.
/// Network operations consume the driver and observe the active qualification.
///
/// ```compile_fail
/// use peer_transport::DomainConvergence;
/// fn copy<'a>(work: &DomainConvergence<'a>) -> DomainConvergence<'a> { work.clone() }
/// ```
#[must_use = "advance, exchange, or drop this convergence"]
pub struct DomainConvergence<'c> {
    connection: &'c DeviceConnection,
    domain: AccessDomainId,
    maximum_response: usize,
    state: Option<State<'c>>,
}

impl DeviceConnection {
    pub fn begin_domain_convergence<'c, R: Repository>(
        &'c self,
        session: &ResourceSession<R>,
        domain: AccessDomainId,
        expected_genesis: Option<DomainControlId>,
        maximum_response_bytes: usize,
    ) -> Result<DomainConvergence<'c>, TransportError> {
        let discovery = session.begin_domain_control_discovery(
            self.session(),
            self.observation(),
            domain,
            expected_genesis,
        )?;
        let opening =
            self.begin_domain_control(session.kernel()?, domain, maximum_response_bytes)?;
        Ok(DomainConvergence {
            connection: self,
            domain,
            maximum_response: maximum_response_bytes,
            state: Some(State::ControlOpening {
                opening,
                discovery: Box::new(discovery),
            }),
        })
    }
}

impl<'c> DomainConvergence<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn advance<R: Repository>(
        &mut self,
        session: &mut ResourceSession<R>,
        caller: &Caller,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainConvergenceProgress, TransportError> {
        let kernel = session.kernel()?;
        kernel.check_device_session(self.connection.session(), self.connection.observation())?;
        if kernel.caller_subject(caller)? != self.connection.session().local_subject() {
            return Err(RuleError::WrongSubject.into());
        }

        loop {
            match self.state.as_mut().ok_or(TransportError::Finished)? {
                State::ControlOpening { discovery, .. } => {
                    session.check_domain_control_discovery(
                        discovery,
                        self.connection.session(),
                        self.connection.observation(),
                    )?;
                    return Ok(DomainConvergenceProgress::OpeningDomainControl);
                }
                State::ControlStart { client, discovery } => {
                    client.check_discovery(session, discovery)?;
                    let Some(State::ControlStart { client, discovery }) = self.state.take() else {
                        unreachable!()
                    };
                    self.state = Some(State::Control(Box::new(client.with_discovery(*discovery))));
                }
                State::Control(fetch) => {
                    let progress = fetch.advance(session, entropy)?;
                    match progress {
                        DomainControlFetchProgress::NeedUserControl { user, control } => {
                            let opening = fetch.begin_participant_user_control(
                                session,
                                user,
                                self.maximum_response,
                            )?;
                            let Some(State::Control(parent)) = self.state.take() else {
                                unreachable!()
                            };
                            self.state = Some(State::UserOpening {
                                parent,
                                opening,
                                user,
                                control,
                            });
                        }
                        DomainControlFetchProgress::Complete => {
                            fetch.finish_in_place(session)?;
                            self.state = Some(State::SelectKeyShards);
                        }
                        _ => {}
                    }
                    return Ok(DomainConvergenceProgress::DomainControl(progress));
                }
                State::UserOpening {
                    parent,
                    user,
                    control,
                    ..
                } => {
                    parent.check(session)?;
                    return Ok(DomainConvergenceProgress::OpeningUserControl {
                        user: *user,
                        control: *control,
                    });
                }
                State::UserStart {
                    parent,
                    client,
                    control,
                    ..
                } => {
                    parent.check(session)?;
                    let round =
                        client.prepare_fetch(session, &CanonicalSet::new(vec![*control]))?;
                    parent.check(session)?;
                    let Some(State::UserStart {
                        parent,
                        client,
                        user,
                        control,
                    }) = self.state.take()
                    else {
                        unreachable!()
                    };
                    self.state = Some(State::User {
                        parent,
                        fetch: Box::new(client.with_round(round)),
                        user,
                        control,
                    });
                }
                State::User {
                    parent,
                    fetch,
                    user,
                    control,
                } => {
                    parent.check(session)?;
                    let progress = fetch.advance(session, entropy)?;
                    let user = *user;
                    let control = *control;
                    if progress == DomainUserControlFetchProgress::Complete {
                        parent.check(session)?;
                        fetch.finish_in_place(session)?;
                        let Some(State::User { parent, .. }) = self.state.take() else {
                            unreachable!()
                        };
                        self.state = Some(State::Control(parent));
                    }
                    return Ok(DomainConvergenceProgress::UserControl {
                        user,
                        control,
                        progress,
                    });
                }
                State::SelectKeyShards => {
                    let missing = session
                        .kernel()?
                        .missing_key_shard_distributions(caller, self.domain)?;
                    if missing.is_empty() {
                        self.state = Some(State::FirstMaterialPass);
                    } else {
                        let pending: VecDeque<ObjectId> =
                            missing.into_iter().map(|(_, dist)| dist).collect();
                        let opening = self.connection.begin_key_shard(
                            session.kernel()?,
                            self.domain,
                            self.maximum_response,
                        )?;
                        self.state = Some(State::KeyShardOpening {
                            opening,
                            pending,
                            user: caller.subject().user,
                        });
                        return Ok(DomainConvergenceProgress::OpeningKeyShards);
                    }
                }
                State::KeyShardOpening { .. } => {
                    return Ok(DomainConvergenceProgress::OpeningKeyShards);
                }
                State::KeyShardStart { .. } => {
                    let Some(State::KeyShardStart {
                        client,
                        pending,
                        user,
                    }) = self.state.take()
                    else {
                        unreachable!()
                    };
                    self.state = Some(State::KeyShardExchange {
                        client,
                        pending,
                        user,
                        phase: FetchPhase::Local,
                    });
                }
                State::KeyShardExchange {
                    pending,
                    user,
                    phase,
                    ..
                } => {
                    if let FetchPhase::Response { request, response } = phase {
                        let request = *request;
                        match response {
                            ReplicaKeyShardResponse::Proof(proof) => {
                                let shard_index = proof.shard.shard_index;
                                session.install_key_shard_proof(
                                    caller,
                                    self.domain,
                                    request.distribution,
                                    proof,
                                    entropy,
                                )?;
                                pending.pop_front();
                                *phase = FetchPhase::Local;
                                return Ok(DomainConvergenceProgress::KeyShard(
                                    KeyShardFetchProgress::Installed {
                                        distribution: request.distribution,
                                        shard_index,
                                    },
                                ));
                            }
                            ReplicaKeyShardResponse::Unavailable => {
                                *phase = FetchPhase::Unavailable;
                                return Ok(DomainConvergenceProgress::KeyShard(
                                    KeyShardFetchProgress::Unavailable(request),
                                ));
                            }
                        }
                    }
                    if let Some(&distribution) = pending.front() {
                        let req = ReplicaKeyShardRequest {
                            distribution,
                            user: *user,
                        };
                        if matches!(phase, FetchPhase::Unavailable) {
                            return Ok(DomainConvergenceProgress::KeyShard(
                                KeyShardFetchProgress::Unavailable(req),
                            ));
                        }
                        *phase = FetchPhase::Network(req);
                        return Ok(DomainConvergenceProgress::KeyShard(
                            KeyShardFetchProgress::NeedsNetwork(req),
                        ));
                    }
                    let Some(State::KeyShardExchange { client, .. }) = self.state.take() else {
                        unreachable!()
                    };
                    client.finish()?;
                    self.state = Some(State::FirstMaterialPass);
                    return Ok(DomainConvergenceProgress::KeyShard(
                        KeyShardFetchProgress::Complete,
                    ));
                }
                State::FirstMaterialPass => {
                    let result = session.reconcile_replica_domain_materials(
                        caller,
                        self.connection.session(),
                        self.connection.observation(),
                        self.domain,
                        entropy,
                    )?;
                    self.state = Some(State::SelectSeal);
                    return Ok(DomainConvergenceProgress::FirstMaterialPass(result));
                }
                State::SelectSeal => {
                    let authority = session.kernel()?.authority(self.domain)?;
                    let head = authority.qualified_control()?;
                    let plan = authority.seal_boundary_plan(head)?;
                    if let Some(&control) = plan.controls().first() {
                        let empty = authority.is_seal_empty(control)?;
                        if !empty
                            && !authority.can_settle_control_seal(caller.subject().user, control)?
                        {
                            self.state = Some(State::SecondMaterialPass);
                            return Ok(DomainConvergenceProgress::SealDeferred(control));
                        }
                        let mut round = session.begin_replica_domain_seal_round(
                            self.connection.session(),
                            self.connection.observation(),
                            self.domain,
                            control,
                        )?;
                        if empty {
                            let step = session.advance_replica_domain_seal(
                                &mut round,
                                self.connection.session(),
                                self.connection.observation(),
                                entropy,
                            )?;
                            let progress = match step {
                                ReplicaDomainSealStep::Settled(id) => {
                                    DomainSealFetchProgress::Settled(id)
                                }
                                ReplicaDomainSealStep::Complete => {
                                    DomainSealFetchProgress::Complete
                                }
                                _ => return Err(TransportError::WrongProtocol),
                            };
                            return Ok(DomainConvergenceProgress::Seal(progress));
                        }
                        let opening = self.connection.begin_domain_seal(
                            session.kernel()?,
                            self.domain,
                            self.maximum_response,
                        )?;
                        self.state = Some(State::SealOpening {
                            opening,
                            round: Box::new(round),
                        });
                        return Ok(DomainConvergenceProgress::OpeningSeal(control));
                    }
                    self.state = Some(State::SecondMaterialPass);
                }
                State::SealOpening { round, .. } => {
                    session.check_replica_domain_seal_round(
                        round,
                        self.connection.session(),
                        self.connection.observation(),
                    )?;
                    return Ok(DomainConvergenceProgress::OpeningSeal(round.control()));
                }
                State::SealStart { client, round } => {
                    client.check_round(session, round)?;
                    let Some(State::SealStart { client, round }) = self.state.take() else {
                        unreachable!()
                    };
                    self.state = Some(State::Seal(Box::new(client.with_round(*round))));
                }
                State::Seal(fetch) => {
                    let progress = fetch.advance(session, entropy)?;
                    if progress == DomainSealFetchProgress::Complete {
                        fetch.finish_in_place(session)?;
                        self.state = Some(State::SelectSeal);
                    }
                    return Ok(DomainConvergenceProgress::Seal(progress));
                }
                State::SecondMaterialPass => {
                    let result = session.reconcile_replica_domain_materials(
                        caller,
                        self.connection.session(),
                        self.connection.observation(),
                        self.domain,
                        entropy,
                    )?;
                    self.state = Some(State::Complete);
                    return Ok(DomainConvergenceProgress::SecondMaterialPass(result));
                }
                State::Complete => return Ok(DomainConvergenceProgress::Complete),
            }
        }
    }

    /// Retry only the sub-fetch currently latched on an unavailable response.
    pub fn retry_unavailable(&mut self) -> Result<(), TransportError> {
        match self.state.as_mut().ok_or(TransportError::Finished)? {
            State::Control(fetch) => fetch.retry_unavailable(),
            State::User { fetch, .. } => fetch.retry_unavailable(),
            State::KeyShardExchange { phase, .. } => phase.retry_unavailable(),
            State::Seal(fetch) => fetch.retry_unavailable(),
            _ => Err(TransportError::WrongProtocol),
        }
    }

    /// Explicitly defer remaining whole-domain seal completion and advance to
    /// the post-seal material pass (for sparse per-resource proof verification
    /// after admission).
    pub fn defer_seal(&mut self) -> Result<DomainControlId, TransportError> {
        let control = match self.state.as_ref().ok_or(TransportError::Finished)? {
            State::SealOpening { round, .. } | State::SealStart { round, .. } => round.control(),
            State::Seal(fetch) => fetch.control(),
            _ => return Err(TransportError::WrongProtocol),
        };
        self.state = Some(State::SecondMaterialPass);
        Ok(control)
    }

    /// Open or exchange the next stream without borrowing the session.
    pub async fn exchange(mut self) -> Result<Self, TransportError> {
        let state = self.state.take().ok_or(TransportError::Finished)?;
        self.state = Some(match state {
            State::ControlOpening { opening, discovery } => {
                let client = self
                    .connection
                    .while_current(discovery.invalidated(), opening.open())
                    .await?;
                State::ControlStart { client, discovery }
            }
            State::Control(fetch) => State::Control(Box::new(fetch.exchange().await?)),
            State::UserOpening {
                parent,
                opening,
                user,
                control,
            } => {
                let client = self
                    .connection
                    .while_current(parent.invalidated()?, opening.open())
                    .await?;
                State::UserStart {
                    parent,
                    client,
                    user,
                    control,
                }
            }
            State::User {
                parent,
                fetch,
                user,
                control,
            } => {
                let invalidated = parent.invalidated()?;
                let fetch = self
                    .connection
                    .while_current(invalidated, fetch.exchange())
                    .await?;
                State::User {
                    parent,
                    fetch: Box::new(fetch),
                    user,
                    control,
                }
            }
            State::KeyShardOpening {
                opening,
                pending,
                user,
            } => {
                let client = self
                    .connection
                    .while_current(self.connection.session().invalidated(), opening.open())
                    .await?;
                State::KeyShardStart {
                    client,
                    pending,
                    user,
                }
            }
            State::KeyShardExchange {
                client,
                pending,
                user,
                mut phase,
            } => {
                let request = phase.take_network()?;
                let (client, response) = client.exchange(request).await?;
                State::KeyShardExchange {
                    client,
                    pending,
                    user,
                    phase: FetchPhase::Response { request, response },
                }
            }
            State::SealOpening { opening, round } => {
                let client = self
                    .connection
                    .while_current(round.invalidated(), opening.open())
                    .await?;
                State::SealStart { client, round }
            }
            State::Seal(fetch) => State::Seal(Box::new(fetch.exchange().await?)),
            _ => return Err(TransportError::WrongProtocol),
        });
        Ok(self)
    }
}
