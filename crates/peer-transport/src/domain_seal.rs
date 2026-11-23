use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::ResourceSession;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaDomainSealRequest, ReplicaStreamScope};
use protocol_types::{AccessDomainId, DomainControlId, FactId};
use replica_kernel::replication::ReplicaDomainSealResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaDomainControlView, ReplicaInvalidated};

use crate::framing::FrameWrite;
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{DomainSealFetch, DomainSealFetchProgress};

#[must_use]
pub struct DomainSealOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    maximum_response: usize,
}

/// One single-flight stream for untrusted seal indices and signed originals.
pub struct DomainSealClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    maximum_response: usize,
}

#[must_use]
pub struct DomainSealIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

pub struct DomainSealServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    view: ReplicaDomainControlView,
}

#[must_use]
pub struct DomainSealRequest<'c> {
    server: DomainSealServer<'c>,
    request: ReplicaDomainSealRequest,
}

struct ReplyState<'c> {
    server: DomainSealServer<'c>,
    frame: FrameWrite,
    disclosed: Option<(DomainControlId, Vec<FactId>)>,
    invalidated: ReplicaInvalidated,
}

/// A prepared response is requalified on every write, including after backpressure.
#[must_use]
pub struct DomainSealReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// Pending members need only device authentication to request seal evidence.
    pub fn begin_domain_seal(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<DomainSealOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(DomainSealOpening {
            owner: ConnectionOwner::Borrowed(self),
            domain,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> DomainSealOpening<'c> {
    pub async fn open(self) -> Result<DomainSealClient<'c>, TransportError> {
        Ok(DomainSealClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::DomainSeal(self.domain)).await?,
            domain: self.domain,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> DomainSealIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, domain: AccessDomainId) -> Self {
        Self { channel, domain }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainSealServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        let view = session.open_replica_domain_control(
            owner.session(),
            owner.observation(),
            self.domain,
        )?;
        Ok(DomainSealServer {
            channel: self.channel,
            view,
        })
    }
}

impl<'c> DomainSealClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub async fn exchange(
        self,
        request: ReplicaDomainSealRequest,
    ) -> Result<(Self, ReplicaDomainSealResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaDomainSealRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaDomainSealResponse), TransportError> {
        let bytes = self
            .channel
            .exchange_frame(
                &request.to_canonical_bytes(),
                self.maximum_response,
                invalidated,
            )
            .await?;
        let response = ReplicaDomainSealResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(request, self.domain) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> DomainSealServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.view.domain()
    }

    pub async fn receive(mut self) -> Result<Option<DomainSealRequest<'c>>, TransportError> {
        let invalidated = self.view.invalidated();
        let Some(bytes) = self
            .channel
            .receive_frame(ReplicaDomainSealRequest::MAX_ENCODED_LEN, invalidated)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(DomainSealRequest {
            request: ReplicaDomainSealRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> DomainSealRequest<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.server.domain()
    }

    pub fn command(&self) -> ReplicaDomainSealRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainSealReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let connection = owner.observation();
        let response =
            session.replica_domain_seal_response(&self.server.view, connection, self.request)?;
        let disclosed = match &response {
            ReplicaDomainSealResponse::Index(index) => {
                Some((self.request.control(), index.facts().collect()))
            }
            ReplicaDomainSealResponse::Fact(fact) => {
                Some((self.request.control(), vec![fact.id()]))
            }
            ReplicaDomainSealResponse::Unavailable => None,
        };
        session
            .kernel()?
            .check_replica_domain_control_view(&self.server.view, connection)?;
        if let Some((control, facts)) = &disclosed {
            session.check_replica_domain_seal_facts(
                &self.server.view,
                connection,
                *control,
                facts,
            )?;
        }
        let invalidated = self.server.view.invalidated();
        Ok(DomainSealReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed,
                invalidated,
            }),
        })
    }
}

impl<'c> DomainSealReply<'c> {
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DomainSealServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let check = || -> Result<(), TransportError> {
            let connection = state.server.channel.owner.observation();
            session
                .kernel()?
                .check_replica_domain_control_view(&state.server.view, connection)?;
            if let Some((control, facts)) = &state.disclosed {
                session.check_replica_domain_seal_facts(
                    &state.server.view,
                    connection,
                    *control,
                    facts,
                )?;
            }
            Ok(())
        };
        match state.frame.poll_checked_send(
            &mut state.server.channel.streams.send,
            &mut state.invalidated,
            cx,
            check,
        ) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(
                self.state
                    .take()
                    .map(|state| state.server)
                    .ok_or(TransportError::Finished),
            ),
            Poll::Ready(Err(error)) => {
                self.state.take();
                Poll::Ready(Err(error))
            }
        }
    }
}
