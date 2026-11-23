use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::ResourceSession;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaDomainControlRequest, ReplicaStreamScope};
use protocol_types::{AccessDomainId, DomainControlId};
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaDomainControlView, ReplicaInvalidated};

use crate::framing::{FrameWrite, read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{DomainControlFetch, DomainControlFetchProgress};

#[must_use]
pub struct DomainControlOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    maximum_response: usize,
}

/// A single-flight domain-control exchange. Returned records are untrusted
/// signed originals and head hints; acceptance must verify ancestry and seals.
pub struct DomainControlClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    maximum_response: usize,
}

#[must_use]
pub struct DomainControlIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

pub struct DomainControlServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    view: ReplicaDomainControlView,
}

#[must_use]
pub struct DomainControlRequest<'c> {
    server: DomainControlServer<'c>,
    request: ReplicaDomainControlRequest,
}

struct ReplyState<'c> {
    server: DomainControlServer<'c>,
    frame: FrameWrite,
    disclosed_original: Option<DomainControlId>,
    invalidated: ReplicaInvalidated,
}

/// An owned prepared domain-control frame. Cancellation drops this stream, and
/// every write poll rechecks the view, session, connection, and storage readiness.
#[must_use]
pub struct DomainControlReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// Checks only local device qualification so newly admitted members can
    /// query their admitting peer before holding a local `DomainGenesis`.
    /// The response budget is host receive policy, not a domain history cap.
    pub fn begin_domain_control(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<DomainControlOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(DomainControlOpening {
            owner: ConnectionOwner::Borrowed(self),
            domain,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> DomainControlOpening<'c> {
    pub async fn open(self) -> Result<DomainControlClient<'c>, TransportError> {
        Ok(DomainControlClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::DomainControl(self.domain))
                .await?,
            domain: self.domain,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> DomainControlIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, domain: AccessDomainId) -> Self {
        Self { channel, domain }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainControlServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        let view = session.open_replica_domain_control(
            owner.session(),
            owner.observation(),
            self.domain,
        )?;
        Ok(DomainControlServer {
            channel: self.channel,
            view,
        })
    }
}

impl<'c> DomainControlClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    /// Consuming the channel prevents a cancelled partial frame or late reply
    /// from being reused as the result of a later command.
    pub async fn exchange(
        self,
        request: ReplicaDomainControlRequest,
    ) -> Result<(Self, ReplicaDomainControlResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaDomainControlRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaDomainControlResponse), TransportError> {
        let owner = &self.channel.owner;
        let bytes = owner
            .while_current(invalidated, async {
                write_frame(
                    &mut self.channel.streams.send,
                    &request.to_canonical_bytes(),
                )
                .await?;
                read_frame(&mut self.channel.streams.recv, self.maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        let response = ReplicaDomainControlResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(request, self.domain) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    /// A local FIN is not a domain-control validation or persistence receipt.
    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> DomainControlServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.view.domain()
    }

    pub async fn receive(mut self) -> Result<Option<DomainControlRequest<'c>>, TransportError> {
        let Some(bytes) = self
            .channel
            .owner
            .while_current(
                self.view.invalidated(),
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaDomainControlRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        Ok(Some(DomainControlRequest {
            request: ReplicaDomainControlRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> DomainControlRequest<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.server.domain()
    }

    pub fn command(&self) -> ReplicaDomainControlRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainControlReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let response = session.replica_domain_control_response(
            &self.server.view,
            owner.observation(),
            self.request,
        )?;
        let disclosed_original = match (self.request, &response) {
            (_, ReplicaDomainControlResponse::Unavailable) => None,
            (ReplicaDomainControlRequest::Original(id), _) => Some(id),
            _ => None,
        };
        let invalidated = self.server.view.invalidated();
        Ok(DomainControlReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed_original,
                invalidated,
            }),
        })
    }
}

impl<'c> DomainControlReply<'c> {
    /// Backpressure never extends domain-control, session, or storage
    /// qualification. Failure consumes this prepared stream.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DomainControlServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let check = || -> Result<(), TransportError> {
            let observation = state.server.channel.owner.observation();
            session
                .kernel()?
                .check_replica_domain_control_view(&state.server.view, observation)?;
            if let Some(id) = state.disclosed_original {
                session.check_replica_domain_control(&state.server.view, observation, id)?;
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
