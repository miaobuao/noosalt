use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::ResourceSession;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaDomainUserControlRequest, ReplicaStreamScope};
use protocol_types::{AccessDomainId, UserControlId, UserId};
use replica_kernel::replication::ReplicaDomainUserControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaDomainControlView, ReplicaInvalidated};

use crate::framing::FrameWrite;
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{DomainUserControlFetch, DomainUserControlFetchProgress};

#[must_use]
pub struct DomainUserControlOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    user: UserId,
    maximum_response: usize,
}

impl<'c> DomainUserControlOpening<'c> {
    pub(crate) fn from_owner(
        owner: ConnectionOwner<'c>,
        domain: AccessDomainId,
        user: UserId,
        maximum_response: usize,
    ) -> Self {
        Self {
            owner,
            domain,
            user,
            maximum_response,
        }
    }
}

/// A single-flight domain-participant user-control exchange. Returned records
/// are untrusted signed originals and head hints; acceptance must verify
/// root/profile anchors and ancestry through `ResourceSession`.
pub struct DomainUserControlClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    user: UserId,
    maximum_response: usize,
}

#[must_use]
pub struct DomainUserControlIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    user: UserId,
}

pub struct DomainUserControlServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    view: ReplicaDomainControlView,
    user: UserId,
}

#[must_use]
pub struct DomainUserControlRequest<'c> {
    server: DomainUserControlServer<'c>,
    request: ReplicaDomainUserControlRequest,
}

struct ReplyState<'c> {
    server: DomainUserControlServer<'c>,
    frame: FrameWrite,
    disclosed_original: Option<UserControlId>,
    invalidated: ReplicaInvalidated,
}

/// An owned prepared domain-participant user-control frame. Cancellation drops
/// this stream, and every write poll rechecks view, participant scope,
/// session, connection, and storage readiness.
#[must_use]
pub struct DomainUserControlReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// Checks only local device qualification so participants can fetch peer
    /// user-control evidence needed to verify or catch up a domain history.
    /// The response budget is host receive policy, not an identity history cap.
    pub fn begin_domain_user_control(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        user: UserId,
        maximum_response_bytes: usize,
    ) -> Result<DomainUserControlOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(DomainUserControlOpening::from_owner(
            ConnectionOwner::Borrowed(self),
            domain,
            user,
            maximum_response_bytes,
        ))
    }
}

impl<'c> DomainUserControlOpening<'c> {
    pub async fn open(self) -> Result<DomainUserControlClient<'c>, TransportError> {
        Ok(DomainUserControlClient {
            channel: Channel::open(
                self.owner,
                ReplicaStreamScope::DomainUserControl {
                    domain: self.domain,
                    user: self.user,
                },
            )
            .await?,
            domain: self.domain,
            user: self.user,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> DomainUserControlIncoming<'c> {
    pub(crate) fn new(
        channel: Channel<'c, ReplicaStreamScope>,
        domain: AccessDomainId,
        user: UserId,
    ) -> Self {
        Self {
            channel,
            domain,
            user,
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainUserControlServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        let view = session.open_replica_domain_control(
            owner.session(),
            owner.observation(),
            self.domain,
        )?;
        Ok(DomainUserControlServer {
            channel: self.channel,
            view,
            user: self.user,
        })
    }
}

impl<'c> DomainUserControlClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    /// Consuming the channel prevents a cancelled partial frame or late reply
    /// from being reused as the result of a later command.
    pub async fn exchange(
        self,
        request: ReplicaDomainUserControlRequest,
    ) -> Result<(Self, ReplicaDomainUserControlResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaDomainUserControlRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaDomainUserControlResponse), TransportError> {
        let bytes = self
            .channel
            .exchange_frame(
                &request.to_canonical_bytes(),
                self.maximum_response,
                invalidated,
            )
            .await?;
        let response = ReplicaDomainUserControlResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(request, self.user) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    /// A local FIN is not a user-control validation or persistence receipt.
    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> DomainUserControlServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.view.domain()
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub async fn receive(mut self) -> Result<Option<DomainUserControlRequest<'c>>, TransportError> {
        let invalidated = self.view.invalidated();
        let Some(bytes) = self
            .channel
            .receive_frame(
                ReplicaDomainUserControlRequest::MAX_ENCODED_LEN,
                invalidated,
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(DomainUserControlRequest {
            request: ReplicaDomainUserControlRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> DomainUserControlRequest<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.server.domain()
    }

    pub fn user(&self) -> UserId {
        self.server.user()
    }

    pub fn command(&self) -> ReplicaDomainUserControlRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<DomainUserControlReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let response = session.replica_domain_user_control_response(
            &self.server.view,
            owner.observation(),
            self.server.user,
            self.request,
        )?;
        let disclosed_original = match (self.request, &response) {
            (_, ReplicaDomainUserControlResponse::Unavailable) => None,
            (ReplicaDomainUserControlRequest::Original(id), _) => Some(id),
            _ => None,
        };
        let invalidated = self.server.view.invalidated();
        Ok(DomainUserControlReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed_original,
                invalidated,
            }),
        })
    }
}

impl<'c> DomainUserControlReply<'c> {
    /// Backpressure never extends domain-control, participant-scope, session,
    /// or storage qualification. Failure consumes this prepared stream.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DomainUserControlServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let check = || -> Result<(), TransportError> {
            let observation = state.server.channel.owner.observation();
            session
                .kernel()?
                .check_replica_domain_control_view(&state.server.view, observation)?;
            if let Some(id) = state.disclosed_original {
                session.check_replica_domain_user_control(
                    &state.server.view,
                    observation,
                    state.server.user,
                    id,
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
