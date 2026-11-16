use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use resource_core::replication::ReplicaUserControlResponse;
use resource_core::repository::Repository;
use resource_core::{DeviceSessionInvalidated, Kernel, RuleError};
use resource_service::ResourceSession;
use resource_types::UserControlId;
use resource_types::codec::WireValue;
use resource_types::replication::{ReplicaStreamScope, ReplicaUserControlRequest};

use crate::framing::{FrameWrite, read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{UserControlFetch, UserControlFetchProgress};

#[must_use]
pub struct UserControlOpening<'c> {
    owner: ConnectionOwner<'c>,
    maximum_response: usize,
}

/// A single-flight own-user exchange. Returned claims are not accepted
/// identities, bootstrap approval or permission to apply remote transitions.
pub struct UserControlClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    maximum_response: usize,
}

#[must_use]
pub struct UserControlIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
}

pub struct UserControlServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
}

#[must_use]
pub struct UserControlRequest<'c> {
    server: UserControlServer<'c>,
    request: ReplicaUserControlRequest,
}

struct ReplyState<'c> {
    server: UserControlServer<'c>,
    frame: FrameWrite,
    disclosed_original: Option<UserControlId>,
    invalidated: DeviceSessionInvalidated,
}

/// An owned prepared frame. Cancellation abandons this stream, and every
/// write poll rechecks the original service and device qualification.
#[must_use]
pub struct UserControlReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// The response budget is host receive policy, not a history-size limit.
    pub fn begin_user_control(
        &self,
        kernel: &Kernel,
        maximum_response_bytes: usize,
    ) -> Result<UserControlOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(UserControlOpening {
            owner: ConnectionOwner::Borrowed(self),
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> UserControlOpening<'c> {
    pub async fn open(self) -> Result<UserControlClient<'c>, TransportError> {
        Ok(UserControlClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::UserControl).await?,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> UserControlIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>) -> Self {
        Self { channel }
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<UserControlServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        session.replica_user_control_head(owner.session(), owner.observation())?;
        Ok(UserControlServer {
            channel: self.channel,
        })
    }
}

impl<'c> UserControlClient<'c> {
    /// Consuming the channel prevents a cancelled partial frame or late reply
    /// from being reused as the result of a later command.
    pub async fn exchange(
        self,
        request: ReplicaUserControlRequest,
    ) -> Result<(Self, ReplicaUserControlResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaUserControlRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaUserControlResponse), TransportError> {
        let owner = &self.channel.owner;
        let bytes = owner
            .transport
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
        let response = ReplicaUserControlResponse::from_canonical_bytes(&bytes)?;
        // The serving peer discloses this requester's own user, not its user.
        if !response.matches_request(request, owner.session().local_subject().user) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    /// A local FIN is not an identity-validation or persistence receipt.
    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> UserControlServer<'c> {
    pub async fn receive(mut self) -> Result<Option<UserControlRequest<'c>>, TransportError> {
        let Some(bytes) = self
            .channel
            .owner
            .transport
            .while_current(
                self.channel.owner.session().invalidated(),
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaUserControlRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        Ok(Some(UserControlRequest {
            request: ReplicaUserControlRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> UserControlRequest<'c> {
    pub fn command(&self) -> ReplicaUserControlRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<UserControlReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let response = session.replica_user_control_response(
            owner.session(),
            owner.observation(),
            self.request,
        )?;
        let disclosed_original = match (self.request, &response) {
            (_, ReplicaUserControlResponse::Unavailable) => None,
            (ReplicaUserControlRequest::Original(id), _) => Some(id),
            _ => None,
        };
        let invalidated = owner.session().invalidated();
        Ok(UserControlReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed_original,
                invalidated,
            }),
        })
    }
}

impl<'c> UserControlReply<'c> {
    /// Backpressure never extends device or storage qualification. Failure
    /// consumes this prepared stream; queued network bytes cannot be recalled.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<UserControlServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let owner = &state.server.channel.owner;
        let invalidated = Pin::new(&mut state.invalidated).poll(cx).is_ready();
        let check = || -> Result<(), TransportError> {
            let peer = session
                .kernel()?
                .check_device_session(owner.session(), owner.observation())?;
            if let Some(id) = state.disclosed_original {
                session.check_replica_user_control(
                    owner.session(),
                    owner.observation(),
                    peer.user,
                    id,
                )?;
            }
            Ok(())
        };
        if invalidated {
            let error = check()
                .err()
                .unwrap_or(TransportError::Rule(RuleError::StaleGeneration));
            self.state.take();
            return Poll::Ready(Err(error));
        }
        match state
            .frame
            .poll_send(&mut state.server.channel.streams.send, cx, check)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(self.state.take().unwrap().server)),
            Poll::Ready(Err(error)) => {
                self.state.take();
                Poll::Ready(Err(error))
            }
        }
    }
}
