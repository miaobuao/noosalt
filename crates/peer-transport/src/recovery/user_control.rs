use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use peer_workflows::ResourceSession;
use protocol_types::UserControlId;
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    RecoveryPublishResponse, RecoveryStreamScope, RecoveryUserControlRequest,
};
use replica_kernel::identity::UserRecovery;
use replica_kernel::replication::RecoveryUserControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{RecoverySessionInvalidated, RuleError};

use super::custody::RecoveryCustodyIncoming;
use super::{RecoveryProverConnection, RecoveryVerifierConnection};
use crate::TransportError;
use crate::framing::{FrameWrite, StreamPair, read_frame, write_frame};

/// Untrusted, typed dispatch on a recovery-qualified connection. Each
/// incoming stream must qualify against the verifier's original session.
#[must_use]
pub enum RecoveryIncoming<'c> {
    UserControl(RecoveryControlIncoming<'c>),
    Custody(RecoveryCustodyIncoming<'c>),
    PublishUserRecovery(RecoveryPublishIncoming<'c>),
}

/// One accepted recovery stream awaiting its untrusted scope selection.
#[must_use = "receive the scope or drop to reset this stream"]
pub struct RecoveryStream<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

#[must_use]
pub struct RecoveryControlOpening<'c> {
    connection: &'c RecoveryProverConnection,
    maximum_response: usize,
}

/// A single-flight root-authenticated user-control exchange. Returned claims
/// are unverified data until accepted under independently approved anchors.
pub struct RecoveryControlClient<'c> {
    pub(super) connection: &'c RecoveryProverConnection,
    streams: StreamPair,
    maximum_response: usize,
}

#[must_use]
pub struct RecoveryControlIncoming<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

pub struct RecoveryControlServer<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

#[must_use]
pub struct RecoveryControlRequest<'c> {
    server: RecoveryControlServer<'c>,
    request: RecoveryUserControlRequest,
}

struct ReplyState<'c> {
    server: RecoveryControlServer<'c>,
    frame: FrameWrite,
    disclosed_original: Option<UserControlId>,
    invalidated: RecoverySessionInvalidated,
}

/// An owned prepared frame. Cancellation abandons this stream, and every
/// write poll rechecks the original service and recovery qualification.
#[must_use]
pub struct RecoveryControlReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl RecoveryVerifierConnection {
    pub async fn accept_recovery_stream(&self) -> Result<RecoveryStream<'_>, TransportError> {
        let (send, recv) = self
            .transport
            .while_current(self.session().invalidated(), async {
                self.transport.accept_bi().await
            })
            .await?;
        Ok(RecoveryStream {
            connection: self,
            streams: StreamPair::new(send, recv),
        })
    }

    pub async fn accept_recovery(&self) -> Result<RecoveryIncoming<'_>, TransportError> {
        self.accept_recovery_stream().await?.receive_scope().await
    }
}

impl<'c> RecoveryStream<'c> {
    pub async fn receive_scope(mut self) -> Result<RecoveryIncoming<'c>, TransportError> {
        let bytes = self
            .connection
            .transport
            .while_current(self.connection.session().invalidated(), async {
                read_frame(&mut self.streams.recv, RecoveryStreamScope::MAX_ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        match RecoveryStreamScope::from_canonical_bytes(&bytes)? {
            RecoveryStreamScope::UserControl => {
                Ok(RecoveryIncoming::UserControl(RecoveryControlIncoming {
                    connection: self.connection,
                    streams: self.streams,
                }))
            }
            RecoveryStreamScope::Custody => Ok(RecoveryIncoming::Custody(
                RecoveryCustodyIncoming::new(self.connection, self.streams),
            )),
            RecoveryStreamScope::PublishUserRecovery => Ok(RecoveryIncoming::PublishUserRecovery(
                RecoveryPublishIncoming {
                    connection: self.connection,
                    streams: self.streams,
                },
            )),
        }
    }
}

#[must_use]
pub struct RecoveryPublishIncoming<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
}

#[must_use]
pub struct RecoveryPublishRequest<'c> {
    connection: &'c RecoveryVerifierConnection,
    streams: StreamPair,
    recovery: UserRecovery,
}

impl<'c> RecoveryPublishIncoming<'c> {
    pub async fn receive(
        mut self,
        max_frame_bytes: usize,
    ) -> Result<RecoveryPublishRequest<'c>, TransportError> {
        let bytes = self
            .connection
            .transport
            .while_current(
                self.connection.session().invalidated(),
                read_frame(&mut self.streams.recv, max_frame_bytes),
            )
            .await?
            .ok_or(TransportError::UnexpectedEnd)?;
        let recovery = UserRecovery::from_canonical_bytes(&bytes)?;
        if recovery.user != self.connection.user() {
            return Err(TransportError::Rule(RuleError::WrongSubject));
        }
        Ok(RecoveryPublishRequest {
            connection: self.connection,
            streams: self.streams,
            recovery,
        })
    }
}

impl<'c> RecoveryPublishRequest<'c> {
    pub fn recovery(&self) -> &UserRecovery {
        &self.recovery
    }

    pub async fn respond(
        mut self,
        response: RecoveryPublishResponse,
    ) -> Result<(), TransportError> {
        let encoded = response.to_canonical_bytes();
        self.connection
            .transport
            .while_current(self.connection.session().invalidated(), async {
                write_frame(&mut self.streams.send, &encoded).await?;
                self.streams.finish()
            })
            .await
    }
}

impl RecoveryProverConnection {
    /// Publish a freshly signed `UserRecovery` transition back to the verifier
    /// peer over the authenticated recovery session.
    pub async fn publish_user_recovery(
        &self,
        recovery: &UserRecovery,
    ) -> Result<RecoveryPublishResponse, TransportError> {
        self.ensure_open()?;
        if recovery.user != self.user() {
            return Err(TransportError::Rule(RuleError::WrongSubject));
        }
        let scope_bytes = RecoveryStreamScope::PublishUserRecovery.to_canonical_bytes();
        let frame = recovery.to_canonical_bytes();
        let bytes = self
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self.transport.open_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(&mut streams.send, &scope_bytes).await?;
                write_frame(&mut streams.send, &frame).await?;
                streams.finish()?;
                read_frame(&mut streams.recv, RecoveryPublishResponse::MAX_ENCODED_LEN)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        Ok(RecoveryPublishResponse::from_canonical_bytes(&bytes)?)
    }

    /// The response budget is local receive policy, not a history-size limit.
    pub fn begin_user_control(
        &self,
        maximum_response_bytes: usize,
    ) -> Result<RecoveryControlOpening<'_>, TransportError> {
        self.ensure_open()?;
        Ok(RecoveryControlOpening {
            connection: self,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> RecoveryControlOpening<'c> {
    pub async fn open(self) -> Result<RecoveryControlClient<'c>, TransportError> {
        let streams = self
            .connection
            .transport
            .while_current(std::future::pending(), async {
                let (send, recv) = self.connection.transport.open_bi().await?;
                let mut streams = StreamPair::new(send, recv);
                write_frame(
                    &mut streams.send,
                    &RecoveryStreamScope::UserControl.to_canonical_bytes(),
                )
                .await?;
                Ok(streams)
            })
            .await?;
        Ok(RecoveryControlClient {
            connection: self.connection,
            streams,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> RecoveryControlClient<'c> {
    pub async fn exchange(
        self,
        request: RecoveryUserControlRequest,
    ) -> Result<(Self, RecoveryUserControlResponse), TransportError> {
        self.exchange_while(request, std::future::pending()).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: RecoveryUserControlRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, RecoveryUserControlResponse), TransportError> {
        let bytes = self
            .connection
            .transport
            .while_current(invalidated, async {
                write_frame(&mut self.streams.send, &request.to_canonical_bytes()).await?;
                read_frame(&mut self.streams.recv, self.maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        let response = RecoveryUserControlResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(request, self.connection.user()) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.streams.finish()
    }
}

impl<'c> RecoveryControlIncoming<'c> {
    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<RecoveryControlServer<'c>, TransportError> {
        session.recovery_user_control_heads(
            self.connection.session(),
            self.connection.observation(),
        )?;
        Ok(RecoveryControlServer {
            connection: self.connection,
            streams: self.streams,
        })
    }
}

impl<'c> RecoveryControlServer<'c> {
    pub async fn receive(mut self) -> Result<Option<RecoveryControlRequest<'c>>, TransportError> {
        let Some(bytes) = self
            .connection
            .transport
            .while_current(
                self.connection.session().invalidated(),
                read_frame(
                    &mut self.streams.recv,
                    RecoveryUserControlRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.streams.finish()?;
            return Ok(None);
        };
        Ok(Some(RecoveryControlRequest {
            request: RecoveryUserControlRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> RecoveryControlRequest<'c> {
    pub fn command(&self) -> RecoveryUserControlRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<RecoveryControlReply<'c>, TransportError> {
        let response = session.recovery_user_control_response(
            self.server.connection.session(),
            self.server.connection.observation(),
            self.request,
        )?;
        let disclosed_original = match (self.request, &response) {
            (_, RecoveryUserControlResponse::Unavailable) => None,
            (RecoveryUserControlRequest::Original(id), _) => Some(id),
            _ => None,
        };
        let invalidated = self.server.connection.session().invalidated();
        Ok(RecoveryControlReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed_original,
                invalidated,
            }),
        })
    }
}

impl<'c> RecoveryControlReply<'c> {
    /// Backpressure never extends recovery qualification or storage barriers.
    /// Failure consumes this stream; already queued bytes cannot be recalled.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecoveryControlServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let connection = state.server.connection;
        let invalidated = Pin::new(&mut state.invalidated).poll(cx).is_ready();
        let check = || -> Result<(), TransportError> {
            let user = session
                .kernel()?
                .check_recovery_session(connection.session(), connection.observation())?;
            if let Some(id) = state.disclosed_original {
                session.check_recovery_user_control(
                    connection.session(),
                    connection.observation(),
                    user,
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
            .poll_send(&mut state.server.streams.send, cx, check)
        {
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
