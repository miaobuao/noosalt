use std::pin::Pin;
use std::task::{Context, Poll};

use resource_core::repository::Repository;
use resource_core::{Kernel, ReplicaView};
use resource_service::{ReplicaMetadataSource, ResourceSession};
use resource_types::codec::WireValue;
use resource_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use resource_types::seal::ResourceSealProof;
use resource_types::{DomainControlId, FactId};

use crate::framing::{FrameWrite, StreamPair, read_frame, write_frame};
use crate::{DeviceConnection, TransportError};

struct Channel<'c> {
    owner: &'c DeviceConnection,
    scope: ReplicaMetadataScope,
    streams: StreamPair,
}

/// Only a device qualification and a local receive policy. No resource view,
/// intake, kernel borrow or permission is retained across opening the stream.
#[must_use]
pub struct MetadataOpening<'c> {
    owner: &'c DeviceConnection,
    scope: ReplicaMetadataScope,
    maximum_response: usize,
}

/// One ordered, single-flight request stream. The host supplies decoded data
/// to its existing inventory/metadata rounds; transport success accepts none.
pub struct MetadataClient<'c> {
    channel: Channel<'c>,
    maximum_response: usize,
}

/// An untrusted requested scope, awaiting the ordinary resource qualification.
#[must_use]
pub struct MetadataIncoming<'c> {
    channel: Channel<'c>,
}

enum Source {
    Inventory(ReplicaMetadataSource),
    Facts(ReplicaView),
}

/// One source bound to the original device connection and selected resource.
/// A cancelled receive drops only this stream, never reconstructing its source.
pub struct MetadataServer<'c> {
    channel: Channel<'c>,
    source: Source,
}

#[must_use]
pub struct MetadataRequest<'c> {
    server: MetadataServer<'c>,
    request: ReplicaMetadataRequest,
}

struct ReplyState<'c> {
    server: MetadataServer<'c>,
    frame: FrameWrite,
    disclosed_fact: Option<FactId>,
}

/// A prepared ciphertext reply, not permission to send later. Every write poll
/// rechecks the original source through a short service borrow. The host can
/// await with poll_fn and reborrow its session per poll; no network wait needs
/// to hold a kernel borrow or a lock protecting it.
/// Dropping this owner resets the stream; a borrowed poll_fn alone does not
/// own cancellation, but any later poll still rechecks the original source.
#[must_use]
pub struct MetadataReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// The receive budget is local scheduling policy, not a protocol size cap.
    /// Receiving data still requires an independently opened ordinary intake.
    pub fn begin_metadata(
        &self,
        kernel: &Kernel,
        scope: ReplicaMetadataScope,
        maximum_response_bytes: usize,
    ) -> Result<MetadataOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(MetadataOpening {
            owner: self,
            scope,
            maximum_response: maximum_response_bytes,
        })
    }

    pub async fn accept_metadata(&self) -> Result<MetadataIncoming<'_>, TransportError> {
        let (send, recv) = self
            .transport
            .connection
            .accept_bi()
            .await
            .map_err(TransportError::Connection)?;
        let mut streams = StreamPair::new(send, recv);
        let bytes = read_frame(&mut streams.recv, ReplicaMetadataScope::ENCODED_LEN)
            .await?
            .ok_or(TransportError::UnexpectedEnd)?;
        let scope = ReplicaMetadataScope::from_canonical_bytes(&bytes)?;
        Ok(MetadataIncoming {
            channel: Channel {
                owner: self,
                scope,
                streams,
            },
        })
    }
}

impl<'c> MetadataOpening<'c> {
    /// Opening transmits a request, not an acknowledgement that the peer has
    /// qualified a source. Refused scopes and stale qualifications end the
    /// stream without exposing an object-specific rejection reason.
    pub async fn open(self) -> Result<MetadataClient<'c>, TransportError> {
        let (send, recv) = self
            .owner
            .transport
            .connection
            .open_bi()
            .await
            .map_err(TransportError::Connection)?;
        let mut streams = StreamPair::new(send, recv);
        write_frame(&mut streams.send, &self.scope.to_canonical_bytes()).await?;
        Ok(MetadataClient {
            channel: Channel {
                owner: self.owner,
                scope: self.scope,
                streams,
            },
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> MetadataIncoming<'c> {
    pub fn scope(&self) -> ReplicaMetadataScope {
        self.channel.scope
    }

    /// Scope claims select an ordinary qualification attempt. They do not
    /// supply a Caller, bypass pending seals or choose another peer's source.
    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<MetadataServer<'c>, TransportError> {
        let channel = self.channel;
        let connection = channel.owner.observation();
        let view = session.kernel()?.open_replica_view(
            channel.owner.session(),
            connection,
            channel.scope.target(),
            proofs,
        )?;
        let source = match channel.scope {
            ReplicaMetadataScope::Inventory { kind, .. } => {
                Source::Inventory(session.open_replica_metadata_source(view, connection, kind)?)
            }
            ReplicaMetadataScope::Facts { .. } => Source::Facts(view),
        };
        Ok(MetadataServer { channel, source })
    }
}

impl<'c> MetadataClient<'c> {
    /// Consuming the channel prevents cancellation from resuming halfway
    /// through a frame or correlating a late reply with another command.
    pub async fn exchange(
        mut self,
        request: ReplicaMetadataRequest,
    ) -> Result<(Self, ReplicaMetadataResponse), TransportError> {
        check_command(self.channel.scope, request)?;
        write_frame(
            &mut self.channel.streams.send,
            &request.to_canonical_bytes(),
        )
        .await?;
        let bytes = read_frame(&mut self.channel.streams.recv, self.maximum_response)
            .await?
            .ok_or(TransportError::UnexpectedEnd)?;
        let response = ReplicaMetadataResponse::from_canonical_bytes(&bytes)?;
        if !matches!(
            (request, &response),
            (
                ReplicaMetadataRequest::Commitment,
                ReplicaMetadataResponse::Commitment(_)
            ) | (
                ReplicaMetadataRequest::Probe(_),
                ReplicaMetadataResponse::Probe(_)
            ) | (
                ReplicaMetadataRequest::Fact(_),
                ReplicaMetadataResponse::Fact(_)
            ) | (
                ReplicaMetadataRequest::Fact(_),
                ReplicaMetadataResponse::Unavailable
            )
        ) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    /// A local stream finish is not an acknowledgement of retained metadata.
    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> MetadataServer<'c> {
    pub async fn receive(mut self) -> Result<Option<MetadataRequest<'c>>, TransportError> {
        let Some(bytes) = read_frame(
            &mut self.channel.streams.recv,
            ReplicaMetadataRequest::MAX_ENCODED_LEN,
        )
        .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        let request = ReplicaMetadataRequest::from_canonical_bytes(&bytes)?;
        check_command(self.channel.scope, request)?;
        Ok(Some(MetadataRequest {
            server: self,
            request,
        }))
    }
}

impl<'c> MetadataRequest<'c> {
    pub fn command(&self) -> ReplicaMetadataRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<MetadataReply<'c>, TransportError> {
        let connection = self.server.channel.owner.observation();
        let response = match &self.server.source {
            Source::Inventory(source) => {
                session.reply_replica_metadata(source, connection, self.request)?
            }
            Source::Facts(view) => {
                let ReplicaMetadataRequest::Fact(id) = self.request else {
                    return Err(TransportError::WrongProtocol);
                };
                session.reply_replica_fact(view, connection, id)?
            }
        };
        let disclosed_fact = match (self.request, &response) {
            (ReplicaMetadataRequest::Fact(id), ReplicaMetadataResponse::Fact(_)) => Some(id),
            _ => None,
        };
        Ok(MetadataReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                disclosed_fact,
            }),
        })
    }
}

impl<'c> MetadataReply<'c> {
    /// Recheck before writing, including after flow-control suspension.
    /// Failure consumes the stream: recovery or a new session cannot resume
    /// old prepared bytes. Already queued network bytes cannot be recalled.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MetadataServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        loop {
            let connection = state.server.channel.owner.observation();
            let checked = match &state.server.source {
                Source::Inventory(source) => {
                    session.check_replica_metadata_source(source, connection)
                }
                Source::Facts(view) => session.kernel().and_then(|kernel| {
                    // A view pins no inventory binding. New conflicting genesis
                    // can deny this original without invalidating the view itself.
                    match state.disclosed_fact {
                        Some(id) => kernel.replica_fact(view, connection, id).map(|_| ()),
                        None => kernel.check_replica_view(view, connection).map(|_| ()),
                    }
                    .map_err(Into::into)
                }),
            };
            if let Err(error) = checked {
                self.state.take();
                return Poll::Ready(Err(error.into()));
            }
            if state.frame.remaining().is_empty() {
                return Poll::Ready(Ok(self.state.take().unwrap().server));
            }
            match Pin::new(&mut state.server.channel.streams.send)
                .poll_write(cx, state.frame.remaining())
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    self.state.take();
                    return Poll::Ready(Err(TransportError::WriteZero));
                }
                Poll::Ready(Ok(written)) => state.frame.advance(written),
                Poll::Ready(Err(error)) => {
                    self.state.take();
                    return Poll::Ready(Err(TransportError::Write(error)));
                }
            }
        }
    }
}

fn check_command(
    scope: ReplicaMetadataScope,
    request: ReplicaMetadataRequest,
) -> Result<(), TransportError> {
    match (scope, request) {
        (ReplicaMetadataScope::Inventory { .. }, _) | (_, ReplicaMetadataRequest::Fact(_)) => {
            Ok(())
        }
        _ => Err(TransportError::WrongProtocol),
    }
}
