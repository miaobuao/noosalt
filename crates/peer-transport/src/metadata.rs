use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use peer_workflows::{ReplicaMetadataSource, ResourceSession};
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, FactId};
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaInvalidated, ReplicaView, RuleError};

use crate::framing::{FrameWrite, read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{MetadataFetch, MetadataFetchProgress};

/// Only a device qualification and a local receive policy. No resource view,
/// intake, kernel borrow or permission is retained across opening the stream.
#[must_use]
pub struct MetadataOpening<'c> {
    owner: ConnectionOwner<'c>,
    scope: ReplicaMetadataScope,
    maximum_response: usize,
}

/// One ordered, single-flight request stream. The host supplies decoded data
/// to its existing inventory/metadata rounds; transport success accepts none.
pub struct MetadataClient<'c> {
    channel: Channel<'c, ReplicaMetadataScope>,
    maximum_response: usize,
}

/// An untrusted requested scope, awaiting the ordinary resource qualification.
#[must_use]
pub struct MetadataIncoming<'c> {
    channel: Channel<'c, ReplicaMetadataScope>,
}

enum Source {
    Inventory(ReplicaMetadataSource),
    Facts(ReplicaView),
}

impl Source {
    fn invalidated(&self) -> ReplicaInvalidated {
        match self {
            Self::Inventory(source) => source.invalidated(),
            Self::Facts(view) => view.invalidated(),
        }
    }
}

/// One source bound to the original device connection and selected resource.
/// A cancelled receive drops only this stream, never reconstructing its source.
pub struct MetadataServer<'c> {
    channel: Channel<'c, ReplicaMetadataScope>,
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
    invalidated: ReplicaInvalidated,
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
        ConnectionOwner::Borrowed(self).begin_metadata(kernel, scope, maximum_response_bytes)
    }
}

impl<'c> ConnectionOwner<'c> {
    pub(crate) fn begin_metadata(
        self,
        kernel: &Kernel,
        scope: ReplicaMetadataScope,
        maximum_response_bytes: usize,
    ) -> Result<MetadataOpening<'c>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(MetadataOpening {
            owner: self,
            scope,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> MetadataOpening<'c> {
    /// Opening transmits a request, not an acknowledgement that the peer has
    /// qualified a source. Refused scopes and stale qualifications end the
    /// stream without exposing an object-specific rejection reason.
    pub async fn open(self) -> Result<MetadataClient<'c>, TransportError> {
        Ok(MetadataClient {
            channel: Channel::open(self.owner, self.scope).await?,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> MetadataIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaMetadataScope>) -> Self {
        Self { channel }
    }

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
        self,
        request: ReplicaMetadataRequest,
    ) -> Result<(Self, ReplicaMetadataResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaMetadataRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaMetadataResponse), TransportError> {
        check_command(self.channel.scope, request)?;
        let bytes = self
            .channel
            .owner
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
        let Some(bytes) = self
            .channel
            .owner
            .while_current(
                self.source.invalidated(),
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaMetadataRequest::MAX_ENCODED_LEN,
                ),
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
        let invalidated = match (&self.server.source, disclosed_fact) {
            (Source::Facts(view), Some(_)) => session
                .kernel()?
                .replica_bound_output_invalidated(view, connection)?,
            _ => self.server.source.invalidated(),
        };
        Ok(MetadataReply {
            state: Some(ReplyState {
                invalidated,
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
        let owner = &state.server.channel.owner;
        let source = &state.server.source;
        let disclosed_fact = state.disclosed_fact;
        // Keep the original service diagnostic first. A bound prepared frame
        // also cancels conservatively if its resource binding changed while
        // the particular fact stayed readable through a sealed winner.
        let invalidated = Pin::new(&mut state.invalidated).poll(cx).is_ready();
        let check = || -> Result<(), TransportError> {
            let connection = owner.observation();
            match source {
                Source::Inventory(source) => {
                    session.check_replica_metadata_source(source, connection)
                }
                Source::Facts(view) => session.kernel().and_then(|kernel| {
                    // A view pins no inventory binding. New conflicting genesis
                    // can deny this original without invalidating the view itself.
                    match disclosed_fact {
                        Some(id) => kernel.replica_fact(view, connection, id).map(|_| ()),
                        None => kernel.check_replica_view(view, connection).map(|_| ()),
                    }
                    .map_err(Into::into)
                }),
            }
            .map_err(Into::into)
        };
        if invalidated {
            let error = check()
                .err()
                .unwrap_or_else(|| TransportError::Service(RuleError::StaleGeneration.into()));
            self.state.take();
            return Poll::Ready(Err(error));
        }
        match state
            .frame
            .poll_send(&mut state.server.channel.streams.send, cx, check)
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
