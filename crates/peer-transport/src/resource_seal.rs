use std::task::{Context, Poll};

use peer_workflows::{ReplicaResourceSealSource, ResourceSession};
use protocol_types::DomainControlId;
use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaResourceSealScope;
use protocol_types::seal::ResourceSealProof;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaInvalidated};

use crate::framing::{FrameWrite, read_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{ResourceSealFetch, ResourceSealFetchProgress};

/// One exact query and a local receive budget, without a resource qualification.
#[must_use]
pub struct ResourceSealOpening<'c> {
    owner: ConnectionOwner<'c>,
    scope: ReplicaResourceSealScope,
    maximum_response: usize,
}

/// One reply on a single-use stream. Transport never accepts or completes a seal.
#[must_use]
pub struct ResourceSealClient<'c> {
    channel: Channel<'c, ReplicaResourceSealScope>,
    maximum_response: usize,
}

/// An untrusted selection awaiting the end of its request direction.
#[must_use]
pub struct ResourceSealIncoming<'c> {
    channel: Channel<'c, ReplicaResourceSealScope>,
}

/// A complete request, still requiring ordinary resource/source qualification.
#[must_use]
pub struct ResourceSealRequest<'c> {
    channel: Channel<'c, ReplicaResourceSealScope>,
}

struct ReplyState<'c> {
    channel: Channel<'c, ReplicaResourceSealScope>,
    source: ReplicaResourceSealSource,
    invalidated: ReplicaInvalidated,
    frame: FrameWrite,
}

/// Prepared bytes retain their original source. Each write rechecks permission;
/// cancellation or failure consumes the stream, including a partially sent frame.
#[must_use]
pub struct ResourceSealReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// The budget is local receive policy. A decoded reply must still be checked
    /// against the signed control through the existing core seal intake path.
    pub fn begin_resource_seal(
        &self,
        kernel: &Kernel,
        scope: ReplicaResourceSealScope,
        maximum_response_bytes: usize,
    ) -> Result<ResourceSealOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(ResourceSealOpening {
            owner: ConnectionOwner::Borrowed(self),
            scope,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> ResourceSealOpening<'c> {
    pub async fn open(self) -> Result<ResourceSealClient<'c>, TransportError> {
        let mut channel = Channel::open(self.owner, self.scope).await?;
        channel.streams.finish()?;
        Ok(ResourceSealClient {
            channel,
            maximum_response: self.maximum_response,
        })
    }
}

impl ResourceSealClient<'_> {
    /// Consume the stream so cancellation cannot resume a partial frame. The
    /// selected control is not authenticated by receipt or by the stream header.
    pub async fn receive(mut self) -> Result<ResourceSealProof, TransportError> {
        let owner = &self.channel.owner;
        owner
            .while_current(owner.session().invalidated(), async {
                let bytes = read_frame(&mut self.channel.streams.recv, self.maximum_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)?;
                let proof = ResourceSealProof::from_canonical_bytes(&bytes)?;
                if proof.resource != self.channel.scope.target.resource {
                    return Err(TransportError::UnexpectedReply);
                }
                if read_frame(&mut self.channel.streams.recv, 0)
                    .await?
                    .is_some()
                {
                    return Err(TransportError::UnexpectedReply);
                }
                Ok(proof)
            })
            .await
    }
}

impl<'c> ResourceSealIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaResourceSealScope>) -> Self {
        Self { channel }
    }

    pub fn scope(&self) -> ReplicaResourceSealScope {
        self.channel.scope
    }

    /// No payload follows the exact selection. Wait without borrowing a kernel;
    /// a slow or cancelled request owns only its independently scheduled stream.
    pub async fn receive(mut self) -> Result<ResourceSealRequest<'c>, TransportError> {
        let owner = &self.channel.owner;
        let extra = owner
            .while_current(
                owner.session().invalidated(),
                read_frame(&mut self.channel.streams.recv, 0),
            )
            .await?;
        if extra.is_some() {
            return Err(TransportError::WrongProtocol);
        }
        Ok(ResourceSealRequest {
            channel: self.channel,
        })
    }
}

impl<'c> ResourceSealRequest<'c> {
    pub fn scope(&self) -> ReplicaResourceSealScope {
        self.channel.scope
    }

    /// Unknown and unauthorized queries both end the stream without publishing
    /// object-specific rejection data. This path serves already admitted peers.
    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ResourceSealReply<'c>, TransportError> {
        let channel = self.channel;
        let connection = channel.owner.observation();
        let view = session.kernel()?.open_replica_view(
            channel.owner.session(),
            connection,
            channel.scope.target,
            proofs,
        )?;
        let source =
            session.open_replica_resource_seal_source(view, connection, channel.scope.control)?;
        let invalidated = session.replica_resource_seal_source_invalidated(&source, connection)?;
        let frame = FrameWrite::new(source.proof().to_canonical_bytes());
        Ok(ResourceSealReply {
            state: Some(ReplyState {
                channel,
                source,
                invalidated,
                frame,
            }),
        })
    }
}

impl ResourceSealReply<'_> {
    /// A short service borrow per poll; no kernel borrow spans a network wait.
    /// Already queued network bytes cannot be recalled after invalidation.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let result = state.frame.poll_checked_send(
            &mut state.channel.streams.send,
            &mut state.invalidated,
            cx,
            || {
                session
                    .check_replica_resource_seal_source(
                        &state.source,
                        state.channel.owner.observation(),
                    )
                    .map_err(Into::into)
            },
        );
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let Some(mut state) = self.state.take() else {
                    return Poll::Ready(Err(TransportError::Finished));
                };
                Poll::Ready(result.and_then(|()| state.channel.streams.finish()))
            }
        }
    }
}
