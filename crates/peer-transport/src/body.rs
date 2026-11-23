use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use peer_workflows::{ReplicaBodyStep, ReplicaBodyStream, ResourceSession};
use protocol_crypto::DomainIndexKey;
use protocol_types::DomainControlId;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaBodyRequest, ReplicaBodyResponse, ReplicaBodyScope};
use protocol_types::seal::ResourceSealProof;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Kernel, ReplicaInvalidated};

use crate::framing::{FrameWrite, read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

mod fetch;
pub use fetch::{BodyFetch, BodyFetchProgress, FileBodyFetch};

/// Local receive policy and an untrusted file selection, not a file intake.
#[must_use]
pub struct BodyOpening<'c> {
    owner: ConnectionOwner<'c>,
    scope: ReplicaBodyScope,
    maximum_response: usize,
}

/// Single-flight, ordered ciphertext from one exact file selection. The host
/// must still authenticate and publish required objects through its ordinary
/// receiver round; these responses never establish durable body progress.
pub struct BodyClient<'c> {
    channel: Channel<'c, ReplicaBodyScope>,
    maximum_response: usize,
}

#[must_use]
pub struct BodyIncoming<'c> {
    channel: Channel<'c, ReplicaBodyScope>,
}

/// The existing file traversal and collection lease, not an object-ID server.
/// Only the index key is borrowed; network waits never borrow the session.
pub struct BodyServer<'c, 'k> {
    channel: Channel<'c, ReplicaBodyScope>,
    body: ReplicaBodyStream<'k>,
}

#[must_use]
pub struct BodyRequest<'c, 'k> {
    server: BodyServer<'c, 'k>,
    request: ReplicaBodyRequest,
}

/// One local preparation step. Pending owns the same request and stream;
/// schedule it again later without holding a host borrow or doing network IO.
#[must_use]
pub enum BodyPreparation<'c, 'k> {
    Pending(BodyRequest<'c, 'k>),
    Ready(BodyReply<'c, 'k>),
}

struct ReplyState<'c, 'k> {
    server: BodyServer<'c, 'k>,
    frame: FrameWrite,
    invalidated: ReplicaInvalidated,
}

/// At most one prepared object. Each actual write rechecks the original file
/// qualification, namespace and lease through a short, read-only host borrow.
/// Dropping this owner resets the network stream and schedules lease cleanup.
#[must_use]
pub struct BodyReply<'c, 'k> {
    state: Option<ReplyState<'c, 'k>>,
}

impl DeviceConnection {
    pub fn begin_body(
        &self,
        kernel: &Kernel,
        scope: ReplicaBodyScope,
        maximum_response_bytes: usize,
    ) -> Result<BodyOpening<'_>, TransportError> {
        ConnectionOwner::Borrowed(self).begin_body(kernel, scope, maximum_response_bytes)
    }
}

impl<'c> ConnectionOwner<'c> {
    pub(crate) fn begin_body(
        self,
        kernel: &Kernel,
        scope: ReplicaBodyScope,
        maximum_response_bytes: usize,
    ) -> Result<BodyOpening<'c>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(BodyOpening {
            owner: self,
            scope,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> BodyOpening<'c> {
    /// Sending a selection does not acknowledge a peer's output qualification.
    pub async fn open(self) -> Result<BodyClient<'c>, TransportError> {
        Ok(BodyClient {
            channel: Channel::open(self.owner, self.scope).await?,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> BodyIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaBodyScope>) -> Self {
        Self { channel }
    }

    pub fn scope(&self) -> &ReplicaBodyScope {
        &self.channel.scope
    }

    /// Use the original view and body service, including historical disclosure,
    /// exact version, index-key, object recovery, namespace and lease checks.
    pub fn qualify<'k, R: Repository>(
        self,
        session: &mut ResourceSession<R>,
        objects: &mut impl ObjectRepository,
        index: &'k DomainIndexKey,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<BodyServer<'c, 'k>, TransportError> {
        let channel = self.channel;
        let connection = channel.owner.observation();
        let view = session.kernel()?.open_replica_view(
            channel.owner.session(),
            connection,
            channel.scope.target,
            proofs,
        )?;
        let body = session.open_replica_body(
            objects,
            view,
            connection,
            channel.scope.version,
            index,
            channel.scope.selection.clone(),
        )?;
        Ok(BodyServer { channel, body })
    }
}

impl<'c> BodyClient<'c> {
    /// Consuming the client makes half-frame cancellation terminal. Replies
    /// can never be correlated with a later request or a different selection.
    pub async fn next(self) -> Result<(Self, ReplicaBodyResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.request_while(ReplicaBodyRequest::Next, invalidated)
            .await
    }

    /// A forward-only hint inside this stream's original fixed selection.
    /// The receiver must still authenticate and publish the returned object.
    pub async fn at(self, ordinal: u64) -> Result<(Self, ReplicaBodyResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.request_while(ReplicaBodyRequest::At { ordinal }, invalidated)
            .await
    }

    pub(crate) async fn request_while(
        mut self,
        request: ReplicaBodyRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaBodyResponse), TransportError> {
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
        let response = ReplicaBodyResponse::from_canonical_bytes(&bytes)?;
        Ok((self, response))
    }

    /// FIN only ends this transport stream, not a receiver's durable operation.
    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c, 'k> BodyServer<'c, 'k> {
    pub async fn receive(mut self) -> Result<Option<BodyRequest<'c, 'k>>, TransportError> {
        let Some(bytes) = self
            .channel
            .owner
            .while_current(
                self.body.invalidated(),
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaBodyRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        let request = ReplicaBodyRequest::from_canonical_bytes(&bytes)?;
        Ok(Some(BodyRequest {
            server: self,
            request,
        }))
    }
}

impl<'c, 'k> BodyRequest<'c, 'k> {
    /// Authenticate at most one selected object; no network wait or extra
    /// object lookup bypasses the service's original bounded-step traversal.
    pub fn prepare_reply<R: Repository>(
        mut self,
        session: &ResourceSession<R>,
        objects: &impl ObjectRepository,
    ) -> Result<BodyPreparation<'c, 'k>, TransportError> {
        let response = match session.read_replica_body(
            objects,
            self.server.channel.owner.observation(),
            &mut self.server.body,
            self.request,
        )? {
            ReplicaBodyStep::Skipped => return Ok(BodyPreparation::Pending(self)),
            ReplicaBodyStep::Object(object) => ReplicaBodyResponse::Object(Box::new(object)),
            ReplicaBodyStep::Complete => ReplicaBodyResponse::Complete,
        };
        Ok(BodyPreparation::Ready(BodyReply {
            state: Some(ReplyState {
                invalidated: self.server.body.invalidated(),
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
            }),
        }))
    }
}

impl<'c, 'k> BodyReply<'c, 'k> {
    /// Recheck even a completion response and every flow-control resumption.
    /// Already queued bytes cannot be recalled; no old reply can resume after
    /// failure. A borrowed poll_fn alone does not drop this owner on cancellation.
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        objects: &impl ObjectRepository,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BodyServer<'c, 'k>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let owner = &state.server.channel.owner;
        let body = &state.server.body;
        // Invalidation must wake flow-controlled output so its
        // ordinary service qualification can reject and consume the owner.
        let _ = Pin::new(&mut state.invalidated).poll(cx).is_ready();
        match state
            .frame
            .poll_send(&mut state.server.channel.streams.send, cx, || {
                session
                    .check_replica_body_stream(objects, owner.observation(), body)
                    .map_err(Into::into)
            }) {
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
