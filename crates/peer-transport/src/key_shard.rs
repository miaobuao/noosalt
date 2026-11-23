use std::future::Future;
use std::task::{Context, Poll};

use peer_workflows::ResourceSession;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaKeyShardRequest, ReplicaStreamScope};
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::replication::ReplicaKeyShardResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{Kernel, ReplicaDomainControlView, ReplicaInvalidated};

use crate::framing::FrameWrite;
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum KeyShardFetchProgress {
    NeedsNetwork(ReplicaKeyShardRequest),
    Installed {
        distribution: ObjectId,
        shard_index: u32,
    },
    Unavailable(ReplicaKeyShardRequest),
    Complete,
}

#[must_use]
pub struct KeyShardOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    maximum_response: usize,
}

/// One single-flight stream for verified sharded key-distribution inclusion proofs.
pub struct KeyShardClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    maximum_response: usize,
}

#[must_use]
pub struct KeyShardIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

pub struct KeyShardServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    view: ReplicaDomainControlView,
}

#[must_use]
pub struct KeyShardRequest<'c> {
    server: KeyShardServer<'c>,
    request: ReplicaKeyShardRequest,
}

struct ReplyState<'c> {
    server: KeyShardServer<'c>,
    frame: FrameWrite,
    invalidated: ReplicaInvalidated,
}

/// A prepared response is requalified on every write, including after backpressure.
#[must_use]
pub struct KeyShardReply<'c> {
    state: Option<ReplyState<'c>>,
}

impl DeviceConnection {
    /// Authenticated device peers can request their own shard proofs for a domain.
    pub fn begin_key_shard(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<KeyShardOpening<'_>, TransportError> {
        kernel.check_device_session(self.session(), self.observation())?;
        Ok(KeyShardOpening {
            owner: ConnectionOwner::Borrowed(self),
            domain,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> KeyShardOpening<'c> {
    pub async fn open(self) -> Result<KeyShardClient<'c>, TransportError> {
        Ok(KeyShardClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::KeyShard(self.domain)).await?,
            domain: self.domain,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> KeyShardIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, domain: AccessDomainId) -> Self {
        Self { channel, domain }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn qualify<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<KeyShardServer<'c>, TransportError> {
        let owner = &self.channel.owner;
        let view = session.open_replica_domain_control(
            owner.session(),
            owner.observation(),
            self.domain,
        )?;
        Ok(KeyShardServer {
            channel: self.channel,
            view,
        })
    }
}

impl<'c> KeyShardClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub async fn exchange(
        self,
        request: ReplicaKeyShardRequest,
    ) -> Result<(Self, ReplicaKeyShardResponse), TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.exchange_while(request, invalidated).await
    }

    pub(crate) async fn exchange_while(
        mut self,
        request: ReplicaKeyShardRequest,
        invalidated: impl Future<Output = ()>,
    ) -> Result<(Self, ReplicaKeyShardResponse), TransportError> {
        let bytes = self
            .channel
            .exchange_frame(
                &request.to_canonical_bytes(),
                self.maximum_response,
                invalidated,
            )
            .await?;
        let response = ReplicaKeyShardResponse::from_canonical_bytes(&bytes)?;
        if !response.matches_request(request) {
            return Err(TransportError::UnexpectedReply);
        }
        Ok((self, response))
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> KeyShardServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.view.domain()
    }

    pub async fn receive(mut self) -> Result<Option<KeyShardRequest<'c>>, TransportError> {
        let invalidated = self.view.invalidated();
        let Some(bytes) = self
            .channel
            .receive_frame(ReplicaKeyShardRequest::MAX_ENCODED_LEN, invalidated)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(KeyShardRequest {
            request: ReplicaKeyShardRequest::from_canonical_bytes(&bytes)?,
            server: self,
        }))
    }
}

impl<'c> KeyShardRequest<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.server.domain()
    }

    pub fn command(&self) -> ReplicaKeyShardRequest {
        self.request
    }

    pub fn prepare_reply<R: Repository>(
        self,
        session: &ResourceSession<R>,
    ) -> Result<KeyShardReply<'c>, TransportError> {
        let owner = &self.server.channel.owner;
        let connection = owner.observation();
        let response =
            session.replica_key_shard_response(&self.server.view, connection, self.request)?;
        session
            .kernel()?
            .check_replica_domain_control_view(&self.server.view, connection)?;
        let invalidated = self.server.view.invalidated();
        Ok(KeyShardReply {
            state: Some(ReplyState {
                server: self.server,
                frame: FrameWrite::new(response.to_canonical_bytes()),
                invalidated,
            }),
        })
    }
}

impl<'c> KeyShardReply<'c> {
    pub fn poll_send<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<KeyShardServer<'c>, TransportError>> {
        let Some(state) = self.state.as_mut() else {
            return Poll::Ready(Err(TransportError::Finished));
        };
        let check = || -> Result<(), TransportError> {
            let connection = state.server.channel.owner.observation();
            session
                .kernel()?
                .check_replica_domain_control_view(&state.server.view, connection)?;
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
