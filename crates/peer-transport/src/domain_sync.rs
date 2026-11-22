use std::future::Future;

use protocol_types::AccessDomainId;
use protocol_types::codec::WireValue;
use protocol_types::replication::{DomainSyncRequest, DomainSyncResponse, ReplicaStreamScope};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::{DeviceSession, Kernel};

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

#[must_use]
pub struct DomainSyncOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    maximum_response: usize,
}

/// Non-cloneable client handle for RBSR domain synchronization over a qualified
/// `DeviceConnection`.
///
/// ```compile_fail
/// use peer_transport::DomainSyncClient;
/// fn copy<'c>(client: &DomainSyncClient<'c>) -> DomainSyncClient<'c> { client.clone() }
/// ```
#[must_use]
pub struct DomainSyncClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    maximum_response: usize,
}

#[must_use]
pub struct DomainSyncIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

#[must_use]
pub struct DomainSyncServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

#[must_use]
pub struct DomainSyncIncomingRequest<'c> {
    server: DomainSyncServer<'c>,
    request: DomainSyncRequest,
}

#[must_use]
pub struct DomainSyncResponder<'c> {
    server: DomainSyncServer<'c>,
}

impl DeviceConnection {
    pub fn begin_domain_sync(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<DomainSyncOpening<'_>, TransportError> {
        ConnectionOwner::Borrowed(self).begin_domain_sync(kernel, domain, maximum_response_bytes)
    }
}

impl<'c> ConnectionOwner<'c> {
    pub(crate) fn begin_domain_sync(
        self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<DomainSyncOpening<'c>, TransportError> {
        kernel.check_replica_domain_sync_scope(self.session(), self.observation(), domain)?;
        Ok(DomainSyncOpening {
            owner: self,
            domain,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> DomainSyncOpening<'c> {
    pub async fn open(self) -> Result<DomainSyncClient<'c>, TransportError> {
        Ok(DomainSyncClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::DomainSync(self.domain)).await?,
            domain: self.domain,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> DomainSyncClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn session(&self) -> &DeviceSession {
        self.channel.owner.session()
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.channel.owner.observation()
    }

    pub fn exchange(
        mut self,
        kernel: &Kernel,
        request: &DomainSyncRequest,
    ) -> impl Future<Output = Result<(Self, DomainSyncResponse), TransportError>> + Send + use<'c>
    {
        let check = kernel.check_replica_domain_sync_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
        );
        let frame = request.to_canonical_bytes();
        async move {
            check?;
            let invalidated = self.channel.owner.session().invalidated();
            let bytes = self
                .channel
                .exchange_frame(&frame, self.maximum_response, invalidated)
                .await?;
            Ok((self, DomainSyncResponse::from_canonical_bytes(&bytes)?))
        }
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> DomainSyncIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, domain: AccessDomainId) -> Self {
        Self { channel, domain }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<DomainSyncServer<'c>, TransportError> {
        kernel.check_replica_domain_sync_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
        )?;
        Ok(DomainSyncServer {
            channel: self.channel,
            domain: self.domain,
        })
    }
}

impl<'c> DomainSyncServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub async fn receive(
        mut self,
    ) -> Result<Option<DomainSyncIncomingRequest<'c>>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(bytes) = self
            .channel
            .owner
            .while_current(
                invalidated,
                read_frame(
                    &mut self.channel.streams.recv,
                    DomainSyncRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        let request = DomainSyncRequest::from_canonical_bytes(&bytes)?;
        Ok(Some(DomainSyncIncomingRequest {
            server: self,
            request,
        }))
    }
}

impl<'c> DomainSyncIncomingRequest<'c> {
    pub fn request(&self) -> &DomainSyncRequest {
        &self.request
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<DomainSyncIncomingRequest<'c>, TransportError> {
        kernel.check_replica_domain_sync_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.domain,
        )?;
        Ok(self)
    }

    pub fn split(self) -> (DomainSyncResponder<'c>, DomainSyncRequest) {
        (
            DomainSyncResponder {
                server: self.server,
            },
            self.request,
        )
    }
}

impl<'c> DomainSyncResponder<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.server.domain
    }

    pub fn session(&self) -> &DeviceSession {
        self.server.channel.owner.session()
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.server.channel.owner.observation()
    }

    pub fn respond(
        mut self,
        kernel: &Kernel,
        response: &DomainSyncResponse,
    ) -> impl Future<Output = Result<DomainSyncServer<'c>, TransportError>> + Send + use<'c> {
        let check = kernel.check_replica_domain_sync_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.domain,
        );
        let frame = response.to_canonical_bytes();
        async move {
            check?;
            let invalidated = self.server.channel.owner.session().invalidated();
            self.server
                .channel
                .owner
                .while_current(invalidated, async {
                    write_frame(&mut self.server.channel.streams.send, &frame).await
                })
                .await?;
            Ok(self.server)
        }
    }
}
