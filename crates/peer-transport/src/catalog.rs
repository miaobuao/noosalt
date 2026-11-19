use std::future::Future;

use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaStreamScope;
use protocol_types::{AccessDomainId, UserId};
use replica_kernel::replication::{
    AuthenticatedConnection, ReplicaDomainCatalogRequest, ReplicaDomainCatalogResponse,
    ReplicaUserCatalogRequest, ReplicaUserCatalogResponse,
};
use replica_kernel::{DeviceSession, Kernel};

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

#[must_use]
pub struct UserCatalogOpening<'c> {
    owner: ConnectionOwner<'c>,
    user: UserId,
    maximum_response: usize,
}

/// Non-cloneable client handle for querying same-user domain genesis anchors
/// over a qualified `DeviceConnection`.
///
/// ```compile_fail
/// use peer_transport::UserCatalogClient;
/// fn copy<'c>(client: &UserCatalogClient<'c>) -> UserCatalogClient<'c> { client.clone() }
/// ```
#[must_use]
pub struct UserCatalogClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    user: UserId,
    maximum_response: usize,
}

#[must_use]
pub struct UserCatalogIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    user: UserId,
}

#[must_use]
pub struct UserCatalogServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    user: UserId,
}

#[must_use]
pub struct UserCatalogRequest<'c> {
    server: UserCatalogServer<'c>,
    request: ReplicaUserCatalogRequest,
}

#[must_use]
pub struct UserCatalogResponder<'c> {
    server: UserCatalogServer<'c>,
}

#[must_use]
pub struct DomainCatalogOpening<'c> {
    owner: ConnectionOwner<'c>,
    domain: AccessDomainId,
    maximum_response: usize,
}

/// Non-cloneable client handle for querying peer-disclosed resources in a
/// qualified `AccessDomain`.
///
/// ```compile_fail
/// use peer_transport::DomainCatalogClient;
/// fn copy<'c>(client: &DomainCatalogClient<'c>) -> DomainCatalogClient<'c> { client.clone() }
/// ```
#[must_use]
pub struct DomainCatalogClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
    maximum_response: usize,
}

#[must_use]
pub struct DomainCatalogIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

#[must_use]
pub struct DomainCatalogServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    domain: AccessDomainId,
}

#[must_use]
pub struct DomainCatalogRequest<'c> {
    server: DomainCatalogServer<'c>,
    request: ReplicaDomainCatalogRequest,
}

#[must_use]
pub struct DomainCatalogResponder<'c> {
    server: DomainCatalogServer<'c>,
}

impl DeviceConnection {
    pub fn begin_user_catalog(
        &self,
        kernel: &Kernel,
        user: UserId,
        maximum_response_bytes: usize,
    ) -> Result<UserCatalogOpening<'_>, TransportError> {
        kernel.check_replica_user_catalog_scope(self.session(), self.observation(), user)?;
        Ok(UserCatalogOpening {
            owner: ConnectionOwner::Borrowed(self),
            user,
            maximum_response: maximum_response_bytes,
        })
    }

    pub fn begin_domain_catalog(
        &self,
        kernel: &Kernel,
        domain: AccessDomainId,
        maximum_response_bytes: usize,
    ) -> Result<DomainCatalogOpening<'_>, TransportError> {
        kernel.check_replica_domain_catalog_scope(self.session(), self.observation(), domain)?;
        Ok(DomainCatalogOpening {
            owner: ConnectionOwner::Borrowed(self),
            domain,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> UserCatalogOpening<'c> {
    pub async fn open(self) -> Result<UserCatalogClient<'c>, TransportError> {
        Ok(UserCatalogClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::UserCatalog(self.user)).await?,
            user: self.user,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> UserCatalogClient<'c> {
    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn page(
        mut self,
        kernel: &Kernel,
        after: Option<AccessDomainId>,
    ) -> impl Future<Output = Result<(Self, ReplicaUserCatalogResponse), TransportError>> + Send + use<'c>
    {
        let check = kernel.check_replica_user_catalog_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.user,
        );
        let frame = ReplicaUserCatalogRequest::Page { after }.to_canonical_bytes();
        async move {
            check?;
            let invalidated = self.channel.owner.session().invalidated();
            let bytes = self
                .channel
                .exchange_frame(&frame, self.maximum_response, invalidated)
                .await?;
            Ok((
                self,
                ReplicaUserCatalogResponse::from_canonical_bytes(&bytes)?,
            ))
        }
    }

    pub async fn list_all(
        mut self,
        kernel: &Kernel,
    ) -> Result<ReplicaUserCatalogResponse, TransportError> {
        let mut domains = Vec::new();
        let mut after = None;
        loop {
            let (next_self, page) = self.page(kernel, after).await?;
            self = next_self;
            let has_more = page.has_more;
            if has_more && page.domains.is_empty() {
                return Err(TransportError::WrongProtocol);
            }
            if let (Some(prev), Some(first), Some(last)) =
                (after, page.domains.first(), page.domains.last())
                && (first.domain <= prev || last.domain <= prev)
            {
                return Err(TransportError::WrongProtocol);
            }
            after = page.domains.last().map(|anchor| anchor.domain);
            domains.extend(page.domains);
            if !has_more {
                break;
            }
        }
        self.finish()?;
        Ok(ReplicaUserCatalogResponse {
            domains,
            has_more: false,
        })
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> UserCatalogIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, user: UserId) -> Self {
        Self { channel, user }
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<UserCatalogServer<'c>, TransportError> {
        kernel.check_replica_user_catalog_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.user,
        )?;
        Ok(UserCatalogServer {
            channel: self.channel,
            user: self.user,
        })
    }
}

impl<'c> UserCatalogServer<'c> {
    pub fn user(&self) -> UserId {
        self.user
    }

    pub async fn receive(mut self) -> Result<Option<UserCatalogRequest<'c>>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(bytes) = self
            .channel
            .owner
            .transport
            .while_current(
                invalidated,
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaUserCatalogRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        let request = ReplicaUserCatalogRequest::from_canonical_bytes(&bytes)?;
        Ok(Some(UserCatalogRequest {
            server: self,
            request,
        }))
    }
}

impl<'c> UserCatalogRequest<'c> {
    pub fn request(&self) -> ReplicaUserCatalogRequest {
        self.request
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<UserCatalogRequest<'c>, TransportError> {
        kernel.check_replica_user_catalog_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.user,
        )?;
        Ok(self)
    }

    pub fn split(self) -> (UserCatalogResponder<'c>, ReplicaUserCatalogRequest) {
        (
            UserCatalogResponder {
                server: self.server,
            },
            self.request,
        )
    }
}

impl<'c> UserCatalogResponder<'c> {
    pub fn user(&self) -> UserId {
        self.server.user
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
        response: &ReplicaUserCatalogResponse,
    ) -> impl Future<Output = Result<UserCatalogServer<'c>, TransportError>> + Send + use<'c> {
        let check = kernel.check_replica_user_catalog_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.user,
        );
        let frame = response.to_canonical_bytes();
        async move {
            check?;
            let invalidated = self.server.channel.owner.session().invalidated();
            self.server
                .channel
                .owner
                .transport
                .while_current(invalidated, async {
                    write_frame(&mut self.server.channel.streams.send, &frame).await
                })
                .await?;
            Ok(self.server)
        }
    }
}

impl<'c> DomainCatalogOpening<'c> {
    pub async fn open(self) -> Result<DomainCatalogClient<'c>, TransportError> {
        Ok(DomainCatalogClient {
            channel: Channel::open(self.owner, ReplicaStreamScope::DomainCatalog(self.domain))
                .await?,
            domain: self.domain,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> DomainCatalogClient<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn page(
        mut self,
        kernel: &Kernel,
        after: Option<protocol_types::ResourceId>,
    ) -> impl Future<Output = Result<(Self, ReplicaDomainCatalogResponse), TransportError>>
    + Send
    + use<'c> {
        let check = kernel.check_replica_domain_catalog_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
        );
        let frame = ReplicaDomainCatalogRequest::Page { after }.to_canonical_bytes();
        async move {
            check?;
            let invalidated = self.channel.owner.session().invalidated();
            let bytes = self
                .channel
                .exchange_frame(&frame, self.maximum_response, invalidated)
                .await?;
            Ok((
                self,
                ReplicaDomainCatalogResponse::from_canonical_bytes(&bytes)?,
            ))
        }
    }

    pub async fn list_all(
        mut self,
        kernel: &Kernel,
    ) -> Result<ReplicaDomainCatalogResponse, TransportError> {
        let mut resources = Vec::new();
        let mut after = None;
        loop {
            let (next_self, page) = self.page(kernel, after).await?;
            self = next_self;
            let has_more = page.has_more;
            if has_more && page.resources.is_empty() {
                return Err(TransportError::WrongProtocol);
            }
            if let (Some(prev), Some(first), Some(last)) =
                (after, page.resources.first(), page.resources.last())
                && (first.resource <= prev || last.resource <= prev)
            {
                return Err(TransportError::WrongProtocol);
            }
            after = page.resources.last().map(|entry| entry.resource);
            resources.extend(page.resources);
            if !has_more {
                break;
            }
        }
        self.finish()?;
        Ok(ReplicaDomainCatalogResponse {
            resources,
            has_more: false,
        })
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

impl<'c> DomainCatalogIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, domain: AccessDomainId) -> Self {
        Self { channel, domain }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<DomainCatalogServer<'c>, TransportError> {
        kernel.check_replica_domain_catalog_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.domain,
        )?;
        Ok(DomainCatalogServer {
            channel: self.channel,
            domain: self.domain,
        })
    }
}

impl<'c> DomainCatalogServer<'c> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub async fn receive(mut self) -> Result<Option<DomainCatalogRequest<'c>>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(bytes) = self
            .channel
            .owner
            .transport
            .while_current(
                invalidated,
                read_frame(
                    &mut self.channel.streams.recv,
                    ReplicaDomainCatalogRequest::MAX_ENCODED_LEN,
                ),
            )
            .await?
        else {
            self.channel.streams.finish()?;
            return Ok(None);
        };
        let request = ReplicaDomainCatalogRequest::from_canonical_bytes(&bytes)?;
        Ok(Some(DomainCatalogRequest {
            server: self,
            request,
        }))
    }
}

impl<'c> DomainCatalogRequest<'c> {
    pub fn request(&self) -> ReplicaDomainCatalogRequest {
        self.request
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<DomainCatalogRequest<'c>, TransportError> {
        kernel.check_replica_domain_catalog_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.domain,
        )?;
        Ok(self)
    }

    pub fn split(self) -> (DomainCatalogResponder<'c>, ReplicaDomainCatalogRequest) {
        (
            DomainCatalogResponder {
                server: self.server,
            },
            self.request,
        )
    }
}

impl<'c> DomainCatalogResponder<'c> {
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
        response: &ReplicaDomainCatalogResponse,
    ) -> impl Future<Output = Result<DomainCatalogServer<'c>, TransportError>> + Send + use<'c>
    {
        let check = kernel.check_replica_domain_catalog_scope(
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
                .transport
                .while_current(invalidated, async {
                    write_frame(&mut self.server.channel.streams.send, &frame).await
                })
                .await?;
            Ok(self.server)
        }
    }
}
