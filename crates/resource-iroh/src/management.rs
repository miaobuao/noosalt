use futures_util::future::Either;
use resource_core::replication::{ManagementSubmitRequest, ManagementSubmitResponse};
use resource_core::{DeviceSession, Kernel, RuleError};
use resource_types::codec::WireValue;
use resource_types::control::ControlScope;
use resource_types::replication::ReplicaStreamScope;

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

#[must_use]
pub struct ManagementOpening<'c> {
    owner: ConnectionOwner<'c>,
    scope: ControlScope,
    maximum_response: usize,
}

/// Non-cloneable client handle for single-writer control submission over a live
/// `DeviceConnection`.
///
/// ```compile_fail
/// use resource_iroh::ManagementClient;
/// fn copy<'c>(client: &ManagementClient<'c>) -> ManagementClient<'c> { client.clone() }
/// ```
#[must_use]
pub struct ManagementClient<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    scope: ControlScope,
    maximum_response: usize,
}

#[must_use]
pub struct ManagementIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    scope: ControlScope,
}

#[must_use]
pub struct ManagementServer<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    scope: ControlScope,
}

#[must_use]
pub struct ManagementRequest<'c> {
    server: ManagementServer<'c>,
    request: ManagementSubmitRequest,
}

#[must_use]
pub struct ManagementResponder<'c> {
    server: ManagementServer<'c>,
}

impl DeviceConnection {
    pub fn begin_management_request(
        &self,
        kernel: &Kernel,
        scope: ControlScope,
        maximum_response_bytes: usize,
    ) -> Result<ManagementOpening<'_>, TransportError> {
        kernel.check_replica_management_scope(self.session(), self.observation(), scope)?;
        Ok(ManagementOpening {
            owner: ConnectionOwner::Borrowed(self),
            scope,
            maximum_response: maximum_response_bytes,
        })
    }
}

impl<'c> ManagementOpening<'c> {
    pub async fn open(self) -> Result<ManagementClient<'c>, TransportError> {
        Ok(ManagementClient {
            channel: Channel::open(
                self.owner,
                ReplicaStreamScope::ManagementRequest(self.scope),
            )
            .await?,
            scope: self.scope,
            maximum_response: self.maximum_response,
        })
    }
}

impl<'c> ManagementClient<'c> {
    pub fn scope(&self) -> ControlScope {
        self.scope
    }

    pub async fn submit(
        mut self,
        kernel: &Kernel,
        request: &ManagementSubmitRequest,
    ) -> Result<ManagementSubmitResponse, TransportError> {
        let request_scope = match request {
            ManagementSubmitRequest::User(req) => req.body.scope,
            ManagementSubmitRequest::Domain { request, .. } => request.body.scope,
        };
        if request_scope != self.scope {
            return Err(TransportError::Rule(RuleError::WrongScope));
        }
        kernel.check_replica_management_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.scope,
        )?;
        let invalidated = self.channel.owner.session().invalidated();
        let bytes = self
            .channel
            .exchange_frame(
                &request.to_canonical_bytes(),
                self.maximum_response,
                invalidated,
            )
            .await?;
        self.channel.streams.finish()?;
        Ok(ManagementSubmitResponse::from_canonical_bytes(&bytes)?)
    }
}

impl<'c> ManagementIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, scope: ControlScope) -> Self {
        Self { channel, scope }
    }

    pub fn scope(&self) -> ControlScope {
        self.scope
    }

    pub fn qualify(self, kernel: &Kernel) -> Result<ManagementServer<'c>, TransportError> {
        kernel.check_replica_management_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.scope,
        )?;
        Ok(ManagementServer {
            channel: self.channel,
            scope: self.scope,
        })
    }
}

impl<'c> ManagementServer<'c> {
    pub fn scope(&self) -> ControlScope {
        self.scope
    }

    pub async fn receive(
        mut self,
        kernel: &Kernel,
        maximum_request_bytes: usize,
    ) -> Result<ManagementRequest<'c>, TransportError> {
        kernel.check_replica_management_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.scope,
        )?;
        let invalidated = self.channel.owner.session().invalidated();
        let bytes = self
            .channel
            .owner
            .transport
            .while_current(invalidated, async {
                read_frame(&mut self.channel.streams.recv, maximum_request_bytes)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        let request = ManagementSubmitRequest::from_canonical_bytes(&bytes)?;
        let request_scope = match &request {
            ManagementSubmitRequest::User(req) => req.body.scope,
            ManagementSubmitRequest::Domain { request, .. } => request.body.scope,
        };
        if request_scope != self.scope {
            return Err(TransportError::Rule(RuleError::WrongScope));
        }
        kernel.check_replica_management_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.scope,
        )?;
        Ok(ManagementRequest {
            server: self,
            request,
        })
    }
}

impl<'c> ManagementRequest<'c> {
    pub fn request(&self) -> &ManagementSubmitRequest {
        &self.request
    }

    pub fn split(self) -> (ManagementResponder<'c>, ManagementSubmitRequest) {
        (
            ManagementResponder {
                server: self.server,
            },
            self.request,
        )
    }
}

impl<'c> ManagementResponder<'c> {
    pub fn session(&self) -> &DeviceSession {
        self.server.channel.owner.session()
    }

    pub fn observation(&self) -> &resource_core::replication::AuthenticatedConnection {
        self.server.channel.owner.observation()
    }

    pub async fn respond(
        mut self,
        kernel: &Kernel,
        response: &ManagementSubmitResponse,
    ) -> Result<(), TransportError> {
        kernel.check_replica_management_response(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.scope,
            response,
        )?;
        let invalidated = if matches!(response, ManagementSubmitResponse::AcceptedUser(_)) {
            Either::Right(std::future::pending())
        } else {
            Either::Left(self.server.channel.owner.session().invalidated())
        };
        let frame = response.to_canonical_bytes();
        self.server
            .channel
            .owner
            .transport
            .while_current(invalidated, async {
                write_frame(&mut self.server.channel.streams.send, &frame).await?;
                self.server.channel.streams.finish()?;
                Ok(())
            })
            .await
    }
}
