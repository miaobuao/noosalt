use std::future::Future;

use futures_util::future::Either;
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaStreamScope;
use replica_kernel::replication::{ManagementSubmitRequest, ManagementSubmitResponse};
use replica_kernel::{DeviceSession, Kernel, RuleError};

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
/// use peer_transport::ManagementClient;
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
pub struct UncheckedManagementRequest<'c> {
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

    pub fn submit(
        mut self,
        kernel: &Kernel,
        request: &ManagementSubmitRequest,
    ) -> impl Future<Output = Result<ManagementSubmitResponse, TransportError>> + Send + use<'c>
    {
        let prepared = (|| -> Result<Vec<u8>, TransportError> {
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
            Ok(request.to_canonical_bytes())
        })();
        async move {
            let frame = prepared?;
            let invalidated = self.channel.owner.session().invalidated();
            let bytes = self
                .channel
                .exchange_frame(&frame, self.maximum_response, invalidated)
                .await?;
            self.channel.streams.finish()?;
            Ok(ManagementSubmitResponse::from_canonical_bytes(&bytes)?)
        }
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
        self,
        kernel: &Kernel,
        maximum_request_bytes: usize,
    ) -> Result<ManagementRequest<'c>, TransportError> {
        kernel.check_replica_management_scope(
            self.channel.owner.session(),
            self.channel.owner.observation(),
            self.scope,
        )?;
        self.receive_unverified(maximum_request_bytes)
            .await?
            .qualify(kernel)
    }

    pub async fn receive_unverified(
        mut self,
        maximum_request_bytes: usize,
    ) -> Result<UncheckedManagementRequest<'c>, TransportError> {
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
        Ok(UncheckedManagementRequest {
            server: self,
            request,
        })
    }
}

impl<'c> UncheckedManagementRequest<'c> {
    pub fn qualify(self, kernel: &Kernel) -> Result<ManagementRequest<'c>, TransportError> {
        kernel.check_replica_management_scope(
            self.server.channel.owner.session(),
            self.server.channel.owner.observation(),
            self.server.scope,
        )?;
        Ok(ManagementRequest {
            server: self.server,
            request: self.request,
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

    pub fn observation(&self) -> &replica_kernel::replication::AuthenticatedConnection {
        self.server.channel.owner.observation()
    }

    pub fn respond(
        mut self,
        kernel: &Kernel,
        response: &ManagementSubmitResponse,
    ) -> impl Future<Output = Result<(), TransportError>> + Send + use<'c> {
        let prepared = (|| -> Result<(Vec<u8>, bool), TransportError> {
            kernel.check_replica_management_response(
                self.server.channel.owner.session(),
                self.server.channel.owner.observation(),
                self.server.scope,
                response,
            )?;
            let is_user = matches!(response, ManagementSubmitResponse::AcceptedUser(_));
            Ok((response.to_canonical_bytes(), is_user))
        })();
        async move {
            let (frame, is_user) = prepared?;
            let invalidated = if is_user {
                Either::Right(std::future::pending())
            } else {
                Either::Left(self.server.channel.owner.session().invalidated())
            };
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
}
