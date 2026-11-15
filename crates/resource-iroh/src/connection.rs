use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{Builder, Connection, Side, VarInt};
use iroh::{Endpoint, EndpointAddr};
use resource_core::RuleError;
use resource_core::replication::AuthenticatedConnection;
use resource_types::EndpointId;
use resource_types::replication::SessionRole;

use crate::{ALPN, TransportError};

/// A dedicated endpoint. There is deliberately no constructor accepting an
/// arbitrary endpoint/connection pair or a caller-supplied connection role.
pub struct TransportEndpoint {
    endpoint: Endpoint,
}

impl TransportEndpoint {
    /// The host selects keys, discovery and relay policy; the adapter selects
    /// the sole ALPN. This does not initialize or trust any device identity.
    pub async fn bind(builder: Builder) -> Result<Self, TransportError> {
        Ok(Self {
            endpoint: builder
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .map_err(TransportError::Bind)?,
        })
    }

    pub fn id(&self) -> EndpointId {
        EndpointId::from_bytes(*self.endpoint.id().as_bytes())
    }

    /// Routing hints, not a trusted device announcement or permission.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Wait for the full TLS handshake; 0-RTT and half-handshaken observations
    /// are not accepted. Schedule the returned watcher before using the link.
    pub async fn connect(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let connection = self
            .endpoint
            .connect(peer, ALPN)
            .await
            .map_err(TransportError::Connect)?;
        self.observe(connection)
    }

    /// None means the endpoint was closed. One failed incoming handshake does
    /// not close the endpoint or prevent accepting a later connection.
    pub async fn accept(
        &self,
    ) -> Result<Option<(TransportConnection, ConnectionWatcher)>, TransportError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let connection = incoming.await.map_err(TransportError::Accept)?;
        self.observe(connection).map(Some)
    }

    fn observe(
        &self,
        connection: Connection,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        if connection.alpn() != ALPN {
            connection.close(VarInt::from_u32(0), b"");
            return Err(TransportError::WrongProtocol);
        }
        let local = self.id();
        let observation = AuthenticatedConnection::new(
            local,
            EndpointId::from_bytes(*connection.remote_id().as_bytes()),
            role(&connection),
        );
        let guard = observation.close_on_drop();
        let closed = connection.weak_handle().closed();
        let watcher = ConnectionWatcher {
            task: Box::pin(async move {
                let _guard = guard;
                closed.await;
            }),
        };
        let transport = TransportConnection {
            connection,
            local,
            observation,
        };
        // Notice a closure already visible before the watcher is polled.
        transport.observation();
        Ok((transport, watcher))
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// One actual TLS connection and its one non-cloneable kernel observation.
/// Dropping it closes both, even if in-flight streams still exist.
///
/// ```compile_fail
/// use resource_iroh::TransportConnection;
/// fn copy(link: &TransportConnection) -> TransportConnection { link.clone() }
/// ```
pub struct TransportConnection {
    pub(crate) connection: Connection,
    local: EndpointId,
    observation: AuthenticatedConnection,
}

impl TransportConnection {
    pub fn local_endpoint(&self) -> EndpointId {
        self.local
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        EndpointId::from_bytes(*self.connection.remote_id().as_bytes())
    }

    pub fn role(&self) -> SessionRole {
        role(&self.connection)
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        if self.connection.close_reason().is_some() {
            drop(self.observation.close_on_drop());
        }
        &self.observation
    }

    /// End owned network work when either original lifetime closes. Watcher
    /// cancellation can revoke the observation while QUIC is still alive.
    /// This is cancellation, not an identity/control watch or authorization.
    pub(crate) async fn while_open<T>(
        &self,
        operation: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.while_current(std::future::pending(), operation).await
    }

    /// Keep physical-close diagnostics first and scope invalidation before
    /// new network work. The weak signal cancels, never grants authority.
    pub(crate) async fn while_current<T>(
        &self,
        invalidated: impl Future<Output = ()>,
        operation: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        let closed = self.connection.weak_handle().closed();
        let observed = self.observation().closed();
        tokio::select! {
            biased;
            closed = closed => {
                self.observation();
                Err(closed.map_or(
                    TransportError::Finished,
                    |closed| TransportError::Connection(closed.reason),
                ))
            }
            () = observed => Err(RuleError::StaleGeneration.into()),
            () = invalidated => Err(RuleError::StaleGeneration.into()),
            result = operation => result,
        }
    }

    /// Local cancellation, not a receipt for delivered application data.
    pub fn close(&mut self) {
        self.observation.close();
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

impl Drop for TransportConnection {
    fn drop(&mut self) {
        self.close();
    }
}

/// A weak, runtime-independent closure future. It holds neither a strong
/// transport handle nor a kernel borrow. Dropping it, including before its
/// first poll, closes the original observation; no task is silently detached.
#[must_use = "schedule this watcher; dropping it revokes the connection observation"]
pub struct ConnectionWatcher {
    task: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
}

impl Future for ConnectionWatcher {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.task.as_mut().poll(cx)
    }
}

fn role(connection: &Connection) -> SessionRole {
    match connection.side() {
        Side::Client => SessionRole::Initiator,
        Side::Server => SessionRole::Responder,
    }
}
