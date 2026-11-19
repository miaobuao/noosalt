use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{Builder, Connection, Incoming, Side, VarInt};
use iroh::{Endpoint, EndpointAddr};
use protocol_types::EndpointId;
use protocol_types::replication::SessionRole;
use replica_kernel::RuleError;
use replica_kernel::replication::AuthenticatedConnection;

use crate::{ALPN, INVITATION_ALPN, PAIRING_ALPN, TransportError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportProtocol {
    Replication,
    Pairing,
    Invitation,
}

/// A dedicated endpoint. There is deliberately no constructor accepting an
/// arbitrary endpoint/connection pair or a caller-supplied connection role.
pub struct TransportEndpoint {
    endpoint: Endpoint,
}

impl TransportEndpoint {
    /// The host selects keys, discovery and relay policy; the adapter selects
    /// the supported protocol ALPNs. This does not initialize or trust any device identity.
    pub async fn bind(builder: Builder) -> Result<Self, TransportError> {
        Ok(Self {
            endpoint: builder
                .alpns(vec![
                    ALPN.to_vec(),
                    PAIRING_ALPN.to_vec(),
                    INVITATION_ALPN.to_vec(),
                ])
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

    /// Wait until at least one home relay / transport path is online.
    pub async fn online(&self) {
        self.endpoint.online().await
    }

    /// Wait for the full TLS handshake; 0-RTT and half-handshaken observations
    /// are not accepted. Schedule the returned watcher before using the link.
    pub async fn connect(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, ALPN).await
    }

    pub async fn connect_pairing(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, PAIRING_ALPN).await
    }

    pub async fn connect_invitation(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, INVITATION_ALPN).await
    }

    async fn connect_with_alpn(
        &self,
        peer: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let connection = self
            .endpoint
            .connect(peer, alpn)
            .await
            .map_err(TransportError::Connect)?;
        TransportConnection::observe(self.id(), connection)
    }

    /// Receive one untrusted attempt without waiting for its TLS handshake.
    /// Finish each owned attempt independently of subsequent receives. None
    /// means the endpoint is closed. No attempt is removed until Ready.
    pub async fn accept_incoming(&self) -> Option<TransportIncoming> {
        self.endpoint
            .accept()
            .await
            .map(|incoming| TransportIncoming {
                incoming,
                local: self.id(),
            })
    }

    /// Receive and finish one TLS handshake. Hosts accepting concurrent peers
    /// use accept_incoming and schedule each finish independently instead.
    /// A failed handshake leaves the endpoint available for later attempts.
    pub async fn accept(
        &self,
    ) -> Result<Option<(TransportConnection, ConnectionWatcher)>, TransportError> {
        let Some(incoming) = self.accept_incoming().await else {
            return Ok(None);
        };
        incoming.finish().await.map(Some)
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// An owned, untrusted incoming attempt. Only a completed TLS gate produces a
/// transport observation; device and resource qualification remain separate.
/// The host can keep accepting while independently finishing other attempts;
/// no task or handshake concurrency policy is installed by this owner.
#[must_use = "finish the handshake or drop to refuse the incoming attempt"]
pub struct TransportIncoming {
    incoming: Incoming,
    local: EndpointId,
}

impl TransportIncoming {
    /// Complete TLS through the same ALPN and observation path as connect.
    /// Schedule the returned watcher before using the connection. Dropping
    /// an unstarted finish refuses the attempt, as dropping this owner does.
    pub async fn finish(self) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let connection = self.incoming.await.map_err(TransportError::Accept)?;
        TransportConnection::observe(self.local, connection)
    }
}

/// One actual TLS connection and its one non-cloneable kernel observation.
/// Dropping it closes both, even if in-flight streams still exist.
///
/// ```compile_fail
/// use peer_transport::TransportConnection;
/// fn copy(link: &TransportConnection) -> TransportConnection { link.clone() }
/// ```
pub struct TransportConnection {
    pub(crate) connection: Connection,
    local: EndpointId,
    protocol: TransportProtocol,
    observation: AuthenticatedConnection,
}

impl TransportConnection {
    fn observe(
        local: EndpointId,
        connection: Connection,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let alpn = connection.alpn();
        let protocol = if alpn == ALPN {
            TransportProtocol::Replication
        } else if alpn == PAIRING_ALPN {
            TransportProtocol::Pairing
        } else if alpn == INVITATION_ALPN {
            TransportProtocol::Invitation
        } else {
            connection.close(VarInt::from_u32(0), b"");
            return Err(TransportError::WrongProtocol);
        };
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
            protocol,
            observation,
        };
        // Notice a closure already visible before the watcher is polled.
        transport.observation();
        Ok((transport, watcher))
    }

    pub fn protocol(&self) -> TransportProtocol {
        self.protocol
    }

    pub fn local_endpoint(&self) -> EndpointId {
        self.local
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        EndpointId::from_bytes(*self.connection.remote_id().as_bytes())
    }

    /// Best-effort peer UDP socket addresses observed on this connection; purely a
    /// transport routing hint, never a peer identity or authorization claim.
    pub fn remote_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.connection
            .paths()
            .into_iter()
            .filter_map(|path| match path.remote_addr() {
                iroh::TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            })
            .collect()
    }

    /// Best-effort transport addresses (direct IPs and relay URLs) observed on this connection.
    pub fn remote_transport_addrs(&self) -> Vec<iroh::TransportAddr> {
        self.connection
            .paths()
            .into_iter()
            .map(|path| path.remote_addr().clone())
            .collect()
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

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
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
