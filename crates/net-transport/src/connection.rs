use std::future::Future;
use std::net::SocketAddr;

use iroh::endpoint::{
    Builder, Connection, ConnectionError, Incoming, RecvStream, SendStream, Side, VarInt,
};
use iroh::{Endpoint, EndpointAddr};
use protocol_types::EndpointId;
use protocol_types::replication::SessionRole;

use crate::NetError;

/// An iroh endpoint binding an explicit set of ALPN protocols.
pub struct NetEndpoint {
    endpoint: Endpoint,
}

impl NetEndpoint {
    pub async fn bind_alpns(builder: Builder, alpns: Vec<Vec<u8>>) -> Result<Self, NetError> {
        Ok(Self {
            endpoint: builder.alpns(alpns).bind().await.map_err(NetError::Bind)?,
        })
    }

    pub fn id(&self) -> EndpointId {
        EndpointId::from_bytes(*self.endpoint.id().as_bytes())
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub async fn online(&self) {
        self.endpoint.online().await
    }

    pub async fn connect_alpn(
        &self,
        peer: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<NetConnection, NetError> {
        let connection = self
            .endpoint
            .connect(peer, alpn)
            .await
            .map_err(NetError::Connect)?;
        Ok(NetConnection::from_raw(self.id(), connection))
    }

    pub async fn accept_incoming(&self) -> Option<NetIncoming> {
        self.endpoint.accept().await.map(|incoming| NetIncoming {
            incoming,
            local: self.id(),
        })
    }

    pub async fn accept(&self) -> Result<Option<NetConnection>, NetError> {
        let Some(incoming) = self.accept_incoming().await else {
            return Ok(None);
        };
        incoming.finish().await.map(Some)
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }

    pub fn inner(&self) -> &Endpoint {
        &self.endpoint
    }
}

#[must_use = "finish the handshake or drop to refuse the incoming attempt"]
pub struct NetIncoming {
    incoming: Incoming,
    local: EndpointId,
}

impl NetIncoming {
    pub async fn finish(self) -> Result<NetConnection, NetError> {
        let connection = self.incoming.await.map_err(NetError::Accept)?;
        Ok(NetConnection::from_raw(self.local, connection))
    }
}

/// Non-cloneable owner of a single QUIC connection.
pub struct NetConnection {
    connection: Connection,
    local: EndpointId,
    alpn: Vec<u8>,
}

impl NetConnection {
    fn from_raw(local: EndpointId, connection: Connection) -> Self {
        let alpn = connection.alpn().to_vec();
        Self {
            connection,
            local,
            alpn,
        }
    }

    pub fn alpn(&self) -> &[u8] {
        &self.alpn
    }

    pub fn local_endpoint(&self) -> EndpointId {
        self.local
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        EndpointId::from_bytes(*self.connection.remote_id().as_bytes())
    }

    pub fn role(&self) -> SessionRole {
        match self.connection.side() {
            Side::Client => SessionRole::Initiator,
            Side::Server => SessionRole::Responder,
        }
    }

    pub fn remote_addrs(&self) -> Vec<SocketAddr> {
        self.connection
            .paths()
            .into_iter()
            .filter_map(|path| match path.remote_addr() {
                iroh::TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            })
            .collect()
    }

    pub fn remote_transport_addrs(&self) -> Vec<iroh::TransportAddr> {
        self.connection
            .paths()
            .into_iter()
            .map(|path| path.remote_addr().clone())
            .collect()
    }

    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.connection
            .open_bi()
            .await
            .map_err(NetError::Connection)
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.connection
            .accept_bi()
            .await
            .map_err(NetError::Connection)
    }

    pub fn weak_closed(&self) -> impl Future<Output = Option<ConnectionError>> + 'static {
        let weak = self.connection.weak_handle();
        async move { weak.closed().await.map(|closed| closed.reason) }
    }

    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.connection.close_reason()
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub fn close(&mut self) {
        self.connection.close(VarInt::from_u32(0), b"");
    }

    pub fn close_with_code(&mut self, code: u32, reason: &[u8]) {
        self.connection.close(VarInt::from_u32(code), reason);
    }

    pub fn raw(&self) -> &Connection {
        &self.connection
    }
}

impl Drop for NetConnection {
    fn drop(&mut self) {
        self.close();
    }
}
