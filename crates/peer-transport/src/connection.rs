use std::future::Future;

pub use device_session::ConnectionWatcher;
use device_session::ObservedConnection;
use iroh::EndpointAddr;
use iroh::endpoint::{Builder, RecvStream, SendStream};
use net_transport::{NetConnection, NetEndpoint, NetIncoming};
use protocol_types::EndpointId;
use protocol_types::replication::SessionRole;
use replica_kernel::replication::AuthenticatedConnection;

use crate::{
    ALPN, GOSSIP_ALPN, INVITATION_ALPN, PAIRING_ALPN, PUBLIC_READ_ALPN, REALTIME_CRDT_ALPN,
    RECOVERY_ALPN, TransportError,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportProtocol {
    Replication,
    Pairing,
    Invitation,
    RealtimeCrdt,
    Recovery,
    PublicRead,
    Custom(Vec<u8>),
}

impl TransportProtocol {
    fn from_alpn(alpn: &[u8]) -> Self {
        if alpn == ALPN {
            Self::Replication
        } else if alpn == PAIRING_ALPN {
            Self::Pairing
        } else if alpn == INVITATION_ALPN {
            Self::Invitation
        } else if alpn == REALTIME_CRDT_ALPN {
            Self::RealtimeCrdt
        } else if alpn == RECOVERY_ALPN {
            Self::Recovery
        } else if alpn == PUBLIC_READ_ALPN {
            Self::PublicRead
        } else {
            Self::Custom(alpn.to_vec())
        }
    }
}

/// A dedicated endpoint layered over [`NetEndpoint`].
pub struct TransportEndpoint {
    net: NetEndpoint,
}

impl TransportEndpoint {
    /// Bind an endpoint accepting the built-in Noosalt protocols.
    pub async fn bind(builder: Builder) -> Result<Self, TransportError> {
        Self::bind_with_extra_alpns(builder, &[]).await
    }

    /// Bind an endpoint accepting built-in protocols plus additional ALPNs.
    pub async fn bind_with_extra_alpns(
        builder: Builder,
        extra_alpns: &[&[u8]],
    ) -> Result<Self, TransportError> {
        let mut alpns = vec![
            ALPN.to_vec(),
            PAIRING_ALPN.to_vec(),
            INVITATION_ALPN.to_vec(),
            REALTIME_CRDT_ALPN.to_vec(),
            RECOVERY_ALPN.to_vec(),
            PUBLIC_READ_ALPN.to_vec(),
            GOSSIP_ALPN.to_vec(),
        ];
        for extra in extra_alpns {
            alpns.push((*extra).to_vec());
        }
        Ok(Self {
            net: NetEndpoint::bind_alpns(builder, alpns).await?,
        })
    }

    pub fn net(&self) -> &NetEndpoint {
        &self.net
    }

    pub fn id(&self) -> EndpointId {
        self.net.id()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.net.addr()
    }

    pub async fn online(&self) {
        self.net.online().await
    }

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

    pub async fn connect_realtime_crdt(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, REALTIME_CRDT_ALPN).await
    }

    pub async fn connect_recovery(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, RECOVERY_ALPN).await
    }

    pub async fn connect_public_read(
        &self,
        peer: impl Into<EndpointAddr>,
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        self.connect_with_alpn(peer, PUBLIC_READ_ALPN).await
    }

    pub async fn connect_with_alpn(
        &self,
        peer: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let net = self.net.connect_alpn(peer, alpn).await?;
        TransportConnection::observe(net)
    }

    pub async fn accept_incoming(&self) -> Option<TransportIncoming> {
        self.net
            .accept_incoming()
            .await
            .map(|incoming| TransportIncoming { incoming })
    }

    pub async fn accept(
        &self,
    ) -> Result<Option<(TransportConnection, ConnectionWatcher)>, TransportError> {
        let Some(incoming) = self.accept_incoming().await else {
            return Ok(None);
        };
        incoming.finish().await.map(Some)
    }

    pub async fn close(&self) {
        self.net.close().await;
    }
}

#[must_use = "finish the handshake or drop to refuse the incoming attempt"]
pub struct TransportIncoming {
    incoming: NetIncoming,
}

impl TransportIncoming {
    pub async fn finish(self) -> Result<(TransportConnection, ConnectionWatcher), TransportError> {
        let net = self.incoming.finish().await?;
        TransportConnection::observe(net)
    }

    pub async fn finish_net(self) -> Result<NetConnection, TransportError> {
        Ok(self.incoming.finish().await?)
    }
}

/// One actual QUIC connection paired with its non-cloneable kernel observation.
///
/// ```compile_fail
/// use peer_transport::TransportConnection;
/// fn copy(link: &TransportConnection) -> TransportConnection { link.clone() }
/// ```
pub struct TransportConnection {
    observed: ObservedConnection,
}

impl TransportConnection {
    fn observe(net: NetConnection) -> Result<(Self, ConnectionWatcher), TransportError> {
        let (observed, watcher) = ObservedConnection::observe(net);
        Ok((Self { observed }, watcher))
    }

    pub fn from_net(net: NetConnection) -> Result<(Self, ConnectionWatcher), TransportError> {
        Self::observe(net)
    }

    pub fn from_observed(observed: ObservedConnection) -> Self {
        Self { observed }
    }

    pub fn as_observed(&self) -> &ObservedConnection {
        &self.observed
    }

    pub fn into_observed(self) -> ObservedConnection {
        self.observed
    }

    pub fn protocol(&self) -> TransportProtocol {
        TransportProtocol::from_alpn(self.observed.alpn())
    }

    pub fn local_endpoint(&self) -> EndpointId {
        self.observed.local_endpoint()
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        self.observed.peer_endpoint()
    }

    pub fn remote_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.observed.remote_addrs()
    }

    pub fn remote_transport_addrs(&self) -> Vec<iroh::TransportAddr> {
        self.observed.remote_transport_addrs()
    }

    pub fn role(&self) -> SessionRole {
        self.observed.role()
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        self.observed.observation()
    }

    pub(crate) async fn open_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.observed.net().open_bi().await?)
    }

    pub(crate) async fn accept_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        Ok(self.observed.net().accept_bi().await?)
    }

    pub(crate) async fn while_current<T>(
        &self,
        invalidated: impl Future<Output = ()>,
        operation: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.observed.while_current_as(invalidated, operation).await
    }

    pub fn close(&mut self) {
        self.observed.close();
    }

    pub fn is_closed(&self) -> bool {
        self.observed.is_closed()
    }
}
