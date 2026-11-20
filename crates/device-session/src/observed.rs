use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use net_transport::{NetConnection, NetError};
use protocol_types::EndpointId;
use protocol_types::replication::SessionRole;
use replica_kernel::RuleError;
use replica_kernel::replication::AuthenticatedConnection;

/// One physical [`NetConnection`] paired with its non-cloneable kernel
/// [`AuthenticatedConnection`] observation.
pub struct ObservedConnection {
    net: NetConnection,
    observation: AuthenticatedConnection,
}

impl ObservedConnection {
    pub fn observe(net: NetConnection) -> (Self, ConnectionWatcher) {
        let observation =
            AuthenticatedConnection::new(net.local_endpoint(), net.peer_endpoint(), net.role());
        let guard = observation.close_on_drop();
        let closed = net.weak_closed();
        let watcher = ConnectionWatcher {
            task: Box::pin(async move {
                let _guard = guard;
                closed.await;
            }),
        };
        let observed = Self { net, observation };
        observed.observation();
        (observed, watcher)
    }

    pub fn net(&self) -> &NetConnection {
        &self.net
    }

    pub fn alpn(&self) -> &[u8] {
        self.net.alpn()
    }

    pub fn local_endpoint(&self) -> EndpointId {
        self.net.local_endpoint()
    }

    pub fn peer_endpoint(&self) -> EndpointId {
        self.net.peer_endpoint()
    }

    pub fn remote_addrs(&self) -> Vec<SocketAddr> {
        self.net.remote_addrs()
    }

    pub fn remote_transport_addrs(&self) -> Vec<iroh::TransportAddr> {
        self.net.remote_transport_addrs()
    }

    pub fn role(&self) -> SessionRole {
        self.net.role()
    }

    pub fn observation(&self) -> &AuthenticatedConnection {
        if self.net.close_reason().is_some() {
            drop(self.observation.close_on_drop());
        }
        &self.observation
    }

    /// Keep physical-close diagnostics first and scope invalidation before new
    /// network work. Weak signals cancel immediately and never grant authority.
    pub async fn while_current<T>(
        &self,
        invalidated: impl Future<Output = ()>,
        operation: impl Future<Output = Result<T, crate::SessionError>>,
    ) -> Result<T, crate::SessionError> {
        self.while_current_as(invalidated, operation).await
    }

    pub async fn while_current_as<T, E>(
        &self,
        invalidated: impl Future<Output = ()>,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E>
    where
        E: From<NetError> + From<RuleError>,
    {
        let closed = self.net.weak_closed();
        let observed = self.observation().closed();
        tokio::select! {
            biased;
            closed = closed => {
                self.observation();
                Err(E::from(closed.map_or(
                    NetError::Finished,
                    NetError::Connection,
                )))
            }
            () = observed => Err(E::from(RuleError::StaleGeneration)),
            () = invalidated => Err(E::from(RuleError::StaleGeneration)),
            result = operation => result,
        }
    }

    pub fn close(&mut self) {
        self.observation.close();
        self.net.close();
    }

    pub fn is_closed(&self) -> bool {
        self.net.is_closed()
    }
}

impl Drop for ObservedConnection {
    fn drop(&mut self) {
        self.close();
    }
}

/// Weak closure watcher tied to [`ObservedConnection`].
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
