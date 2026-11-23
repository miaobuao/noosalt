use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use iroh::endpoint::Builder;
use n0_future::task::{AbortOnDropHandle, JoinSet, spawn};
use tokio::sync::watch;

use crate::{NetConnection, NetEndpoint, NetError, NetIncoming};

#[cfg(not(target_arch = "wasm32"))]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Pluggable handler for incoming connections matching a registered ALPN.
pub trait NetProtocolHandler: Send + Sync + fmt::Debug + 'static {
    fn accept<'a>(&'a self, connection: NetConnection) -> ScopedFuture<'a, Result<(), NetError>>;

    fn shutdown(&self) -> ScopedFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Builder registering arbitrary ALPN handlers on top of a [`NetEndpoint`].
pub struct NetRouterBuilder {
    builder: Builder,
    protocols: BTreeMap<Vec<u8>, Arc<dyn NetProtocolHandler>>,
}

impl NetRouterBuilder {
    pub fn new(builder: Builder) -> Self {
        Self {
            builder,
            protocols: BTreeMap::new(),
        }
    }

    pub fn accept(mut self, alpn: impl Into<Vec<u8>>, handler: impl NetProtocolHandler) -> Self {
        self.protocols.insert(alpn.into(), Arc::new(handler));
        self
    }

    pub async fn spawn(self) -> Result<NetRouter, NetError> {
        let alpns = self.protocols.keys().cloned().collect();
        let endpoint = Arc::new(NetEndpoint::bind_alpns(self.builder, alpns).await?);
        let protocols = Arc::new(self.protocols);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = AbortOnDropHandle::new(spawn(run_accept_loop(
            Arc::clone(&endpoint),
            Arc::clone(&protocols),
            shutdown_rx,
        )));
        Ok(NetRouter {
            endpoint,
            protocols,
            shutdown_tx,
            task: Some(task),
        })
    }
}

/// ALPN-dispatching transport router decoupling `iroh` from application protocols.
pub struct NetRouter {
    endpoint: Arc<NetEndpoint>,
    protocols: Arc<BTreeMap<Vec<u8>, Arc<dyn NetProtocolHandler>>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<AbortOnDropHandle<()>>,
}

impl NetRouter {
    pub fn builder(builder: Builder) -> NetRouterBuilder {
        NetRouterBuilder::new(builder)
    }

    pub fn endpoint(&self) -> &NetEndpoint {
        &self.endpoint
    }

    pub async fn shutdown(mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "accept loop may already have exited and dropped its watch receiver"
        )]
        let _ = self.shutdown_tx.send(true);
        for handler in self.protocols.values() {
            handler.shutdown().await;
        }
        self.endpoint.close().await;
        if let Some(task) = self.task.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "shutdown joins accept loop to completion regardless of task cancellation"
            )]
            let _ = task.await;
        }
    }
}

async fn run_accept_loop(
    endpoint: Arc<NetEndpoint>,
    protocols: Arc<BTreeMap<Vec<u8>, Arc<dyn NetProtocolHandler>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut in_flight: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            incoming = endpoint.accept_incoming() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let protocols = Arc::clone(&protocols);
                in_flight.spawn(dispatch_incoming(incoming, protocols));
            }
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
        }
    }
    in_flight.abort_all();
    while in_flight.join_next().await.is_some() {}
}

async fn dispatch_incoming(
    incoming: NetIncoming,
    protocols: Arc<BTreeMap<Vec<u8>, Arc<dyn NetProtocolHandler>>>,
) {
    let Ok(mut conn) = incoming.finish().await else {
        return;
    };
    let Some(handler) = protocols.get(conn.alpn()).cloned() else {
        conn.close_with_code(0, b"unsupported protocol");
        return;
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "per-connection protocol handler failures terminate only that accepted peer connection"
    )]
    let _ = handler.accept(conn).await;
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use iroh::RelayMode;
    use iroh::endpoint::presets;

    use super::*;
    use crate::framing::{read_frame, write_frame};

    #[derive(Debug)]
    struct EchoProtocol(&'static [u8]);

    impl NetProtocolHandler for EchoProtocol {
        fn accept<'a>(
            &'a self,
            connection: NetConnection,
        ) -> ScopedFuture<'a, Result<(), NetError>> {
            let prefix = self.0;
            Box::pin(async move {
                let (mut send, mut recv) = connection.accept_bi().await?;
                if let Some(req) = read_frame(&mut recv, 1024).await? {
                    let mut resp = prefix.to_vec();
                    resp.extend_from_slice(&req);
                    write_frame(&mut send, &resp).await?;
                }
                send.finish().map_err(NetError::Finish)?;
                let _ = connection.weak_closed().await;
                Ok(())
            })
        }
    }

    fn loopback_builder() -> Builder {
        iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
    }

    #[tokio::test]
    async fn router_dispatches_multiple_alpns_concurrently() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let router = NetRouter::builder(loopback_builder())
                .accept(b"test/alpha/1", EchoProtocol(b"A:"))
                .accept(b"test/beta/1", EchoProtocol(b"B:"))
                .spawn()
                .await
                .unwrap();

            let client = NetEndpoint::bind_alpns(
                loopback_builder(),
                vec![b"test/alpha/1".to_vec(), b"test/beta/1".to_vec()],
            )
            .await
            .unwrap();

            let conn_a = client
                .connect_alpn(router.endpoint().addr(), b"test/alpha/1")
                .await
                .unwrap();
            let (mut send_a, mut recv_a) = conn_a.open_bi().await.unwrap();
            write_frame(&mut send_a, b"ping").await.unwrap();
            send_a.finish().unwrap();
            assert_eq!(
                read_frame(&mut recv_a, 1024).await.unwrap().unwrap(),
                b"A:ping"
            );

            let conn_b = client
                .connect_alpn(router.endpoint().addr(), b"test/beta/1")
                .await
                .unwrap();
            let (mut send_b, mut recv_b) = conn_b.open_bi().await.unwrap();
            write_frame(&mut send_b, b"pong").await.unwrap();
            send_b.finish().unwrap();
            assert_eq!(
                read_frame(&mut recv_b, 1024).await.unwrap().unwrap(),
                b"B:pong"
            );

            drop(conn_a);
            drop(conn_b);
            client.close().await;
            router.shutdown().await;
        })
        .await
        .unwrap();
    }
}
