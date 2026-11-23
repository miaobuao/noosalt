use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Builder;
use n0_future::task::{AbortOnDropHandle, JoinSet, spawn};
use n0_future::time::sleep;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{NetConnection, NetEndpoint, NetError, NetIncoming};

pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
    max_concurrent_connections: usize,
    handshake_timeout: Duration,
}

impl NetRouterBuilder {
    pub fn new(builder: Builder) -> Self {
        Self {
            builder,
            protocols: BTreeMap::new(),
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    pub fn max_concurrent_connections(mut self, limit: usize) -> Self {
        self.max_concurrent_connections = limit.max(1);
        self
    }

    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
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
        let permits = Arc::new(Semaphore::new(self.max_concurrent_connections));
        let task = AbortOnDropHandle::new(spawn(run_accept_loop(
            Arc::clone(&endpoint),
            Arc::clone(&protocols),
            permits,
            self.handshake_timeout,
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
    permits: Arc<Semaphore>,
    handshake_timeout: Duration,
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
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let protocols = Arc::clone(&protocols);
                in_flight.spawn(dispatch_incoming(incoming, protocols, handshake_timeout, permit));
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
    handshake_timeout: Duration,
    _permit: OwnedSemaphorePermit,
) {
    let finished = tokio::select! {
        biased;
        () = sleep(handshake_timeout) => return,
        res = incoming.finish() => res,
    };
    let Ok(mut conn) = finished else {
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

    #[tokio::test]
    async fn router_enforces_connection_cap_and_framing_rejects_oversized_or_truncated_streams() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        #[derive(Debug)]
        struct HoldProtocol {
            entered: Arc<AtomicUsize>,
            release: Arc<Notify>,
        }

        impl NetProtocolHandler for HoldProtocol {
            fn accept<'a>(
                &'a self,
                connection: NetConnection,
            ) -> ScopedFuture<'a, Result<(), NetError>> {
                Box::pin(async move {
                    self.entered.fetch_add(1, Ordering::SeqCst);
                    let (mut send, _recv) = connection.accept_bi().await?;
                    write_frame(&mut send, b"held").await?;
                    send.finish().map_err(NetError::Finish)?;
                    self.release.notified().await;
                    Ok(())
                })
            }
        }

        #[derive(Debug)]
        struct StrictFrameProtocol;

        impl NetProtocolHandler for StrictFrameProtocol {
            fn accept<'a>(
                &'a self,
                connection: NetConnection,
            ) -> ScopedFuture<'a, Result<(), NetError>> {
                Box::pin(async move {
                    let (mut send, mut recv) = connection.accept_bi().await?;
                    match read_frame(&mut recv, 64).await {
                        Ok(Some(bytes)) => {
                            write_frame(&mut send, &bytes).await?;
                            send.finish().map_err(NetError::Finish)?;
                        }
                        Ok(None) => {}
                        Err(NetError::ReceiveBudget { .. }) => {
                            write_frame(&mut send, b"ERR:BUDGET").await?;
                            send.finish().map_err(NetError::Finish)?;
                        }
                        Err(NetError::UnexpectedEnd) => {
                            write_frame(&mut send, b"ERR:EOF").await?;
                            send.finish().map_err(NetError::Finish)?;
                        }
                        Err(_) => {
                            write_frame(&mut send, b"ERR:OTHER").await?;
                            send.finish().map_err(NetError::Finish)?;
                        }
                    }
                    let _ = connection.weak_closed().await;
                    Ok(())
                })
            }
        }

        tokio::time::timeout(Duration::from_secs(10), async {
            let entered = Arc::new(AtomicUsize::new(0));
            let release = Arc::new(Notify::new());
            let router = NetRouter::builder(loopback_builder())
                .max_concurrent_connections(2)
                .handshake_timeout(Duration::from_secs(3))
                .accept(
                    b"test/hold/1",
                    HoldProtocol {
                        entered: Arc::clone(&entered),
                        release: Arc::clone(&release),
                    },
                )
                .accept(b"test/frame/1", StrictFrameProtocol)
                .spawn()
                .await
                .unwrap();

            let client = NetEndpoint::bind_alpns(
                loopback_builder(),
                vec![b"test/hold/1".to_vec(), b"test/frame/1".to_vec()],
            )
            .await
            .unwrap();

            // 1. Occupy both connection slots.
            let c1 = client
                .connect_alpn(router.endpoint().addr(), b"test/hold/1")
                .await
                .unwrap();
            let (mut s1, mut r1) = c1.open_bi().await.unwrap();
            s1.finish().unwrap();
            assert_eq!(read_frame(&mut r1, 64).await.unwrap().unwrap(), b"held");

            let c2 = client
                .connect_alpn(router.endpoint().addr(), b"test/hold/1")
                .await
                .unwrap();
            let (mut s2, mut r2) = c2.open_bi().await.unwrap();
            s2.finish().unwrap();
            assert_eq!(read_frame(&mut r2, 64).await.unwrap().unwrap(), b"held");
            assert_eq!(entered.load(Ordering::SeqCst), 2);

            // 2. Third concurrent connection exceeds cap=2 and must NOT enter handler.
            let third = tokio::time::timeout(
                Duration::from_millis(250),
                client.connect_alpn(router.endpoint().addr(), b"test/hold/1"),
            )
            .await;
            if let Ok(Ok(c3)) = third {
                let open = tokio::time::timeout(Duration::from_millis(250), async {
                    let (mut s3, mut r3) = c3.open_bi().await?;
                    let _ = s3.finish();
                    read_frame(&mut r3, 64).await
                })
                .await;
                assert!(
                    !matches!(open, Ok(Ok(Some(ref b))) if b == b"held"),
                    "over-cap connection must not be admitted"
                );
            }
            assert_eq!(entered.load(Ordering::SeqCst), 2);

            // Release held slots so subsequent framing attack tests acquire permits cleanly.
            release.notify_waiters();
            drop((c1, c2));
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 3. Declared header u64::MAX must be rejected with ReceiveBudget (zero OOM).
            let cf = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (mut sf, mut rf) = cf.open_bi().await.unwrap();
            sf.write_all(&u64::MAX.to_be_bytes()).await.unwrap();
            sf.finish().unwrap();
            assert_eq!(
                read_frame(&mut rf, 64).await.unwrap().unwrap(),
                b"ERR:BUDGET"
            );
            drop(cf);

            // 4. Declared header = budget + 1 (65 > 64) rejected with ReceiveBudget.
            let cf = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (mut sf, mut rf) = cf.open_bi().await.unwrap();
            sf.write_all(&65_u64.to_be_bytes()).await.unwrap();
            sf.finish().unwrap();
            assert_eq!(
                read_frame(&mut rf, 64).await.unwrap().unwrap(),
                b"ERR:BUDGET"
            );
            drop(cf);

            // 5. Truncated payload (declared 20 bytes, EOF after 5) rejected with UnexpectedEnd.
            let cf = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (mut sf, mut rf) = cf.open_bi().await.unwrap();
            sf.write_all(&20_u64.to_be_bytes()).await.unwrap();
            sf.write_all(b"short").await.unwrap();
            sf.finish().unwrap();
            assert_eq!(read_frame(&mut rf, 64).await.unwrap().unwrap(), b"ERR:EOF");
            drop(cf);

            // 6. Slow 1-byte drip framing still reassembles cleanly without corruption.
            let cf = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (mut sf, mut rf) = cf.open_bi().await.unwrap();
            let mut framed = Vec::new();
            framed.extend_from_slice(&9_u64.to_be_bytes());
            framed.extend_from_slice(b"slow-drip");
            for b in framed {
                sf.write_all(&[b]).await.unwrap();
            }
            sf.finish().unwrap();
            assert_eq!(
                read_frame(&mut rf, 64).await.unwrap().unwrap(),
                b"slow-drip"
            );
            drop(cf);

            // 7. Dropping unfinished StreamPair resets stream instead of cleanly finishing.
            let cf = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (sf, rf) = cf.open_bi().await.unwrap();
            {
                let mut pair = crate::StreamPair::new(sf, rf);
                pair.send.write_all(&10_u64.to_be_bytes()).await.unwrap();
                pair.send.write_all(b"part").await.unwrap();
                // Drop without finish() -> sends QUIC RESET_STREAM.
                drop(pair);
            }
            // Wait briefly and confirm router stays healthy for new connections.
            let cf2 = client
                .connect_alpn(router.endpoint().addr(), b"test/frame/1")
                .await
                .unwrap();
            let (mut sf2, mut rf2) = cf2.open_bi().await.unwrap();
            write_frame(&mut sf2, b"alive").await.unwrap();
            sf2.finish().unwrap();
            assert_eq!(read_frame(&mut rf2, 64).await.unwrap().unwrap(), b"alive");
            drop((cf, cf2));

            client.close().await;
            router.shutdown().await;
        })
        .await
        .unwrap();
    }
}
