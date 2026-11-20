use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::task::{Context, Poll};

use iroh::endpoint::{RecvStream, SendStream};

use crate::TransportError;

pub(crate) struct StreamPair(net_transport::StreamPair);

impl StreamPair {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self(net_transport::StreamPair::new(send, recv))
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        Ok(self.0.finish()?)
    }
}

impl Deref for StreamPair {
    type Target = net_transport::StreamPair;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for StreamPair {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub(crate) async fn read_frame(
    recv: &mut RecvStream,
    maximum: usize,
) -> Result<Option<Vec<u8>>, TransportError> {
    Ok(net_transport::read_frame(recv, maximum).await?)
}

pub(crate) async fn write_frame(send: &mut SendStream, bytes: &[u8]) -> Result<(), TransportError> {
    Ok(net_transport::write_frame(send, bytes).await?)
}

pub(crate) struct FrameWrite(net_transport::FrameWrite);

impl FrameWrite {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(net_transport::FrameWrite::new(bytes))
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub fn remaining(&self) -> &[u8] {
        self.0.remaining()
    }

    /// Qualification is checked before every actual write and again before
    /// returning completion, including when a prior poll hit flow control.
    pub fn poll_send(
        &mut self,
        send: &mut SendStream,
        cx: &mut Context<'_>,
        qualify: impl FnMut() -> Result<(), TransportError>,
    ) -> Poll<Result<(), TransportError>> {
        self.0.poll_send(send, cx, qualify)
    }

    pub fn poll_checked_send<I: Future<Output = ()> + Unpin>(
        &mut self,
        send: &mut SendStream,
        invalidated: &mut I,
        cx: &mut Context<'_>,
        qualify: impl FnMut() -> Result<(), TransportError>,
    ) -> Poll<Result<(), TransportError>> {
        self.0
            .poll_checked_send(send, invalidated, cx, qualify, || {
                TransportError::Rule(replica_kernel::RuleError::StaleGeneration)
            })
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        qualify: impl FnMut() -> Result<(), TransportError>,
        write: impl FnMut(&mut Context<'_>, &[u8]) -> Poll<Result<usize, TransportError>>,
    ) -> Poll<Result<(), TransportError>> {
        self.0.poll_write(cx, qualify, write)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "framing/tests.rs"]
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod network_tests {
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cancellation_resets_an_owned_stream_at_both_partial_frame_boundaries() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let builder = || {
                iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .relay_mode(iroh::RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr((Ipv4Addr::LOCALHOST, 0))
                    .unwrap()
                    .alpns(vec![crate::ALPN.to_vec()])
            };
            let a = builder().bind().await.unwrap();
            let b = builder().bind().await.unwrap();
            let (client, server) = tokio::join!(a.connect(b.addr(), crate::ALPN), async {
                b.accept().await.unwrap().await.unwrap()
            });
            let client = client.unwrap();
            for header_bytes in [4, 8] {
                let (mut send, _recv) = client.open_bi().await.unwrap();
                send.write_all(&73_u64.to_be_bytes()[..header_bytes])
                    .await
                    .unwrap();
                if header_bytes == 8 {
                    send.write_all(&[0x84, 1]).await.unwrap();
                }
                let (send_local, recv_local) = server.accept_bi().await.unwrap();
                let streams = StreamPair::new(send_local, recv_local);
                let mut reading = Box::pin(async move {
                    let mut streams = streams;
                    read_frame(&mut streams.recv, 73).await
                });
                assert!(
                    reading
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                drop(reading);
                assert!(send.stopped().await.unwrap().is_some());
            }
            a.close().await;
            b.close().await;
        })
        .await
        .expect("partial frame cancellation exceeded its failure deadline");
    }
}
