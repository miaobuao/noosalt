use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{ReadExactError, RecvStream, SendStream, VarInt};

use crate::TransportError;

pub(crate) struct StreamPair {
    pub send: SendStream,
    pub recv: RecvStream,
    finished: bool,
}

impl StreamPair {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            finished: false,
        }
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.send.finish().map_err(TransportError::Finish)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for StreamPair {
    fn drop(&mut self) {
        // QUIC's default send drop finishes queued bytes. Cancellation or a
        // failed output check must instead abandon this entire stream.
        if !self.finished {
            let _ = self.send.reset(VarInt::from_u32(0));
        }
        let _ = self.recv.stop(VarInt::from_u32(0));
    }
}

/// Lengths bound framing, never allocation. Grow only from bytes actually
/// received, after checking the host's explicit per-message memory budget.
pub(crate) async fn read_frame(
    recv: &mut RecvStream,
    maximum: usize,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut header = [0; 8];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(error) => return Err(TransportError::ReadExact(error)),
    }
    let declared = u64::from_be_bytes(header);
    let length = usize::try_from(declared)
        .ok()
        .filter(|length| *length <= maximum)
        .ok_or(TransportError::ReceiveBudget { declared, maximum })?;
    let mut bytes = Vec::new();
    while bytes.len() < length {
        let chunk = recv
            .read_chunk(length - bytes.len())
            .await
            .map_err(TransportError::Read)?
            .ok_or(TransportError::UnexpectedEnd)?;
        bytes
            .try_reserve(chunk.len())
            .map_err(TransportError::Allocation)?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

pub(crate) async fn write_frame(send: &mut SendStream, bytes: &[u8]) -> Result<(), TransportError> {
    send.write_all(&(bytes.len() as u64).to_be_bytes())
        .await
        .map_err(TransportError::Write)?;
    send.write_all(bytes).await.map_err(TransportError::Write)
}

pub(crate) struct FrameWrite {
    header: [u8; 8],
    header_written: usize,
    bytes: Vec<u8>,
    written: usize,
}

impl FrameWrite {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            header: (bytes.len() as u64).to_be_bytes(),
            header_written: 0,
            bytes,
            written: 0,
        }
    }

    pub fn remaining(&self) -> &[u8] {
        if self.header_written < self.header.len() {
            &self.header[self.header_written..]
        } else {
            &self.bytes[self.written..]
        }
    }

    pub fn advance(&mut self, count: usize) {
        if self.header_written < self.header.len() {
            self.header_written += count;
        } else {
            self.written += count;
        }
    }

    /// Qualification is checked before every actual write and again before
    /// returning completion, including when a prior poll hit flow control.
    pub fn poll_send(
        &mut self,
        send: &mut SendStream,
        cx: &mut Context<'_>,
        qualify: impl FnMut() -> Result<(), TransportError>,
    ) -> Poll<Result<(), TransportError>> {
        self.poll_write(cx, qualify, |cx, bytes| {
            Pin::new(&mut *send)
                .poll_write(cx, bytes)
                .map_err(TransportError::Write)
        })
    }

    pub fn poll_checked_send<I: std::future::Future<Output = ()> + Unpin>(
        &mut self,
        send: &mut SendStream,
        invalidated: &mut I,
        cx: &mut Context<'_>,
        mut qualify: impl FnMut() -> Result<(), TransportError>,
    ) -> Poll<Result<(), TransportError>> {
        if Pin::new(invalidated).poll(cx).is_ready() {
            let error = qualify().err().unwrap_or(TransportError::Rule(
                replica_kernel::RuleError::StaleGeneration,
            ));
            return Poll::Ready(Err(error));
        }
        self.poll_send(send, cx, qualify)
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        mut qualify: impl FnMut() -> Result<(), TransportError>,
        mut write: impl FnMut(&mut Context<'_>, &[u8]) -> Poll<Result<usize, TransportError>>,
    ) -> Poll<Result<(), TransportError>> {
        loop {
            qualify()?;
            if self.remaining().is_empty() {
                return Poll::Ready(Ok(()));
            }
            match write(cx, self.remaining()) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(TransportError::WriteZero)),
                Poll::Ready(Ok(written)) => self.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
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
                // Receiving a prefix is not proof that an accept future ran.
                // Establish actual ownership before testing its cancellation.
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
