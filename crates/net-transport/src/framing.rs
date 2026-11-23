use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{ReadExactError, RecvStream, SendStream, VarInt};

use crate::NetError;

pub struct StreamPair {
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

    pub fn finish(&mut self) -> Result<(), NetError> {
        self.send.finish().map_err(NetError::Finish)?;
        self.finished = true;
        Ok(())
    }

    pub fn split_mut(&mut self) -> (SendHalf<'_>, &mut RecvStream) {
        (
            SendHalf {
                send: &mut self.send,
                finished: &mut self.finished,
            },
            &mut self.recv,
        )
    }
}

pub struct SendHalf<'a> {
    pub send: &'a mut SendStream,
    finished: &'a mut bool,
}

impl SendHalf<'_> {
    pub fn finish(&mut self) -> Result<(), NetError> {
        self.send.finish().map_err(NetError::Finish)?;
        *self.finished = true;
        Ok(())
    }
}

impl Drop for StreamPair {
    fn drop(&mut self) {
        // QUIC's default send drop finishes queued bytes. Cancellation or a
        // failed check must instead reset this entire stream.
        if !self.finished {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate errors; stream may already be closed or reset"
            )]
            let _ = self.send.reset(VarInt::from_u32(0));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate errors; receive half may already be closed"
        )]
        let _ = self.recv.stop(VarInt::from_u32(0));
    }
}

/// Read one length-prefixed frame bounded by the caller's explicit memory budget.
pub async fn read_frame(
    recv: &mut RecvStream,
    maximum: usize,
) -> Result<Option<Vec<u8>>, NetError> {
    let mut header = [0; 8];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(error) => return Err(NetError::ReadExact(error)),
    }
    let declared = u64::from_be_bytes(header);
    let length = usize::try_from(declared)
        .ok()
        .filter(|length| *length <= maximum)
        .ok_or(NetError::ReceiveBudget { declared, maximum })?;
    let mut bytes = Vec::new();
    while bytes.len() < length {
        let chunk = recv
            .read_chunk(length - bytes.len())
            .await
            .map_err(NetError::Read)?
            .ok_or(NetError::UnexpectedEnd)?;
        bytes
            .try_reserve(chunk.len())
            .map_err(NetError::Allocation)?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

pub async fn write_frame(send: &mut SendStream, bytes: &[u8]) -> Result<(), NetError> {
    send.write_all(&(bytes.len() as u64).to_be_bytes())
        .await
        .map_err(NetError::Write)?;
    send.write_all(bytes).await.map_err(NetError::Write)
}

pub struct FrameWrite {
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

    pub fn poll_send<E: From<NetError>>(
        &mut self,
        send: &mut SendStream,
        cx: &mut Context<'_>,
        qualify: impl FnMut() -> Result<(), E>,
    ) -> Poll<Result<(), E>> {
        self.poll_write(cx, qualify, |cx, bytes| {
            Pin::new(&mut *send)
                .poll_write(cx, bytes)
                .map_err(|error| E::from(NetError::Write(error)))
        })
    }

    pub fn poll_checked_send<E: From<NetError>, I: Future<Output = ()> + Unpin>(
        &mut self,
        send: &mut SendStream,
        invalidated: &mut I,
        cx: &mut Context<'_>,
        mut qualify: impl FnMut() -> Result<(), E>,
        stale: impl FnOnce() -> E,
    ) -> Poll<Result<(), E>> {
        if Pin::new(invalidated).poll(cx).is_ready() {
            let error = qualify().err().unwrap_or_else(stale);
            return Poll::Ready(Err(error));
        }
        self.poll_send(send, cx, qualify)
    }

    pub fn poll_write<E: From<NetError>>(
        &mut self,
        cx: &mut Context<'_>,
        mut qualify: impl FnMut() -> Result<(), E>,
        mut write: impl FnMut(&mut Context<'_>, &[u8]) -> Poll<Result<usize, E>>,
    ) -> Poll<Result<(), E>> {
        loop {
            qualify()?;
            if self.remaining().is_empty() {
                return Poll::Ready(Ok(()));
            }
            match write(cx, self.remaining()) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(E::from(NetError::WriteZero))),
                Poll::Ready(Ok(written)) => self.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
    }
}
