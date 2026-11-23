use protocol_types::codec::WireValue;
use protocol_types::replication::{PublicReadRequest, SessionRole};
use replica_kernel::replication::PublicReadResponse;

use crate::framing::{StreamPair, read_frame, write_frame};
use crate::{TransportConnection, TransportError, TransportProtocol};

/// Initiator handle over `PUBLIC_READ_ALPN` carrying zero peer identity or
/// session state.
///
/// ```compile_fail
/// use peer_transport::PublicReadClient;
/// fn copy(link: &PublicReadClient) -> PublicReadClient { link.clone() }
/// ```
#[must_use = "finish or drop the public-read client"]
pub struct PublicReadClient {
    transport: TransportConnection,
    streams: Option<StreamPair>,
    maximum_response: usize,
}

/// Responder handle over `PUBLIC_READ_ALPN` for anonymous read-only requests.
///
/// ```compile_fail
/// use peer_transport::PublicReadIncoming;
/// fn copy(link: &PublicReadIncoming) -> PublicReadIncoming { link.clone() }
/// ```
#[must_use = "close or drop the public-read server"]
pub struct PublicReadIncoming {
    transport: TransportConnection,
    streams: Option<StreamPair>,
}

impl TransportConnection {
    pub fn into_public_read_client(
        self,
        maximum_response_bytes: usize,
    ) -> Result<PublicReadClient, TransportError> {
        if self.protocol() != TransportProtocol::PublicRead || self.role() != SessionRole::Initiator
        {
            return Err(TransportError::WrongProtocol);
        }
        Ok(PublicReadClient {
            transport: self,
            streams: None,
            maximum_response: maximum_response_bytes,
        })
    }

    pub fn accept_public_read(self) -> Result<PublicReadIncoming, TransportError> {
        if self.protocol() != TransportProtocol::PublicRead || self.role() != SessionRole::Responder
        {
            return Err(TransportError::WrongProtocol);
        }
        Ok(PublicReadIncoming {
            transport: self,
            streams: None,
        })
    }
}

impl PublicReadClient {
    pub async fn exchange(
        &mut self,
        request: &PublicReadRequest,
    ) -> Result<PublicReadResponse, TransportError> {
        let frame = request.to_canonical_bytes();
        if frame.len() > PublicReadRequest::MAX_ENCODED_LEN {
            return Err(TransportError::WrongProtocol);
        }
        let max_response = self.maximum_response;
        let bytes = self
            .transport
            .while_current(std::future::pending(), async {
                let streams = match self.streams.as_mut() {
                    Some(streams) => streams,
                    None => {
                        let (send, recv) = self.transport.open_bi().await?;
                        self.streams.insert(StreamPair::new(send, recv))
                    }
                };
                write_frame(&mut streams.send, &frame).await?;
                read_frame(&mut streams.recv, max_response)
                    .await?
                    .ok_or(TransportError::UnexpectedEnd)
            })
            .await?;
        Ok(PublicReadResponse::from_canonical_bytes(&bytes)?)
    }

    pub fn finish(mut self) -> Result<(), TransportError> {
        if let Some(mut streams) = self.streams.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort FIN before closing the underlying public-read transport"
            )]
            let _ = streams.finish();
        }
        self.transport.close();
        Ok(())
    }
}

impl PublicReadIncoming {
    pub async fn receive(&mut self) -> Result<Option<PublicReadRequest>, TransportError> {
        let next = self
            .transport
            .while_current(std::future::pending(), async {
                let streams = match self.streams.as_mut() {
                    Some(streams) => streams,
                    None => {
                        let (send, recv) = self.transport.accept_bi().await?;
                        self.streams.insert(StreamPair::new(send, recv))
                    }
                };
                read_frame(&mut streams.recv, PublicReadRequest::MAX_ENCODED_LEN).await
            })
            .await?;
        let Some(bytes) = next else {
            if let Some(mut streams) = self.streams.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort FIN after client closed public-read request stream"
                )]
                let _ = streams.finish();
            }
            return Ok(None);
        };
        Ok(Some(PublicReadRequest::from_canonical_bytes(&bytes)?))
    }

    pub async fn respond(&mut self, response: &PublicReadResponse) -> Result<(), TransportError> {
        let frame = response.to_canonical_bytes();
        self.transport
            .while_current(std::future::pending(), async {
                let streams = self.streams.as_mut().ok_or(TransportError::WrongProtocol)?;
                write_frame(&mut streams.send, &frame).await
            })
            .await
    }

    pub fn close(mut self) {
        if let Some(mut streams) = self.streams.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort FIN before closing public-read responder transport"
            )]
            let _ = streams.finish();
        }
        self.transport.close();
    }
}
