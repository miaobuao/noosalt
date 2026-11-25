use protocol_types::blind_mailbox::{
    BlindMailboxRequestV1, BlindMailboxResponseV1, MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES,
};
use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaStreamScope;

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

/// Maximum encoded size in bytes of a single `BlindDepot` request or response frame.
pub const MAX_BLIND_MAILBOX_FRAME_BYTES: usize = MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES + 64 * 1024;

/// Server-side request/reply capability bound to one incoming `ReplicaStreamScope::BlindDepot` stream.
#[must_use]
pub struct BlindDepotIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
}

impl<'c> BlindDepotIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>) -> Self {
        Self { channel }
    }

    pub fn connection(&self) -> &DeviceConnection {
        &self.channel.owner
    }

    /// Reads and decodes one `BlindMailboxRequestV1` from the incoming `BlindDepot` stream.
    pub async fn receive(&mut self) -> Result<Option<BlindMailboxRequestV1>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(req_bytes) = self
            .channel
            .receive_frame(MAX_BLIND_MAILBOX_FRAME_BYTES, invalidated)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(
            BlindMailboxRequestV1::from_canonical_bytes(&req_bytes)
                .map_err(|_| TransportError::WrongProtocol)?,
        ))
    }

    /// Encodes and writes `response` back on the request stream, then finishes cleanly.
    pub async fn reply(mut self, response: &BlindMailboxResponseV1) -> Result<(), TransportError> {
        let bytes = response.to_canonical_bytes();
        if bytes.len() > MAX_BLIND_MAILBOX_FRAME_BYTES {
            return Err(TransportError::ReceiveBudget {
                declared: bytes.len() as u64,
                maximum: MAX_BLIND_MAILBOX_FRAME_BYTES,
            });
        }
        let invalidated = self.channel.owner.session().invalidated();
        self.channel
            .owner
            .while_current(
                invalidated,
                write_frame(&mut self.channel.streams.send, &bytes),
            )
            .await?;
        self.channel.streams.finish()?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort await for peer stream close after sending BlindDepot reply and FIN"
        )]
        let _ = read_frame(&mut self.channel.streams.recv, 16).await;
        Ok(())
    }
}

/// Issues a single schema-1 `BlindMailboxRequestV1` over a multiplexed
/// `ReplicaStreamScope::BlindDepot` stream on unified `PeerLink` and returns the
/// custodian or recipient's `BlindMailboxResponseV1`.
pub async fn call_blind_mailbox(
    connection: &DeviceConnection,
    request: &BlindMailboxRequestV1,
) -> Result<BlindMailboxResponseV1, TransportError> {
    let bytes = request.to_canonical_bytes();
    if bytes.len() > MAX_BLIND_MAILBOX_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: bytes.len() as u64,
            maximum: MAX_BLIND_MAILBOX_FRAME_BYTES,
        });
    }
    let mut channel = Channel::open(
        ConnectionOwner::Borrowed(connection),
        ReplicaStreamScope::BlindDepot,
    )
    .await?;
    let invalidated = connection.session().invalidated();
    connection
        .while_current(invalidated, write_frame(&mut channel.streams.send, &bytes))
        .await?;
    channel.streams.finish()?;
    let Some(resp_bytes) = channel
        .receive_frame(
            MAX_BLIND_MAILBOX_FRAME_BYTES,
            connection.session().invalidated(),
        )
        .await?
    else {
        return Err(TransportError::UnexpectedEnd);
    };
    BlindMailboxResponseV1::from_canonical_bytes(&resp_bytes)
        .map_err(|_| TransportError::WrongProtocol)
}
