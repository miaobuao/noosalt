use protocol_types::blind_mailbox::{MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES, PeerCapsV1};
use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaStreamScope;

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

/// Maximum encoded size in bytes of one `PeerCapsV1` exchange frame on `ReplicaStreamScope::PeerCaps`.
pub const MAX_PEER_CAPS_FRAME_BYTES: usize = 1024;

// Keep compile-time anchor that frame limit remains small relative to single-envelope blind traffic.
const _: () = assert!(MAX_PEER_CAPS_FRAME_BYTES < MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES);

/// Server-side capability bound to one incoming `ReplicaStreamScope::PeerCaps` stream.
#[must_use]
pub struct PeerCapsIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
}

impl<'c> PeerCapsIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>) -> Self {
        Self { channel }
    }

    pub fn connection(&self) -> &DeviceConnection {
        &self.channel.owner
    }

    pub async fn receive(&mut self) -> Result<PeerCapsV1, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        let Some(bytes) = self
            .channel
            .receive_frame(MAX_PEER_CAPS_FRAME_BYTES, invalidated)
            .await?
        else {
            return Err(TransportError::UnexpectedEnd);
        };
        Ok(PeerCapsV1::from_canonical_bytes(&bytes)?)
    }

    pub async fn reply(mut self, local: &PeerCapsV1) -> Result<(), TransportError> {
        let bytes = local.to_canonical_bytes();
        if bytes.len() > MAX_PEER_CAPS_FRAME_BYTES {
            return Err(TransportError::ReceiveBudget {
                declared: bytes.len() as u64,
                maximum: MAX_PEER_CAPS_FRAME_BYTES,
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
            reason = "best-effort await for peer stream close after sending PeerCaps reply and FIN"
        )]
        let _ = read_frame(&mut self.channel.streams.recv, 16).await;
        Ok(())
    }
}

/// Exchanges `PeerCapsV1` over a multiplexed `ReplicaStreamScope::PeerCaps` stream on unified `PeerLink`.
pub async fn exchange_peer_caps(
    connection: &DeviceConnection,
    local: &PeerCapsV1,
) -> Result<PeerCapsV1, TransportError> {
    let bytes = local.to_canonical_bytes();
    if bytes.len() > MAX_PEER_CAPS_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: bytes.len() as u64,
            maximum: MAX_PEER_CAPS_FRAME_BYTES,
        });
    }
    let mut channel = Channel::open(
        ConnectionOwner::Borrowed(connection),
        ReplicaStreamScope::PeerCaps,
    )
    .await?;
    let resp = channel
        .exchange_frame(
            &bytes,
            MAX_PEER_CAPS_FRAME_BYTES,
            connection.session().invalidated(),
        )
        .await?;
    channel.streams.finish()?;
    Ok(PeerCapsV1::from_canonical_bytes(&resp)?)
}
