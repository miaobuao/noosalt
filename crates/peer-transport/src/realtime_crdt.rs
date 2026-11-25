use protocol_types::ResourceRef;
use protocol_types::replication::ReplicaStreamScope;

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

/// Maximum encoded size of one `RealtimeEnvelope` frame on `ReplicaStreamScope::RealtimeCrdt`.
pub const MAX_REALTIME_CRDT_FRAME_BYTES: usize = 4 * 1024 * 1024 + 4096;

/// Server-side stream handle bound to one incoming `ReplicaStreamScope::RealtimeCrdt(target)` stream.
#[must_use]
pub struct RealtimeCrdtIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
    target: ResourceRef,
}

impl<'c> RealtimeCrdtIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>, target: ResourceRef) -> Self {
        Self { channel, target }
    }

    pub fn target(&self) -> ResourceRef {
        self.target
    }

    pub fn connection(&self) -> &DeviceConnection {
        &self.channel.owner
    }

    pub async fn receive_frame(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let limit = max_bytes.min(MAX_REALTIME_CRDT_FRAME_BYTES);
        let invalidated = self.channel.owner.session().invalidated();
        self.channel.receive_frame(limit, invalidated).await
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

/// Sends an encoded `RealtimeEnvelope` on unified `PeerLink` (`ReplicaStreamScope::RealtimeCrdt`).
pub async fn send_realtime_crdt_frame(
    connection: &DeviceConnection,
    target: ResourceRef,
    encoded_envelope: &[u8],
) -> Result<(), TransportError> {
    if encoded_envelope.len() > MAX_REALTIME_CRDT_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: encoded_envelope.len() as u64,
            maximum: MAX_REALTIME_CRDT_FRAME_BYTES,
        });
    }
    let mut channel = Channel::open(
        ConnectionOwner::Borrowed(connection),
        ReplicaStreamScope::RealtimeCrdt(target),
    )
    .await?;
    let invalidated = connection.session().invalidated();
    connection
        .while_current(
            invalidated,
            write_frame(&mut channel.streams.send, encoded_envelope),
        )
        .await?;
    channel.streams.finish()?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "only awaiting peer stream close/EOF after our FIN was already sent"
    )]
    let _ = read_frame(&mut channel.streams.recv, 16).await;
    Ok(())
}
