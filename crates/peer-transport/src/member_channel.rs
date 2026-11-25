use protocol_types::codec::WireValue;
pub use protocol_types::conversation::MAX_MEMBER_CHANNEL_FRAME_BYTES;
use protocol_types::conversation::MemberChannelFrameV1;
use protocol_types::replication::ReplicaStreamScope;

use crate::framing::{read_frame, write_frame};
use crate::streams::{Channel, ConnectionOwner};
use crate::{DeviceConnection, TransportError};

/// Encoded canonical `MemberChannelFrameV1` ready for direct fanout over `PeerLink`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncodedMemberChannelFrame {
    wire_bytes: Vec<u8>,
}

impl EncodedMemberChannelFrame {
    pub fn wire_len(&self) -> usize {
        self.wire_bytes.len()
    }
}

/// Validates and canonically encodes `frame` for `ReplicaStreamScope::MemberChannel`.
pub fn encode_member_channel_frame(
    frame: &MemberChannelFrameV1,
) -> Result<EncodedMemberChannelFrame, TransportError> {
    frame
        .validate()
        .map_err(|_| TransportError::WrongProtocol)?;
    let wire_bytes = frame.to_canonical_bytes();
    if wire_bytes.len() > MAX_MEMBER_CHANNEL_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: wire_bytes.len() as u64,
            maximum: MAX_MEMBER_CHANNEL_FRAME_BYTES,
        });
    }
    Ok(EncodedMemberChannelFrame { wire_bytes })
}

/// Decodes and validates a wire `MemberChannelFrameV1` frame without transport compression.
pub fn decode_member_channel_frame(
    wire_bytes: &[u8],
) -> Result<MemberChannelFrameV1, TransportError> {
    if wire_bytes.len() > MAX_MEMBER_CHANNEL_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: wire_bytes.len() as u64,
            maximum: MAX_MEMBER_CHANNEL_FRAME_BYTES,
        });
    }
    MemberChannelFrameV1::from_canonical_bytes(wire_bytes)
        .map_err(|_| TransportError::WrongProtocol)
}

/// Sends a pre-encoded `EncodedMemberChannelFrame` over a multiplexed
/// `ReplicaStreamScope::MemberChannel` stream on unified `PeerLink` and waits for clean FIN ack.
pub async fn send_encoded_member_channel_frame(
    connection: &DeviceConnection,
    encoded: &EncodedMemberChannelFrame,
) -> Result<(), TransportError> {
    if encoded.wire_bytes.len() > MAX_MEMBER_CHANNEL_FRAME_BYTES {
        return Err(TransportError::ReceiveBudget {
            declared: encoded.wire_bytes.len() as u64,
            maximum: MAX_MEMBER_CHANNEL_FRAME_BYTES,
        });
    }
    let mut channel = Channel::open(
        ConnectionOwner::Borrowed(connection),
        ReplicaStreamScope::MemberChannel,
    )
    .await?;
    let invalidated = connection.session().invalidated();
    connection
        .while_current(
            invalidated,
            write_frame(&mut channel.streams.send, &encoded.wire_bytes),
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

/// Send one schema-1 `MemberChannelFrameV1` over a multiplexed
/// `ReplicaStreamScope::MemberChannel` stream on unified `PeerLink` and wait for clean FIN ack.
pub async fn send_member_channel_frame(
    connection: &DeviceConnection,
    frame: &MemberChannelFrameV1,
) -> Result<(), TransportError> {
    let encoded = encode_member_channel_frame(frame)?;
    send_encoded_member_channel_frame(connection, &encoded).await
}

/// Server-side stream handle bound to one incoming `ReplicaStreamScope::MemberChannel` stream.
#[must_use]
pub struct MemberChannelIncoming<'c> {
    channel: Channel<'c, ReplicaStreamScope>,
}

impl<'c> MemberChannelIncoming<'c> {
    pub(crate) fn new(channel: Channel<'c, ReplicaStreamScope>) -> Self {
        Self { channel }
    }

    pub fn connection(&self) -> &DeviceConnection {
        &self.channel.owner
    }

    pub async fn receive_raw(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        let invalidated = self.channel.owner.session().invalidated();
        self.channel
            .receive_frame(MAX_MEMBER_CHANNEL_FRAME_BYTES, invalidated)
            .await
    }

    pub async fn receive(&mut self) -> Result<Option<MemberChannelFrameV1>, TransportError> {
        let Some(bytes) = self.receive_raw().await? else {
            return Ok(None);
        };
        Ok(Some(decode_member_channel_frame(&bytes)?))
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.channel.streams.finish()
    }
}

#[cfg(test)]
mod tests {
    use protocol_types::{AccessDomainId, DeviceId, Subject, UserId};

    use super::*;

    fn sample_frame(payload: Vec<u8>) -> MemberChannelFrameV1 {
        MemberChannelFrameV1 {
            parent_domain: AccessDomainId::from_bytes([0x11; 32]),
            app_id: "com.noosalt.chat".to_owned(),
            channel: "sync".to_owned(),
            sender_subject: Subject {
                user: UserId::from_bytes([0x22; 32]),
                device: DeviceId::from_bytes([0x33; 32]),
            },
            payload,
        }
    }

    #[test]
    fn encode_decode_member_channel_roundtrips_canonical_frames_and_rejects_oversized() {
        let json_payload =
            br#"{"kind":"presence","state":"active","rooms":["general","ops"]}"#.repeat(600);
        assert!(json_payload.len() >= 32 * 1024);
        let big_frame = sample_frame(json_payload);
        let encoded_big = encode_member_channel_frame(&big_frame).expect("encode big");
        assert!(encoded_big.wire_len() <= MAX_MEMBER_CHANNEL_FRAME_BYTES);
        assert_eq!(
            decode_member_channel_frame(&encoded_big.wire_bytes).expect("decode big"),
            big_frame
        );

        let small_frame = sample_frame(vec![b'{'; 64]);
        let encoded_small = encode_member_channel_frame(&small_frame).expect("encode small");
        assert_eq!(
            decode_member_channel_frame(&encoded_small.wire_bytes).expect("decode small"),
            small_frame
        );

        let mut oversized_payload = sample_frame(Vec::new());
        oversized_payload.payload = vec![0u8; MAX_MEMBER_CHANNEL_FRAME_BYTES];
        assert!(matches!(
            encode_member_channel_frame(&oversized_payload),
            Err(TransportError::WrongProtocol)
        ));
        assert!(matches!(
            decode_member_channel_frame(&vec![0u8; MAX_MEMBER_CHANNEL_FRAME_BYTES + 1]),
            Err(TransportError::ReceiveBudget { .. })
        ));
    }
}
