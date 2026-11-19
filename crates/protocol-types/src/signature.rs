use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

/// Signature bytes only; decoding does not verify a signature or grant access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ed25519Signature([u8; 64]);

impl Ed25519Signature {
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl WireValue for Ed25519Signature {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}
