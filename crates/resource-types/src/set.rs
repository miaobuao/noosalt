use crate::ByteOrderedId;
use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

/// Protocol sets sorted by raw identifier bytes, not CBOR or display text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalSet<T: ByteOrderedId>(Vec<T>);

impl<T: ByteOrderedId> CanonicalSet<T> {
    pub fn new(mut members: Vec<T>) -> Self {
        members.sort_unstable();
        members.dedup();
        Self(members)
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<T: ByteOrderedId> WireValue for CanonicalSet<T> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(self.0.len() as u64);
        for member in &self.0 {
            member.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let length = decoder.array_len()?;
        // Every member consumes at least one input byte. Do not reserve from
        // untrusted counts or normalize signed, non-canonical input silently.
        if length > decoder.remaining_len() as u64 {
            return Err(DecodeError::Truncated);
        }
        let mut members = Vec::new();
        for _ in 0..length {
            let member = T::decode(decoder)?;
            if members.last().is_some_and(|last| last >= &member) {
                return Err(DecodeError::NonCanonical);
            }
            members.push(member);
        }
        Ok(Self(members))
    }
}
