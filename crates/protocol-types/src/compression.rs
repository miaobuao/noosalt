//! Canonical payload compression codecs negotiated inside authenticated ciphertexts or frames.

use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

/// Compression codec applied to a serialized inner payload prior to padding/encryption.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum PayloadCompressionV1 {
    #[default]
    None = 0,
    Zstd = 1,
}

impl PayloadCompressionV1 {
    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn from_tag(tag: u8) -> Result<Self, DecodeError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Zstd),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for PayloadCompressionV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.tag()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        let tag = u8::try_from(raw).map_err(|_| DecodeError::UnsupportedProfile)?;
        Self::from_tag(tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn payload_compression_roundtrips_and_rejects_unknown_tags() {
        for codec in [PayloadCompressionV1::None, PayloadCompressionV1::Zstd] {
            let encoded = codec.to_canonical_bytes();
            assert_eq!(
                PayloadCompressionV1::from_canonical_bytes(&encoded),
                Ok(codec)
            );
            assert_eq!(PayloadCompressionV1::from_tag(codec.tag()), Ok(codec));
        }

        for invalid in [2_u64, 99, u64::from(u8::MAX), u64::MAX] {
            let mut enc = Encoder::default();
            enc.unsigned(invalid);
            assert_eq!(
                PayloadCompressionV1::from_canonical_bytes(&enc.into_bytes()),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        assert_eq!(
            PayloadCompressionV1::from_tag(2),
            Err(DecodeError::UnsupportedProfile)
        );
        assert_eq!(
            PayloadCompressionV1::from_tag(99),
            Err(DecodeError::UnsupportedProfile)
        );
    }
}
