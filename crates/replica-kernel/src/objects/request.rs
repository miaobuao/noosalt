use std::sync::Arc;

use protocol_crypto::ObjectBinding;
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use zeroize::Zeroizing;

use super::{ChunkDescriptor, ManifestDescriptor, ManifestPosition};

pub(super) enum ManifestInput {
    Root(Arc<ManifestDescriptor>),
    Child(ManifestDescriptor),
}

impl ManifestInput {
    pub fn expected(&self) -> (&ManifestDescriptor, ManifestPosition) {
        match self {
            Self::Root(descriptor) => (descriptor, ManifestPosition::Root),
            Self::Child(descriptor) => (descriptor, ManifestPosition::Child),
        }
    }

    pub fn height(&self) -> u64 {
        self.expected().0.height()
    }
}

impl WireValue for ManifestInput {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        let (descriptor, position) = self.expected();
        encoder.unsigned(u64::from(position == ManifestPosition::Child));
        descriptor.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let position = decoder.unsigned()?;
        if position > 1 {
            return Err(DecodeError::InvalidValue);
        }
        let descriptor = ManifestDescriptor::decode(decoder)?;
        Ok(if position == 0 {
            Self::Root(Arc::new(descriptor))
        } else {
            Self::Child(descriptor)
        })
    }
}

pub(super) enum ObjectRequest {
    Chunk(ChunkDescriptor),
    Manifest(ManifestDescriptor),
    Root(Arc<ManifestDescriptor>),
}

impl ObjectRequest {
    pub fn binding(&self) -> ObjectBinding {
        match self {
            Self::Chunk(descriptor) => descriptor.binding(),
            Self::Manifest(descriptor) => descriptor.binding(),
            Self::Root(descriptor) => descriptor.binding(),
        }
    }

    pub fn context(&self) -> [u8; 32] {
        let mut encoder = Encoder::default();
        encoder.array(2);
        match self {
            Self::Chunk(descriptor) => {
                encoder.unsigned(0);
                descriptor.encode(&mut encoder);
            }
            Self::Manifest(descriptor) => {
                encoder.unsigned(2);
                descriptor.encode(&mut encoder);
            }
            Self::Root(descriptor) => {
                encoder.unsigned(1);
                descriptor.encode(&mut encoder);
            }
        }
        let bytes = Zeroizing::new(encoder.into_bytes());
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-private-validation-context-v1");
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }
}
