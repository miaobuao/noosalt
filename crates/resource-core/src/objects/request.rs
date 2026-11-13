use std::sync::Arc;

use resource_crypto::ObjectBinding;
use resource_types::codec::{Encoder, WireValue};
use zeroize::Zeroizing;

use super::{ChunkDescriptor, ManifestDescriptor};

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
