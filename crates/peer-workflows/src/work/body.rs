use protocol_crypto::{ChunkFingerprint, DomainIndexKey, ObjectBinding, ObjectKey};
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{FileVersionId, ResourceRef};
use replica_kernel::objects::{
    ChunkDescriptor, ManifestDescriptor, ManifestNode, ManifestPosition, SealedManifest,
};

use super::{IntentError, ObjectWorkStatus};

/// Original private input. K_index is not copied into every chunk record.
pub struct ChunkWorkInput<'a> {
    pub target: ResourceRef,
    pub base: Option<FileVersionId>,
    pub index: &'a DomainIndexKey,
    pub plaintext: &'a [u8],
}

pub struct ManifestWorkInput<'a> {
    pub target: ResourceRef,
    pub base: Option<FileVersionId>,
    pub node: &'a ManifestNode,
    pub position: ManifestPosition,
}

/// The exact descriptor persisted with this private work, not shared access.
pub struct ChunkWorkPiece {
    pub status: ObjectWorkStatus,
    pub descriptor: ChunkDescriptor,
}

pub struct ManifestWorkPiece {
    pub status: ObjectWorkStatus,
    pub sealed: SealedManifest,
}

#[derive(Eq, PartialEq)]
pub(crate) enum WorkContent {
    Opaque,
    Chunk(ChunkFingerprint),
    Manifest {
        height: u64,
        length: u64,
        position: ManifestPosition,
    },
}

impl WorkContent {
    pub fn chunk_descriptor(
        &self,
        binding: ObjectBinding,
        key: ObjectKey,
    ) -> Result<ChunkDescriptor, IntentError> {
        let Self::Chunk(fingerprint) = self else {
            return Err(IntentError::InvalidObjectWork);
        };
        Ok(ChunkDescriptor::new(binding, key, *fingerprint)?)
    }

    pub fn manifest_descriptor(
        &self,
        binding: ObjectBinding,
        key: ObjectKey,
    ) -> Result<(ManifestDescriptor, ManifestPosition), IntentError> {
        let Self::Manifest {
            height,
            length,
            position,
        } = self
        else {
            return Err(IntentError::InvalidObjectWork);
        };
        let descriptor = ManifestDescriptor::new(binding, key, *height, *length)?;
        descriptor.validate_position(*position)?;
        Ok((descriptor, *position))
    }

    pub fn consistent(&self, binding: ObjectBinding, key: &ObjectKey) -> bool {
        match self {
            Self::Opaque => true,
            Self::Chunk(_) => self
                .chunk_descriptor(binding, ObjectKey::from_bytes(*key.expose_secret()))
                .is_ok(),
            Self::Manifest { .. } => self
                .manifest_descriptor(binding, ObjectKey::from_bytes(*key.expose_secret()))
                .is_ok(),
        }
    }
}

impl WireValue for WorkContent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Opaque => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Chunk(fingerprint) => {
                encoder.array(2);
                encoder.unsigned(1);
                fingerprint.encode(encoder);
            }
            Self::Manifest {
                height,
                length,
                position,
            } => {
                encoder.array(4);
                encoder.unsigned(2);
                encoder.unsigned(*height);
                encoder.unsigned(*length);
                encoder.unsigned(if *position == ManifestPosition::Root {
                    0
                } else {
                    1
                });
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match (decoder.array_len()?, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Opaque),
            (2, 1) => Ok(Self::Chunk(ChunkFingerprint::decode(decoder)?)),
            (4, 2) => Ok(Self::Manifest {
                height: decoder.unsigned()?,
                length: decoder.unsigned()?,
                position: match decoder.unsigned()? {
                    0 => ManifestPosition::Root,
                    1 => ManifestPosition::Child,
                    _ => return Err(DecodeError::UnsupportedProfile),
                },
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[cfg(test)]
mod tests {
    use protocol_types::cipher::CipherKind;
    use protocol_types::{AccessDomainId, ObjectId};
    use replica_kernel::objects::MAX_CHUNK_BYTES;
    use zeroize::Zeroizing;

    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn typed_context_codec_is_closed_and_checks_kind_lengths_and_node_role() {
        let domain = AccessDomainId::from_bytes([1; 32]);
        let index = DomainIndexKey::from_bytes(domain, [2; 32]);
        for content in [
            WorkContent::Opaque,
            WorkContent::Chunk(index.fingerprint(b"x")),
            WorkContent::Manifest {
                height: 0,
                length: 0,
                position: ManifestPosition::Root,
            },
            WorkContent::Manifest {
                height: 1,
                length: 4096,
                position: ManifestPosition::Child,
            },
        ] {
            let bytes = Zeroizing::new(content.to_canonical_bytes());
            assert!(WorkContent::from_canonical_bytes(&bytes).unwrap() == content);
            for end in 0..bytes.len() {
                assert!(WorkContent::from_canonical_bytes(&bytes[..end]).is_err());
            }
            let mut trailing = Zeroizing::new(bytes.to_vec());
            trailing.push(0);
            assert!(WorkContent::from_canonical_bytes(&trailing).is_err());
        }
        for invalid in [
            &[0x80][..],
            &[0x81, 3][..],
            &[0x82, 0, 0][..],
            &[0x82, 1, 0x40][..],
            &[0x84, 2, 0, 0, 2][..],
            &[0x84, 2, 0, 0, 0x20][..],
        ] {
            assert!(WorkContent::from_canonical_bytes(invalid).is_err());
        }
        let key = ObjectKey::from_bytes([3; 32]);
        let mut binding = ObjectBinding {
            object_id: ObjectId::from_bytes([4; 32]),
            domain_id: domain,
            kind: CipherKind::DataChunk,
            plaintext_length: 1,
        };
        let chunk = WorkContent::Chunk(index.fingerprint(b"x"));
        assert!(chunk.consistent(binding, &key));
        for invalid in [0, MAX_CHUNK_BYTES + 1] {
            assert!(!chunk.consistent(
                ObjectBinding {
                    plaintext_length: invalid,
                    ..binding
                },
                &key
            ));
        }
        binding.kind = CipherKind::ManifestBranch;
        binding.plaintext_length = 3;
        assert!(!chunk.consistent(binding, &key));
        let node = |height, length, position| WorkContent::Manifest {
            height,
            length,
            position,
        };
        assert!(node(0, 0, ManifestPosition::Root).consistent(binding, &key));
        assert!(!node(0, 0, ManifestPosition::Child).consistent(binding, &key));
        assert!(!node(1, 127, ManifestPosition::Root).consistent(binding, &key));
        assert!(!node(u64::MAX, u64::MAX, ManifestPosition::Child).consistent(binding, &key));
        binding.plaintext_length = 2;
        assert!(!node(0, 0, ManifestPosition::Root).consistent(binding, &key));
    }
}
