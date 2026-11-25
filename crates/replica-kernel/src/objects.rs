//! Private file-manifest rules and bounded, incremental body validation.
//! These proofs establish neither caller authority nor persistence/retention.

use std::fmt;

use protocol_crypto::{
    AeadOpenedPlaintext, CryptoError, DomainIndexKey, EntropySource, ObjectBinding, open_object,
    seal_object,
};
use protocol_types::CanonicalSet;
use protocol_types::cipher::{CipherKind, CipherObjectV1};
use protocol_types::codec::DecodeError;

mod descriptor;
pub use descriptor::{ChunkDescriptor, ManifestDescriptor};
mod manifest;
pub use manifest::{
    ManifestNode, ManifestPosition, PendingManifest, SealedManifest, ValidatedManifestNode,
};
pub use manifest::{open_manifest, seal_manifest};
mod validation;
pub use validation::{
    BodyValidationCheckpoint, FileBodyClosureValidation, FileBodyTraversal, FileBodyValidation,
    ValidatedFileBody, ValidatedFileBodyClosure,
};
mod reading;
mod request;
pub use reading::{FileRangeFragment, FileRangeReader, RangeReadCheckpoint};
mod chunking;
pub use chunking::{ChunkBoundary, ChunkingCheckpoint, FileChunker};
mod building;
pub use building::ManifestBuilder;
mod joining;
pub use joining::ManifestConcat;
mod splitting;
pub use splitting::{ManifestSplit, SplitManifestRoots};
mod replacing;
pub use replacing::ManifestReplace;
mod editing;
pub use editing::{EditChunkingCheckpoint, FileEditChunker, RechunkedRange};
mod edit_building;
pub use edit_building::{EditBuildCheckpoint, FileEditBuilder};
#[cfg(kani)]
mod kani_proofs;

/// Physical node/chunk boundaries, not file-size or member-count limits.
pub const MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const MIN_CHUNK_BYTES: u64 = 256 * 1024;
pub const AVERAGE_CHUNK_BYTES: u64 = 1024 * 1024;
pub const MAX_MANIFEST_ENTRIES: usize = 128;
pub const MIN_MANIFEST_ENTRIES: usize = MAX_MANIFEST_ENTRIES / 2;
// Four 32-byte fields, the schema, and a chunk length of at most 4 MiB.
pub const MAX_MANIFEST_PLAINTEXT_BYTES: usize = 5 + MAX_MANIFEST_ENTRIES * 143;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObjectError {
    Crypto(CryptoError),
    Decode(DecodeError),
    WrongDomain,
    InvalidDescriptor,
    InvalidManifest,
    InvalidOccupancy,
    LengthOverflow,
    HeightOverflow,
    ChildrenMismatch,
    FingerprintMismatch,
    IncompleteValidation,
    ValidationComplete,
    InputFinished,
    InputRequired,
    PendingOutput,
    NoPendingOutput,
    IncompleteBuild,
    PreparationMismatch,
    InvalidRange,
    IncompleteRead,
    UnalignedCut { start: u64, end: u64 },
}

impl From<CryptoError> for ObjectError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<DecodeError> for ObjectError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ObjectError {}

pub struct SealedChunk {
    pub object: CipherObjectV1,
    pub descriptor: ChunkDescriptor,
}

pub fn seal_chunk(
    index: &DomainIndexKey,
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<SealedChunk, ObjectError> {
    if plaintext.is_empty() || plaintext.len() as u64 > MAX_CHUNK_BYTES {
        return Err(ObjectError::InvalidDescriptor);
    }
    let sealed = seal_object(
        index.domain(),
        CipherKind::DataChunk,
        CanonicalSet::new(Vec::new()),
        plaintext,
        entropy,
    )?;
    let binding = ObjectBinding {
        object_id: sealed.object.id(),
        domain_id: index.domain(),
        kind: CipherKind::DataChunk,
        plaintext_length: plaintext.len() as u64,
    };
    Ok(SealedChunk {
        object: sealed.object,
        descriptor: ChunkDescriptor::new(binding, sealed.key, index.fingerprint(plaintext))?,
    })
}

/// No unauthenticated prefix is returned. File-format bytes remain opaque.
pub fn open_chunk(
    object: &CipherObjectV1,
    descriptor: &ChunkDescriptor,
    index: &DomainIndexKey,
) -> Result<AeadOpenedPlaintext, ObjectError> {
    if descriptor.binding().domain_id != index.domain() {
        return Err(ObjectError::WrongDomain);
    }
    let plaintext = open_object(object, descriptor.binding(), descriptor.key())?;
    if !index.verify(plaintext.as_bytes(), descriptor.fingerprint()) {
        return Err(ObjectError::FingerprintMismatch);
    }
    Ok(plaintext)
}
