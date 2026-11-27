//! L0 Core Primitives:
//! - Pure Rust deterministic RFC 8949 CBOR, strong typed IDs, and domain-separated cryptography.
//! - Strictly isolated `blob_compression` module (the sole workspace boundary allowed to link
//!   `zstd` / `zstd-sys`, exclusively serving L1 `Blob` `DataChunk` transparent compression).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod blob_compression;
pub mod cbor;
pub mod crypto;
pub mod error;
pub mod ids;
#[cfg(kani)]
mod kani_proofs;

pub use blob_compression::{
    BLOB_MIN_COMPRESS_BYTES, BLOB_MIN_SAVINGS_BYTES, BLOB_PROBE_MAX_RATIO_PERCENT,
    BLOB_PROBE_SLICE_BYTES, BLOB_PROBE_THRESHOLD_BYTES, BLOB_ZSTD_MAX_WINDOW_LOG,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, ChunkLogicalLen,
    CompressedChunk, MAX_CHUNK_BYTES, MAX_CHUNK_BYTES_U32, compress_blob_chunk,
    decompress_blob_chunk_exact, decompress_blob_chunk_exact_owned,
};
pub use cbor::{Decoder, Encoder, MAX_DECODE_PREALLOC_BYTES, SchemaVersion, WireValue};
pub use crypto::{
    AEAD_TAG_BYTES, AeadBox, DomainIndexKey, FastCdcSplit, HpkeBox, HpkeKeyPair,
    MAX_AEAD_CIPHERTEXT_BYTES, MAX_HPKE_CIPHERTEXT_BYTES, PhaseSecret, SigningKeyPair,
    SymmetricKey, aead_decrypt, aead_decrypt_detached, aead_encrypt, derive_content_hash,
    derive_content_hash_parts, derive_content_hash_wire, derive_object_id, derive_object_id_wire,
    derive_phase_secret_commit, derive_record_aad, derive_record_aad_wire, derive_record_id,
    derive_record_id_wire, derive_record_sig_msg, derive_record_sig_msg_wire, derive_subkey_id,
    derive_topic_keys, domain_separated_hash, hpke_seal, split_fastcdc, verify_ed25519,
};
pub use error::{CoreError, DecodeError};
pub use ids::{
    AccessDomainId, BlobChunkId, BoundedCanonicalSet, ByteOrderedId, CanonicalSet,
    ChunkFingerprint, ContentHash, DeviceId, DeviceRef, DomainControlId, Ed25519Signature,
    Ed25519VerifyingId, EndpointId, GroupId, HpkePublicKey, IdentityProfileId, InvitationId,
    ObjectId, ObjectNonce, OperationId, PairingCeremonyId, ProtocolProfileId, RecordId,
    RecoveryCardId, RecoveryPublicKey, SpaceId, StorageEpoch, SubkeyId, TopicId, TypeId, UserId,
    WriteGrantId,
};
