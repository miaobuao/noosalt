//! Core protocol primitives:
//! - Pure Rust deterministic RFC 8949 CBOR, strong typed IDs, and domain-separated cryptography.
//! - Strictly isolated `blob_compression` module (the sole workspace boundary allowed to link
//!   `zstd` / `zstd-sys`, exclusively serving encrypted blob data-chunk transparent compression).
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
pub mod net;
pub mod reconcile;
pub mod version;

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
    MAX_AEAD_CIPHERTEXT_BYTES, MAX_DETACHED_AEAD_CIPHERTEXT_BYTES, MAX_HPKE_CIPHERTEXT_BYTES,
    PhaseSecret, SigningKeyPair, SymmetricKey, TopicScope, aead_decrypt, aead_decrypt_detached,
    aead_encrypt, aead_encrypt_detached, derive_content_hash, derive_content_hash_parts,
    derive_content_hash_wire, derive_object_id, derive_object_id_wire, derive_phase_secret_commit,
    derive_record_aad, derive_record_aad_wire, derive_record_id, derive_record_id_wire,
    derive_record_sig_msg, derive_record_sig_msg_wire, derive_scoped_topic_keys, derive_subkey_id,
    derive_topic_keys, domain_separated_hash, hpke_seal, split_fastcdc, verify_ed25519,
};
pub use error::{CoreError, DecodeError};
pub use ids::{
    AccessDomainId, BlobChunkId, BoundedCanonicalSet, ByteOrderedId, CanonicalSet,
    ChunkFingerprint, ContentHash, DeviceId, DeviceRef, DomainControlId, Ed25519PublicKey,
    Ed25519Signature, Ed25519VerifyingId, EndpointId, GroupId, HpkePublicKey, IdentityProfileId,
    InvitationId, ObjectId, ObjectNonce, OperationId, PairingCeremonyId, ProtocolProfileId,
    RecordId, RecoveryCardId, RecoveryPublicKey, SpaceId, SubkeyId, TopicId, TypeId, UserId,
};
pub use net::{
    CanonicalSubnetPrefix, extract_public_ip_from_addrs, extract_public_ip_from_socket_addr,
    is_non_public_ip, is_non_public_ipv4, is_non_public_ipv6, normalize_ip,
};
pub use reconcile::{
    MAX_RECONCILE_IDS_PER_RANGE, MAX_RECONCILE_OFFER_IDS_PER_STEP, MAX_RECONCILE_RANGES_PER_FRAME,
    MAX_RECONCILE_TOTAL_IDS_PER_FRAME, RECONCILE_ID_LIST_THRESHOLD, RECONCILE_SPLIT_FACTOR,
    RangeFingerprint, ReconcileAccumulator, ReconcileBound, ReconcileIndex, ReconcileMessageV1,
    ReconcileRangePayload, ReconcileRangeV1, ReconcileStepOutput, ReconcileStore, add_u256_mod,
    initial_message_for_store, reconcile_step, reconcile_step_with_store, record_id_to_u256,
    sub_u256_mod,
};
pub use version::{
    STORAGE_VERSION_V1, StorageGateAction, StorageGateError, StorageVersionDecision,
    check_storage_version, decode_storage_version, encode_storage_version,
    evaluate_numeric_storage_gate, evaluate_storage_gate,
};
