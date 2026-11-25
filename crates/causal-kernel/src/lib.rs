//! L1 Verifiable Pure Synchronous Kernel:
//! - 100% pure synchronous, zero `Future`/`async`, zero IO, zero clocks, zero `HashMap`/`HashSet`.
//! - Four orthogonal primitives (`Identity`, `AccessDomain`, `Blob`, `CausalObject`)
//!   + single semantic admission entry (`Kernel::accept_record`).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod blob;
pub mod causal;
pub mod domain;
pub mod error;
pub mod identity;
#[cfg(kani)]
mod kani_proofs;

pub use blob::{
    BlobRef, ChunkDescriptor, CipherHeaderV1, CipherKind, CipherObjectV1, SealedChunk, open_chunk,
    read_blob_range, seal_chunk,
};
pub use causal::{
    AcceptOutcome, AdmissionOrigin, BaseWritePolicy, DagPolicy, GcMarkCheckpoint, GcStepOutcome,
    InboundState, Kernel, LeaseId, LocalWorkEntry, MAX_INLINE_RECORD_BYTES, MAX_LOG_PARENTS,
    MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectLease,
    ObjectState, RecordBodyV1, RecordContextV1, RecordPayloadV1, RecordPlaintextV1, RefScope,
    RetentionPin, RetentionRef, SignedRecordV1, SubkeyClaimV1, WritePolicy,
    validate_external_payload_retention, validate_no_compression_flag,
};
pub use domain::{
    ChildTakeoverGrant, DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainState,
    DomainVisibility, Role, TakeoverProof, WriteGrantSpec,
};
pub use error::KernelError;
pub use identity::{
    DeviceIdentity, HandshakeAuth, HandshakeHello, PeerCaps, PeerHandshakeInitiator,
    PeerHandshakeResponder, StorageClass, UserControlOp, UserControlRecordV1, UserControlState,
    UserIdentity, VerifiedPeerLink,
};

// Transparent re-export of L0 pure value handles.
pub use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, BlobCompressionPolicy, BlobCompressionPreset,
    BlobCompressionV1, CanonicalSet, ChunkFingerprint, ContentHash, CoreError, DecodeError,
    Decoder, DeviceId, DeviceRef, DomainControlId, DomainIndexKey, Ed25519Signature, Encoder,
    EndpointId, FastCdcSplit, GroupId, HpkeBox, HpkeKeyPair, HpkePublicKey, MAX_CHUNK_BYTES,
    ObjectId, ObjectNonce, PhaseSecret, RecordId, SchemaVersion, SigningKeyPair, StorageEpoch,
    SubkeyId, SymmetricKey, TopicId, TypeId, UserId, WireValue, WriteGrantId, aead_decrypt,
    aead_encrypt, derive_content_hash, derive_topic_keys, domain_separated_hash, hpke_seal,
    split_fastcdc, verify_ed25519,
};
