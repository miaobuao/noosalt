//! L2 Node Substrate: single-node durable kernel engine (`engine::LocalNode`)
//! and domain-agnostic peripheral HAL ports (`hal::*`).
//!
//! Strictly depends ONLY on L1 `causal-kernel` (zero `iroh`, `rusqlite`, `web-sys`,
//! and zero L3 distributed sync concepts).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod engine;
pub mod hal;
pub mod mem_hal;

pub use engine::{
    AdmittedObjectRecord, BlobStorageStats, BlobWriteSessionId, FabricKv, FabricKvOp, LocalNode,
    NodeError, RecordSummary, RecordSummaryPage, RetentionPinReceipt, RetentionPinRequest,
    TipsQuery,
};
pub use hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, InboundRawStream, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawNetPort,
    RawStorePort,
};

// Transparent re-export of L1/L0 pure value handles.
pub use causal_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef, CanonicalSet,
    ChildTakeoverGrant, ChunkDescriptor, ChunkFingerprint, CipherHeaderV1, CipherKind,
    CipherObjectV1, ContentHash, CoreError, DagPolicy, DecodeError, Decoder, DeviceId,
    DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainIndexKey, DomainState, DomainVisibility, Ed25519Signature, Encoder,
    EndpointId, FastCdcSplit, GcStepOutcome, GroupId, HandshakeAuth, HandshakeHello, HpkeBox,
    HpkeKeyPair, HpkePublicKey, InboundState, KernelError, LeaseId, LocalWorkEntry,
    MAX_CHUNK_BYTES, MAX_INLINE_RECORD_BYTES, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectLease, ObjectNonce,
    PeerCaps, PeerHandshakeInitiator, PeerHandshakeResponder, PhaseSecret, RecordBodyV1,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RefScope, RetentionPin,
    RetentionRef, Role, SchemaVersion, SignedRecordV1, SigningKeyPair, StorageClass, StorageEpoch,
    SubkeyClaimV1, SubkeyId, SymmetricKey, TakeoverProof, TopicId, TypeId, UserControlOp,
    UserControlRecordV1, UserControlState, UserId, UserIdentity, VerifiedPeerLink, WireValue,
    WriteGrantId, WriteGrantSpec, WritePolicy, aead_decrypt, aead_encrypt, derive_content_hash,
    derive_topic_keys, domain_separated_hash, hpke_seal, split_fastcdc, verify_ed25519,
};
