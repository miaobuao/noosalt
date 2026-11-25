//! L2 Node Substrate: single-node durable kernel engine (`engine::LocalNode`)
//! and domain-agnostic peripheral HAL ports (`hal::*`).
//!
//! Strictly depends ONLY on L1 `replica-kernel` (zero `iroh`, `rusqlite`, `web-sys`,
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
    TipsQuery, UserDeviceSummary,
};
pub use hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, InboundRawStream, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawNetPort,
    RawStorePort,
};

// Transparent re-export of L1/L0 pure value handles.
pub use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, Argon2idParams, BaseWritePolicy,
    BlobChunkId, BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef,
    CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE, CanonicalSet, ChildTakeoverGrant,
    ChunkDescriptor, ChunkFingerprint, CipherHeaderV1, CipherKind, CipherObjectV1, ContentHash,
    CoreError, DagPolicy, DecodeError, Decoder, DeviceId, DeviceIdentity, DeviceRef,
    DomainBootstrapBundle, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainIndexKey, DomainInvitationV1, DomainState, DomainVisibility,
    ENCRYPTED_CARD_ARMOR_PREFIX, Ed25519Signature, Encoder, EncryptedRecoveryCard,
    EncryptedRecoveryCardPreview, EndpointId, FastCdcSplit, GcStepOutcome, GrantAudience, GroupId,
    HandshakeAuth, HandshakeHello, HistorySealV1, HpkeBox, HpkeKeyPair, HpkePublicKey,
    INVITATION_ALPN, IdentityProfileId, InboundState, InvitationBundleV1, InvitationEntrypoint,
    InvitationId, InvitationWireReq, InvitationWireResp, JoinGrantSpec, JoinGrantState,
    KernelError, LeaseId, LocalWorkEntry, MAX_CHUNK_BYTES, MAX_HISTORY_SEAL_CHUNKS,
    MAX_INLINE_RECORD_BYTES, MAX_INLINE_SEAL_RECORDS, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS,
    MAX_RECOVERY_HINT_BYTES, MAX_RETAINED_REFS_PER_RECORD, MIN_RECOVERY_PASSWORD_CHARS,
    ObjectFlags, ObjectGenesisV1, ObjectId, ObjectLease, ObjectNonce, OperationId, PAIRING_ALPN,
    PASSWORD_CARD_TYPE, PUBLIC_READ_ALPN, PairingBundleV1, PairingCeremonyId, PairingOfferV1,
    PairingWireReq, PairingWireResp, PeerHandshakeInitiator, PeerHandshakeResponder, PhaseSecret,
    ProtocolProfileId, RECOVERY_ALPN, RecordBodyV1, RecordContextV1, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes, RecoveryCardId,
    RecoveryError, RecoveryMaterialBinding, RecoveryPhrase, RecoveryPublicKey, RecoveryWireReq,
    RecoveryWireResp, RecoveryWords, RefScope, RetentionPin, RetentionRef, Role, SchemaVersion,
    SignedRecordV1, SigningKeyPair, SpaceId, StorageEpoch, SubkeyClaimV1, SubkeyId, SymmetricKey,
    TakeoverProof, TopicId, TypeId, UserControlOp, UserControlRecordV1, UserControlSigner,
    UserControlState, UserId, UserIdentity, VerifiedPeerLink, WireValue, WriteGrantId,
    WriteGrantSpec, WritePolicy, aead_decrypt, aead_encrypt, derive_content_hash,
    derive_history_seal_root, derive_phase_secret_commit, derive_topic_keys, domain_separated_hash,
    hpke_seal, open_pairing_bootstrap, phase_secret_to_bytes, seal_pairing_bootstrap,
    split_fastcdc, verify_ed25519,
};
