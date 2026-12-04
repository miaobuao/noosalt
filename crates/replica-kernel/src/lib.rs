//! Pure synchronous deterministic single-step security kernel:
//! - 100% pure synchronous, zero `Future`/`async`, zero IO, zero clocks, zero `HashMap`/`HashSet`.
//! - Four orthogonal primitives (`Identity`, `AccessDomain`, `Blob`, `CausalObject`)
//!   + stateless single-step verification (`verify_and_plan_accept`, `plan_object_eviction`).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod authority;
pub mod blob;
pub mod causal;
pub mod ceremony;
pub mod error;
pub mod identity;
#[cfg(kani)]
mod kani_proofs;
pub mod key_distribution;
pub mod memory_replica;
pub mod recovery;

pub use authority::{
    ControlApplyDelta, DomainControlOp, DomainControlRecordV1, DomainFeatureFlags, DomainGenesisV1,
    DomainState, DomainTopology, GrantableRole, HistorySealV1, KeyEpochTransition,
    MAX_DOMAIN_APP_TAG_BYTES, MAX_DOMAIN_CONTROL_PARENTS, MAX_DOMAIN_LABEL_BYTES,
    MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES, MAX_HISTORY_SEAL_CHUNKS, MAX_INITIAL_MEMBERS,
    MAX_INLINE_SEAL_RECORDS, ObjectFrontierEvaluation, ObjectFrontierTipV1, PhaseFrontierSeal,
    Role, SealChunkCoord, SealChunkCount, SealedMembership, can_manage_role_transition,
    certified_replay_prefix_ids, derive_history_seal_root,
};
pub use blob::{
    BlobManifestV1, BlobRef, ChunkDescriptor, ChunkEncoding, ChunkKey, CipherHeaderV1, CipherKind,
    CipherObjectV1, MANIFEST_BRANCH_FANOUT, MAX_BLOB_CHUNKS, MAX_ENCODED_CHUNK_BYTES,
    MAX_INLINE_BLOB_CHUNKS, MAX_MANIFEST_DEPTH, MAX_READ_BLOB_BRANCH_VISITS,
    MAX_READ_BLOB_PLAN_CHUNKS, MAX_READ_BLOB_RANGE_BYTES, ManifestBranchNodeV1, ManifestBranchRef,
    SealedChunk, open_chunk, open_manifest_branch, read_blob_range, seal_chunk,
    seal_manifest_branch, verify_manifest_branch_header_binding,
};
pub use causal::{
    AcceptOutcome, AcceptPlan, AdmissionContextView, AdmissionOrigin, BaseWritePolicy,
    DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy, InlinePayload, LocalWorkEntry, LocalWorkReason,
    MAX_INLINE_RECORD_BYTES, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    MergeableParentCap, ObjectEvictionDelta, ObjectFlags, ObjectGenesisV1, ObjectHeadCoreV1,
    ObjectHeadStateV1, RecordAcceptDelta, RecordAdmissionState, RecordBodyV1, RecordContextV1,
    RecordMetaV1, RecordPayloadV1, RecordPlaintextV1, RefScope, RetentionRef, SignedRecordV1,
    SubkeyClaimV1, WritePolicy, can_user_edit_object, check_base_write_policy,
    evaluate_base_write_policy, harvest_sealed_frontier_witnesses, plan_object_eviction,
    validate_external_payload_retention, validate_genesis_retention_refs,
    validate_no_compression_flag, validate_phase_secret, verify_and_plan_accept,
};
pub use ceremony::{
    CeremonySecret, DomainBootstrapBundle, DomainInvitationV1, GrantAudience, InvitationBundleV1,
    InvitationEntrypoint, InvitationWireReq, InvitationWireResp, JoinGrantLifecycle, JoinGrantSpec,
    JoinGrantState, PairingBundleV1, PairingOfferV1, PairingWireReq, PairingWireResp,
    RecoveryAssistBundleV1, RecoveryWireReq, RecoveryWireResp, open_pairing_bootstrap,
    seal_pairing_bootstrap,
};
pub use error::KernelError;
pub use identity::{
    DeviceEndpointBeaconV1, DeviceEndpointDirectory, DeviceIdentity, DeviceStatus, HandshakeAuth,
    HandshakeHello, MAX_ENDPOINT_BEACON_ADDR_BYTES, MAX_ENDPOINT_BEACON_ADDRS,
    MAX_HANDSHAKE_META_BYTES, PeerHandshakeInitiator, PeerHandshakeResponder,
    USER_CONTROL_GENESIS_PREV_HASH, UserControlOp, UserControlRecordV1, UserControlSigner,
    UserControlState, UserDeviceTable, UserIdentity, VerifiedPeerLink,
};
pub use key_distribution::{
    KEY_DIST_INLINE_MAX_RECIPIENTS, KEY_SHARD_MERKLE_FANOUT, KEY_SHARD_TARGET_RECIPIENTS,
    KeyDistributionPayloadV1, KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1,
    KeyShardV1, MAX_KEY_SHARD_MERKLE_DEPTH, MAX_KEY_SHARDS, MAX_RECIPIENTS_PER_KEY_SHARD,
    RangeNodeDigest, RotationContext, SealedKeyDistribution, build_key_shard_merkle_tree,
    combine_range_merkle_children, compute_key_distribution_plan_root,
    derive_grant_phase_access_aad, derive_key_distribution_aad, derive_parents_digest,
    open_grant_phase_access_envelope, open_key_distribution_shard,
    partition_recipients_into_shards, seal_grant_phase_access_envelope,
    seal_sharded_key_distribution, validate_key_distribution_payload,
};
pub use memory_replica::MemoryReplica;
pub use recovery::{
    Argon2idParams, CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE, ENCRYPTED_CARD_ARMOR_PREFIX,
    EncryptedRecoveryCard, EncryptedRecoveryCardPreview, MAX_RECOVERY_HINT_BYTES,
    MIN_RECOVERY_PASSWORD_CHARS, PASSWORD_CARD_TYPE, PLAINTEXT_CARD_TYPE, RecoveryCard,
    RecoveryCardBytes, RecoveryCardScheme, RecoveryError, RecoveryHint, RecoveryMaterialBinding,
    RecoveryPhrase, RecoveryWords,
};

// Transparent re-export of core value handles.
pub use protocol_core::{
    AEAD_TAG_BYTES, AccessDomainId, AeadBox, BlobChunkId, BlobCompressionPolicy,
    BlobCompressionPreset, BlobCompressionV1, BoundedCanonicalSet, CanonicalSet,
    CanonicalSubnetPrefix, ChunkFingerprint, ChunkLogicalLen, ContentHash, CoreError, DecodeError,
    Decoder, DeviceId, DeviceRef, DomainControlId, DomainIndexKey, Ed25519PublicKey,
    Ed25519Signature, Ed25519VerifyingId, Encoder, EndpointId, FastCdcSplit, GroupId, HpkeBox,
    HpkeKeyPair, HpkePublicKey, IdentityProfileId, InvitationId, MAX_AEAD_CIPHERTEXT_BYTES,
    MAX_CHUNK_BYTES, MAX_DETACHED_AEAD_CIPHERTEXT_BYTES, MAX_RECONCILE_OFFER_IDS_PER_STEP,
    ObjectId, ObjectNonce, OperationId, PairingCeremonyId, PhaseSecret, ProtocolProfileId,
    RECONCILE_ID_LIST_THRESHOLD, RECONCILE_SPLIT_FACTOR, RangeFingerprint, ReconcileAccumulator,
    ReconcileBound, ReconcileIndex, ReconcileMessageV1, ReconcileRangePayload, ReconcileRangeV1,
    ReconcileStepOutput, ReconcileStore, RecordId, RecoveryCardId, RecoveryPublicKey,
    STORAGE_VERSION_V1, SchemaVersion, SigningKeyPair, SpaceId, StorageGateAction,
    StorageGateError, StorageVersionDecision, SubkeyId, SymmetricKey, TopicId, TopicScope, TypeId,
    UserId, WireValue, aead_decrypt, aead_decrypt_detached, aead_encrypt, aead_encrypt_detached,
    check_storage_version, decode_storage_version, derive_content_hash, derive_phase_secret_commit,
    derive_scoped_topic_keys, derive_topic_keys, domain_separated_hash, encode_storage_version,
    evaluate_numeric_storage_gate, evaluate_storage_gate, extract_public_ip_from_addrs,
    extract_public_ip_from_socket_addr, hpke_seal, initial_message_for_store, is_non_public_ip,
    is_non_public_ipv4, is_non_public_ipv6, normalize_ip, reconcile_step,
    reconcile_step_with_store, split_fastcdc, verify_ed25519,
};
