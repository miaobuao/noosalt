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
    AdmittedObjectRecord, AdmittedObjectRecordPage, BlobStorageStats, BlobWriteSessionId,
    CompactionPolicy, DomainRosterPage, FabricKv, FabricKvOp, LocalNode, NodeError,
    NodeLifecycleStatus, ObjectRecordCursor, ObjectRecordPageLimit, ObjectRecordQuery,
    RecordSummary, RecordSummaryPage, RetentionPinReceipt, RetentionPinRequest, RosterPageLimit,
    RosterPageQuery, TipsPageLimit, TipsQuery, UserDeviceStatus, UserDeviceSummary,
};
pub use hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, InboundRawStream, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawNetPort,
    RawStorePort, STORAGE_VERSION_V1, StorageGateAction, StorageGateError, StorageVersionDecision,
    check_storage_version, decode_storage_version, encode_storage_version,
    evaluate_numeric_storage_gate, evaluate_storage_gate, storage_gate_error_to_hal,
};

// Transparent re-export of L1/L0 pure value handles.
pub use replica_kernel::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, AeadBox, Argon2idParams, BaseWritePolicy,
    BatchPrepareOutcome, BlobChunkId, BlobCompressionPolicy, BlobCompressionPreset,
    BlobCompressionV1, BlobManifestV1, BlobRef, BoundedCanonicalSet, CLIENT_IDENTITY_PROFILE,
    CLIENT_PROTOCOL_PROFILE, CanonicalSet, CeremonySecret, ChildTakeoverGrant, ChunkDescriptor,
    ChunkEncoding, ChunkFingerprint, ChunkKey, ChunkLogicalLen, CipherHeaderV1, CipherKind,
    CipherObjectV1, ColdLookupRequest, ColdRecordMeta, ContentHash, CoreError, DagPolicy,
    DecodeError, Decoder, DeviceId, DeviceIdentity, DeviceRef, DeviceStatus, DomainBootstrapBundle,
    DomainControlId, DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainIndexKey,
    DomainInvitationV1, DomainState, DomainTopology, DomainVisibility, ENCRYPTED_CARD_ARMOR_PREFIX,
    Ed25519Signature, Ed25519VerifyingId, Encoder, EncryptedRecoveryCard,
    EncryptedRecoveryCardPreview, EndpointId, FastCdcSplit, GcMarkState, GcStepOutcome,
    GrantAudience, GrantableRole, GroupId, HandshakeAuth, HandshakeHello, HistorySealV1, HpkeBox,
    HpkeKeyPair, HpkePublicKey, INVITATION_ALPN, IdentityProfileId, InlinePayload,
    InvitationBundleV1, InvitationEntrypoint, InvitationId, InvitationWireReq, InvitationWireResp,
    JoinGrantLifecycle, JoinGrantSpec, JoinGrantState, KEY_DIST_INLINE_MAX_RECIPIENTS,
    KEY_SHARD_MERKLE_FANOUT, KEY_SHARD_TARGET_RECIPIENTS, KernelCheckpointV1, KernelError,
    KeyDistributionPayloadV1, KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1,
    KeyShardV1, LeaseId, LocalWorkEntry, LocalWorkReason, LogParentCap, MANIFEST_BRANCH_FANOUT,
    MAX_BLOB_CHUNKS, MAX_CHUNK_BYTES, MAX_ENCODED_CHUNK_BYTES, MAX_HISTORY_SEAL_CHUNKS,
    MAX_INITIAL_MEMBERS, MAX_INLINE_BLOB_CHUNKS, MAX_INLINE_RECORD_BYTES, MAX_INLINE_SEAL_RECORDS,
    MAX_KEY_SHARD_MERKLE_DEPTH, MAX_KEY_SHARDS, MAX_LOG_PARENTS, MAX_MANIFEST_DEPTH,
    MAX_MERGEABLE_PARENTS, MAX_RECIPIENTS_PER_KEY_SHARD, MAX_RECOVERY_HINT_BYTES,
    MAX_RETAINED_REFS_PER_RECORD, MIN_RECOVERY_PASSWORD_CHARS, ManifestBranchNodeV1,
    ManifestBranchRef, MergeableParentCap, ObjectCheckpointV1, ObjectFlags, ObjectGenesisV1,
    ObjectId, ObjectLease, ObjectNonce, OperationId, PAIRING_ALPN, PASSWORD_CARD_TYPE,
    PUBLIC_READ_ALPN, PairingBundleV1, PairingCeremonyId, PairingOfferV1, PairingWireReq,
    PairingWireResp, PeerHandshakeInitiator, PeerHandshakeResponder, PhaseSecret,
    PreparedBatchAccept, ProtocolProfileId, RECOVERY_ALPN, RangeFingerprint, RangeNodeDigest,
    ReconcileAccumulator, ReconcileBound, ReconcileIndex, ReconcileMessageV1,
    ReconcileRangePayload, ReconcileRangeV1, ReconcileStepOutput, RecordAdmissionState,
    RecordBodyV1, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes, RecoveryCardId, RecoveryCardScheme,
    RecoveryError, RecoveryHint, RecoveryMaterialBinding, RecoveryPhrase, RecoveryPublicKey,
    RecoveryWireReq, RecoveryWireResp, RecoveryWords, RefScope, RetentionPin, RetentionRef, Role,
    SchemaVersion, SealChunkCoord, SealChunkCount, SealedKeyDistribution, SignedRecordV1,
    SigningKeyPair, SpaceId, StorageEpoch, SubkeyClaimV1, SubkeyId, SymmetricKey, TakeoverProof,
    TopicId, TypeId, UserControlOp, UserControlRecordV1, UserControlSigner, UserControlState,
    UserId, UserIdentity, VerifiedPeerLink, WireValue, WriteGrantId, WriteGrantSpec, WritePolicy,
    aead_decrypt, aead_decrypt_detached, aead_encrypt, build_key_shard_merkle_tree,
    combine_range_merkle_children, compute_key_distribution_plan_root, derive_content_hash,
    derive_grant_phase_access_aad, derive_history_seal_root, derive_key_distribution_aad,
    derive_phase_secret_commit, derive_topic_keys, domain_separated_hash, hpke_seal, open_chunk,
    open_grant_phase_access_envelope, open_key_distribution_shard, open_manifest_branch,
    open_pairing_bootstrap, partition_recipients_into_shards, reconcile_step, seal_chunk,
    seal_grant_phase_access_envelope, seal_manifest_branch, seal_pairing_bootstrap,
    seal_sharded_key_distribution, split_fastcdc, verify_ed25519,
};
use zeroize::Zeroizing;

/// Loads an AEAD-sealed 32-byte seed from `(ns, key)` under the OS `KeyPort` master key,
/// or generates and seals a fresh 32-byte seed if absent (never stores endpoint keys in plaintext).
/// AAD binds `(ns_kind, ns_bucket, key)` so ciphertexts cannot be transplanted across namespaces.
pub async fn load_or_create_sealed_seed_32(
    store: &std::sync::Arc<dyn RawStorePort>,
    key_port: &std::sync::Arc<dyn KeyPort>,
    env: &dyn EnvPort,
    ns: KvNamespace,
    key: &[u8],
) -> Result<Zeroizing<[u8; 32]>, HalError> {
    let master_key = key_port.load_or_create_master_key().await?;
    let sym_key = SymmetricKey::from_bytes(*master_key);
    let (ns_kind, ns_bucket) = match ns {
        KvNamespace::Kernel(b) => (0u8, b),
        KvNamespace::Fabric(b) => (1u8, b),
        KvNamespace::TransportSecret => (2u8, 0u8),
    };
    let mut aad = Vec::with_capacity(30 + key.len());
    aad.extend_from_slice(b"spacekernel/sealed-seed/v1:");
    aad.push(ns_kind);
    aad.push(ns_bucket);
    aad.extend_from_slice(key);
    if let Some(bytes) = store.get(ns, key).await? {
        let boxed = AeadBox::from_canonical_bytes(&bytes)
            .map_err(|_| HalError::Corrupt("corrupt sealed 32-byte seed".into()))?;
        let plain = Zeroizing::new(
            aead_decrypt(&sym_key, &boxed, &aad)
                .map_err(|_| HalError::Key("failed to unseal 32-byte seed".into()))?,
        );
        if plain.len() != 32 {
            return Err(HalError::Corrupt(format!(
                "corrupt unsealed 32-byte seed (got {} bytes)",
                plain.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&plain);
        return Ok(seed);
    }
    let mut fresh = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 24];
    env.fill_random(&mut *fresh);
    env.fill_random(&mut nonce);
    let boxed = aead_encrypt(&sym_key, ObjectNonce::from_bytes(nonce), &aad, &*fresh)
        .map_err(|_| HalError::Key("failed to seal 32-byte seed".into()))?;
    store
        .commit_batch(vec![KvWriteOp::Put {
            ns,
            key: key.to_vec(),
            value: bytes::Bytes::from(boxed.to_canonical_bytes()),
        }])
        .await?;
    store.flush_durable().await?;
    Ok(fresh)
}
