//! Single-node durable substrate engine (`LocalNode`) over fine-grained normalized ACID KV rows
//! and domain-agnostic peripheral HAL ports (`hal::*`).
//!
//! Depends strictly on `replica-kernel` with zero network/SQLite/WASM driver dependencies and
//! zero distributed synchronization concepts.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod admission;
pub mod blob_store;
pub mod gc;
pub mod hal;
#[cfg(kani)]
mod kani_proofs;
pub mod lifecycle;
pub mod local_kv;
pub mod mem_hal;
pub mod queries;
pub mod store_schema;

pub use blob_store::{BlobStorageStats, BlobWriteSessionId};
pub use gc::{
    DomainRetentionPinRequest, DomainStorageAccounting, GcMarkState, GcStepOutcome, LeaseId,
    MAX_RETENTION_PIN_CHUNKS, NodeStorageAccounting, ObjectLease, RetentionPin,
    RetentionPinReceipt, RetentionPinRequest, StorageReclaimReport, merge_retention_pin_ttl,
};
pub use hal::{
    AlpnId, ByteStream, CanonicalSubnetPrefix, EnvPort, HalError, HalFuture, KeyHostSecurityTier,
    KeyPort, KeyRange, KvNamespace, KvPage, KvWriteOp, MeshEvent, PageCursor, RawConnection,
    RawNetPort, RawStorePort, STORAGE_VERSION_V1, ScanDirection, StorageGateAction,
    StorageGateError, StorageVersionDecision, check_storage_version, decode_storage_version,
    encode_storage_version, evaluate_numeric_storage_gate, evaluate_storage_gate,
    extract_public_ip_from_addrs, extract_public_ip_from_socket_addr, is_non_public_ip,
    is_non_public_ipv4, is_non_public_ipv6, normalize_ip, storage_gate_error_to_hal,
};
pub use lifecycle::{LocalNode, NodeError, NodeLifecycleStatus};
pub use local_kv::{FabricKv, FabricKvOp, ServiceKv, ServiceKvOp};
pub use queries::{
    AdmittedObjectRecord, AdmittedObjectRecordPage, BlobSyncMode, DomainReconcileStore,
    DomainRosterPage, DomainSyncSummary, EAGER_INLINE_BLOB_MAX_BYTES, HeadKeyDistKind,
    IncrementalReconcileStore, ObjectHeadSummary, ObjectRecordCursor, ObjectRecordPageLimit,
    ObjectRecordQuery, RecordSummary, RecordSummaryPage, RosterPageLimit, RosterPageQuery,
    SubkeyOriginPage, SubkeyOriginQuery, SubkeyOriginSummary, TipsPageLimit, TipsQuery,
    UserDeviceStatus, UserDeviceSummary,
};
pub use store_schema::CachePolicy;

// Transparent re-export of pure value handles from `replica-kernel`.
pub use replica_kernel::{
    AEAD_TAG_BYTES, AcceptOutcome, AcceptPlan, AccessDomainId, AdmissionContextView,
    AdmissionOrigin, AeadBox, Argon2idParams, BaseWritePolicy, BlobChunkId, BlobCompressionPolicy,
    BlobCompressionPreset, BlobCompressionV1, BlobManifestV1, BlobRef, BoundedCanonicalSet,
    CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE, CanonicalSet, CeremonySecret,
    ChunkDescriptor, ChunkEncoding, ChunkFingerprint, ChunkKey, ChunkLogicalLen, CipherHeaderV1,
    CipherKind, CipherObjectV1, ContentHash, ControlApplyDelta, CoreError,
    DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy, DecodeError, Decoder, DeviceEndpointBeaconV1,
    DeviceEndpointDirectory, DeviceId, DeviceIdentity, DeviceRef, DeviceStatus,
    DomainBootstrapBundle, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainFeatureFlags, DomainGenesisV1, DomainIndexKey, DomainInvitationV1, DomainState,
    DomainTopology, ENCRYPTED_CARD_ARMOR_PREFIX, Ed25519PublicKey, Ed25519Signature,
    Ed25519VerifyingId, Encoder, EncryptedRecoveryCard, EncryptedRecoveryCardPreview, EndpointId,
    FastCdcSplit, GrantAudience, GrantableRole, GroupId, HandshakeAuth, HandshakeHello,
    HistorySealV1, HpkeBox, HpkeKeyPair, HpkePublicKey, IdentityProfileId, InlinePayload,
    InvitationBundleV1, InvitationEntrypoint, InvitationId, InvitationWireReq, InvitationWireResp,
    JoinGrantLifecycle, JoinGrantSpec, JoinGrantState, KEY_DIST_INLINE_MAX_RECIPIENTS,
    KEY_SHARD_MERKLE_FANOUT, KEY_SHARD_TARGET_RECIPIENTS, KernelError, KeyDistributionPayloadV1,
    KeyEpochTransition, KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1,
    KeyShardV1, LocalWorkEntry, LocalWorkReason, MANIFEST_BRANCH_FANOUT, MAX_AEAD_CIPHERTEXT_BYTES,
    MAX_BLOB_CHUNKS, MAX_CHUNK_BYTES, MAX_DETACHED_AEAD_CIPHERTEXT_BYTES, MAX_DOMAIN_APP_TAG_BYTES,
    MAX_DOMAIN_CONTROL_PARENTS, MAX_DOMAIN_LABEL_BYTES, MAX_ENCODED_CHUNK_BYTES,
    MAX_ENDPOINT_BEACON_ADDR_BYTES, MAX_ENDPOINT_BEACON_ADDRS,
    MAX_GRANT_PHASE_ACCESS_ENVELOPE_BYTES, MAX_HISTORY_SEAL_CHUNKS, MAX_INITIAL_MEMBERS,
    MAX_INLINE_BLOB_CHUNKS, MAX_INLINE_RECORD_BYTES, MAX_INLINE_SEAL_RECORDS,
    MAX_KEY_SHARD_MERKLE_DEPTH, MAX_KEY_SHARDS, MAX_MANIFEST_DEPTH, MAX_MERGEABLE_PARENTS,
    MAX_RECIPIENTS_PER_KEY_SHARD, MAX_RECOVERY_HINT_BYTES, MAX_RETAINED_REFS_PER_RECORD,
    MIN_RECOVERY_PASSWORD_CHARS, ManifestBranchNodeV1, ManifestBranchRef, MemoryReplica,
    MergeableParentCap, ObjectEvictionDelta, ObjectFlags, ObjectFrontierEvaluation,
    ObjectFrontierTipV1, ObjectGenesisV1, ObjectHeadCoreV1, ObjectHeadStateV1, ObjectId,
    ObjectNonce, OperationId, PASSWORD_CARD_TYPE, PLAINTEXT_CARD_TYPE, PairingBundleV1,
    PairingCeremonyId, PairingOfferV1, PairingWireReq, PairingWireResp, PeerHandshakeInitiator,
    PeerHandshakeResponder, PhaseFrontierSeal, PhaseSecret, ProtocolProfileId, RangeFingerprint,
    RangeNodeDigest, ReconcileAccumulator, ReconcileBound, ReconcileIndex, ReconcileMessageV1,
    ReconcileRangePayload, ReconcileRangeV1, ReconcileStepOutput, ReconcileStore,
    RecordAcceptDelta, RecordAdmissionState, RecordBodyV1, RecordContextV1, RecordId, RecordMetaV1,
    RecordPayloadV1, RecordPlaintextV1, RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes,
    RecoveryCardId, RecoveryCardScheme, RecoveryError, RecoveryHint, RecoveryMaterialBinding,
    RecoveryPhrase, RecoveryPublicKey, RecoveryWireReq, RecoveryWireResp, RecoveryWords, RefScope,
    RetentionRef, Role, RotationContext, SchemaVersion, SealChunkCoord, SealChunkCount,
    SealedChunk, SealedKeyDistribution, SealedMembership, SignedRecordV1, SigningKeyPair, SpaceId,
    SubkeyClaimV1, SubkeyId, SymmetricKey, TopicId, TopicScope, TypeId,
    USER_CONTROL_GENESIS_PREV_HASH, UserControlOp, UserControlRecordV1, UserControlSigner,
    UserControlState, UserId, UserIdentity, VerifiedPeerLink, WireValue, WritePolicy, aead_decrypt,
    aead_decrypt_detached, aead_encrypt, aead_encrypt_detached, build_key_shard_merkle_tree,
    can_manage_role_transition, can_user_edit_object, certified_replay_prefix_ids,
    combine_range_merkle_children, compute_key_distribution_plan_root, derive_content_hash,
    derive_grant_phase_access_aad, derive_history_seal_root, derive_key_distribution_aad,
    derive_parents_digest, derive_phase_secret_commit, derive_scoped_topic_keys, derive_topic_keys,
    domain_separated_hash, harvest_sealed_frontier_witnesses, hpke_seal, initial_message_for_store,
    open_chunk, open_grant_phase_access_envelope, open_key_distribution_shard,
    open_manifest_branch, open_pairing_bootstrap, partition_recipients_into_shards,
    plan_object_eviction, reconcile_step, reconcile_step_with_store, seal_chunk,
    seal_grant_phase_access_envelope, seal_manifest_branch, seal_pairing_bootstrap,
    seal_sharded_key_distribution, split_fastcdc, validate_key_distribution_payload,
    validate_phase_secret, verify_and_plan_accept, verify_ed25519,
};
use zeroize::Zeroizing;

pub(crate) fn sealed_seed_aad(ns: KvNamespace, key: &[u8]) -> Vec<u8> {
    let (ns_kind, ns_bucket) = match ns {
        KvNamespace::Kernel(b) => (0u8, b),
        KvNamespace::Fabric(b) => (1u8, b),
        KvNamespace::TransportSecret => (2u8, 0u8),
        KvNamespace::Service(b) => (3u8, b),
    };
    let mut aad = Vec::with_capacity(30 + key.len());
    aad.extend_from_slice(b"spacekernel/sealed-seed/v1:");
    aad.push(ns_kind);
    aad.push(ns_bucket);
    aad.extend_from_slice(key);
    aad
}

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
    let aad = sealed_seed_aad(ns, key);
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
