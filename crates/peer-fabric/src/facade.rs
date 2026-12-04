//! Replication fabric contracts split into three orthogonal traits:
//! - [`FabricDataPlane`]: stable domain/object/blob/pubsub/KV data-plane operations.
//! - [`FabricCeremonies`]: identity lifecycle, device pairing, recovery, and invitation ceremonies.
//! - [`FabricStorageAdmin`]: storage accounting, quota policy, reclamation, and store recovery.
//!
//! [`FabricFacade`] composes all three as a blanket supertrait for full-node hosts.

use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobCompressionPolicy, BlobRef, BlobWriteSessionId, BoundedCanonicalSet,
    DeviceId, DeviceRef, DomainControlId, DomainControlOp, DomainRosterPage, EndpointId,
    GrantAudience, GrantableRole, InvitationBundleV1, InvitationId, JoinGrantState,
    KeyHostSecurityTier, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    NodeStorageAccounting, ObjectGenesisV1, ObjectHeadSummary, ObjectId, ObjectRecordCursor,
    ObjectRecordQuery, PairingBundleV1, PairingCeremonyId, RecordId, RecordPayloadV1,
    RecordPlaintextV1, RecordSummaryPage, RecoveryAssistBundleV1, RefScope, RetentionRef, Role,
    RosterPageLimit, RosterPageQuery, SignedRecordV1, SpaceId, StorageReclaimReport, SubkeyClaimV1,
    SubkeyOriginPage, SubkeyOriginQuery, TipsQuery, TopicScope, UserControlRecordV1,
    UserDeviceSummary, UserId, UserIdentity,
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::direct::{
    DirectStreamFilter, DirectStreamHandle, DirectStreamListener, DirectStreamSpec,
};
use crate::drop::{
    BlindAccessTokenInfo, BlindAccessTokenScope, BlindClientRoutingPolicy, BlindCustodianPolicy,
    BlindCustodianStats, DomainNotifyWatchEntry, DropBucketId, IssuedBlindAccessToken,
    OfflineDeliveryState, UserDropPayloadV1,
};
use crate::engine::FabricError;
use crate::wire::{DropTtlMs, EphemeralChannel, EphemeralPayload, EphemeralTarget, ObjectScope};

pub type FabricFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Phase-carrying local identity status (eliminates `(unlocked: true, user: None)` and keeps
/// `Uninitialized` distinct from an initialized `Locked` node).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeIdentityStatus {
    Uninitialized,
    Locked,
    Unlocked { user: UserId, device: DeviceId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FabricNodeStatus {
    pub identity: NodeIdentityStatus,
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub relay_urls: Vec<String>,
    pub relay_connected: bool,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub key_security_tier: KeyHostSecurityTier,
    pub has_sealed_root: bool,
    pub recovery_backup_exported_at_ms: Option<u64>,
}

impl FabricNodeStatus {
    pub const fn is_unlocked(&self) -> bool {
        matches!(self.identity, NodeIdentityStatus::Unlocked { .. })
    }

    pub const fn user(&self) -> Option<UserId> {
        match self.identity {
            NodeIdentityStatus::Unlocked { user, .. } => Some(user),
            NodeIdentityStatus::Uninitialized | NodeIdentityStatus::Locked => None,
        }
    }

    pub const fn device(&self) -> Option<DeviceId> {
        match self.identity {
            NodeIdentityStatus::Unlocked { device, .. } => Some(device),
            NodeIdentityStatus::Uninitialized | NodeIdentityStatus::Locked => None,
        }
    }
}

/// Phase-carrying approver pairing snapshot (eliminates dead `Challenged`, redundant `verified: bool`,
/// and partially populated `(candidate_user, candidate_device)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApproverPairingStateSnapshot {
    Offered,
    Verified { candidate: DeviceRef },
    Approved { candidate: DeviceRef },
    Rejected { candidate: Option<DeviceRef> },
}

impl ApproverPairingStateSnapshot {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified { .. } | Self::Approved { .. })
    }

    pub const fn candidate(self) -> Option<DeviceRef> {
        match self {
            Self::Offered => None,
            Self::Verified { candidate } | Self::Approved { candidate } => Some(candidate),
            Self::Rejected { candidate } => candidate,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhase {
    ApproverVerified,
    Enrolled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationClaimPhase {
    Admitted,
    PendingHost,
    Rejected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproverPairingSnapshot {
    pub ceremony: PairingCeremonyId,
    pub state: ApproverPairingStateSnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolleePairingSnapshot {
    pub ceremony: PairingCeremonyId,
    pub phase: EnrolleePairingPhase,
    pub user: UserId,
    pub device: DeviceId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingInvitationSnapshot {
    pub invitation_id: InvitationId,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub hint_space_name: Option<String>,
    pub role: GrantableRole,
    pub phase: InvitationClaimPhase,
    pub expires_at_unix_secs: Option<NonZeroU64>,
    pub inviter: UserId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainInfoSnapshot {
    pub domain: AccessDomainId,
    pub parent_domain: Option<AccessDomainId>,
    pub owner: UserId,
    pub local_role: Option<Role>,
    pub members: Vec<(UserId, Role)>,
    pub parent_access_blocked: bool,
    pub removed_members: Vec<UserId>,
    pub domain_roots: Vec<ObjectId>,
    pub label: Option<String>,
    pub app_tag: Option<String>,
    pub crypto_ready: bool,
}

impl DomainInfoSnapshot {
    pub fn member_count(&self) -> u64 {
        self.members.len() as u64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainSyncPhase {
    Idle,
    WaitingPeer,
    WaitingHost,
    Connecting,
    SyncingMetadata,
    SyncingBodies,
}

/// Monotonic progress counter storing `(completed, remaining)` so `done() > total()` is unrepresentable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProgressCounter {
    pub completed: u64,
    pub remaining: u64,
}

impl ProgressCounter {
    pub const fn new(completed: u64, remaining: u64) -> Self {
        Self {
            completed,
            remaining,
        }
    }

    pub const fn done(self) -> u64 {
        self.completed
    }

    pub const fn total(self) -> u64 {
        self.completed.saturating_add(self.remaining)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSyncProgressSnapshot {
    pub domain: AccessDomainId,
    pub phase: DomainSyncPhase,
    pub meta: ProgressCounter,
    pub files: ProgressCounter,
    pub bytes: ProgressCounter,
}

#[derive(Clone, Debug)]
pub struct DomainGenesisSpec {
    pub domain: AccessDomainId,
    pub parent_domain: Option<AccessDomainId>,
    /// Initial non-founder members and their grantable roles (on `Root`, founder is `Role::Owner`;
    /// on `ManagedChild`, parent's sovereign `Owner` is always `Role::Owner`).
    pub initial_members: BTreeMap<UserId, GrantableRole>,
}

#[derive(Clone, Debug)]
pub struct AppendRecordRequest {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
    pub subkey: Option<SubkeyClaimV1>,
    pub payload: RecordPayloadV1,
    pub retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenedRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub scope: RefScope,
    pub causal_height: u64,
}

/// Bounded page of opened object records sorted by `(causal_height, record_id)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectRecordPage {
    items: Vec<OpenedRecord>,
    next_cursor: Option<ObjectRecordCursor>,
    snapshot_rev: u64,
}

impl ObjectRecordPage {
    pub fn new(
        items: Vec<OpenedRecord>,
        next_cursor: Option<ObjectRecordCursor>,
        snapshot_rev: u64,
    ) -> Self {
        let bounded_cursor = if items.is_empty() { None } else { next_cursor };
        Self {
            items,
            next_cursor: bounded_cursor,
            snapshot_rev,
        }
    }

    pub fn items(&self) -> &[OpenedRecord] {
        &self.items
    }

    pub const fn next_cursor(&self) -> Option<ObjectRecordCursor> {
        self.next_cursor
    }

    pub const fn snapshot_rev(&self) -> u64 {
        self.snapshot_rev
    }

    pub fn into_parts(self) -> (Vec<OpenedRecord>, Option<ObjectRecordCursor>, u64) {
        (self.items, self.next_cursor, self.snapshot_rev)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AreaOfInterest {
    pub domain: AccessDomainId,
    pub scope: ObjectScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralPublishRequest {
    pub domain: AccessDomainId,
    pub channel: EphemeralChannel,
    pub target: EphemeralTarget,
    pub payload: EphemeralPayload,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralMessage {
    pub domain: AccessDomainId,
    pub channel: EphemeralChannel,
    pub target: EphemeralTarget,
    pub author: node_substrate::DeviceRef,
    pub payload: EphemeralPayload,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricEvent {
    DomainControlUpdated {
        domain: AccessDomainId,
        head: DomainControlId,
    },
    RecordAccepted {
        domain: AccessDomainId,
        object: ObjectId,
        record_id: RecordId,
    },
    EphemeralReceived(EphemeralMessage),
    DropGapDetected {
        custodian: node_substrate::EndpointId,
        bucket: DropBucketId,
        prev_boot_epoch: Option<NonZeroU64>,
        new_boot_epoch: NonZeroU64,
        expected_seq: NonZeroU64,
        observed_seq: u64,
    },
    DropUserPayloadReceived {
        parent_domain: AccessDomainId,
        uploader: node_substrate::DeviceRef,
        payload: Box<UserDropPayloadV1>,
    },
    OfflineDeliveryStateChanged {
        obligation_id: RecordId,
        state: OfflineDeliveryState,
    },
    PairingUpdated,
    InvitationUpdated,
    HostChanged,
    NetworkStateChanged,
    LocalRetired,
}

/// Stable replication data-plane contract: domains, objects, blobs, pubsub, and local KV/sync.
pub trait FabricDataPlane: Send + Sync {
    // ── Identity & Runtime Context ──
    fn local_user(&self) -> FabricFuture<'_, Result<UserId, FabricError>>;
    fn local_device_ref(&self) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn wall_clock_ms(&self) -> u64;
    fn fill_random(&self, dst: &mut [u8]);
    fn store_id(&self) -> [u8; 32];

    // ── Domains ──
    fn create_domain(
        &self,
        spec: DomainGenesisSpec,
    ) -> FabricFuture<'_, Result<AccessDomainId, FabricError>>;
    fn list_domains(&self) -> FabricFuture<'_, Result<Vec<AccessDomainId>, FabricError>>;
    fn forget_domain_tree(
        &self,
        root_domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn domain_info(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Option<DomainInfoSnapshot>, FabricError>>;
    fn list_children(
        &self,
        parent: AccessDomainId,
        app_tag: Option<String>,
    ) -> FabricFuture<'_, Result<Vec<DomainInfoSnapshot>, FabricError>>;
    fn effective_role_at_phase(
        &self,
        domain: AccessDomainId,
        user: UserId,
        phase: DomainControlId,
    ) -> FabricFuture<'_, Result<Option<Role>, FabricError>>;
    fn query_domain_members(
        &self,
        query: RosterPageQuery,
    ) -> FabricFuture<'_, Result<DomainRosterPage, FabricError>>;
    fn domain_members(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<(UserId, Role)>, FabricError>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let mut cursor = None;
            loop {
                let page = self
                    .query_domain_members(RosterPageQuery {
                        domain,
                        cursor,
                        limit: RosterPageLimit::clamped(RosterPageLimit::MAX),
                    })
                    .await?;
                let (items, next, _) = page.into_parts();
                out.extend(items);
                match next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
            Ok(out)
        })
    }
    fn apply_domain_control(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>>;
    fn invite_child_members(
        &self,
        parent_domain: AccessDomainId,
        child_domain: AccessDomainId,
        members: Vec<UserId>,
    ) -> FabricFuture<'_, Result<(), FabricError>>;

    // ── Objects ──
    fn create_object(
        &self,
        domain: AccessDomainId,
        spec: ObjectGenesisV1,
        initial: Option<RecordPayloadV1>,
        retained_refs: BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
    ) -> FabricFuture<'_, Result<(ObjectId, RecordId), FabricError>>;
    fn append_record(
        &self,
        req: AppendRecordRequest,
    ) -> FabricFuture<'_, Result<RecordId, FabricError>>;
    fn get_object_head(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Option<ObjectHeadSummary>, FabricError>>;
    fn read_tips(
        &self,
        query: TipsQuery,
    ) -> FabricFuture<'_, Result<RecordSummaryPage, FabricError>>;
    fn get_record(
        &self,
        domain: AccessDomainId,
        record: RecordId,
    ) -> FabricFuture<'_, Result<Option<OpenedRecord>, FabricError>>;
    fn query_object_records(
        &self,
        query: ObjectRecordQuery,
    ) -> FabricFuture<'_, Result<ObjectRecordPage, FabricError>>;
    fn query_subkey_origins(
        &self,
        query: SubkeyOriginQuery,
    ) -> FabricFuture<'_, Result<SubkeyOriginPage, FabricError>>;
    fn list_object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Vec<OpenedRecord>, FabricError>>;

    fn can_user_edit_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        user: UserId,
    ) -> FabricFuture<'_, Result<bool, FabricError>>;

    // ── Blobs ──
    fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> FabricFuture<'_, Result<BlobWriteSessionId, FabricError>>;
    fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        chunk: Bytes,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<BlobRef, FabricError>>;
    fn abort_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> FabricFuture<'_, Result<Vec<u8>, FabricError>>;
    fn push_blob_to_blind_custodians(
        &self,
        domain: AccessDomainId,
        blob: &BlobRef,
    ) -> FabricFuture<'_, Result<usize, FabricError>>;

    // ── PubSub & Direct Streams ──
    fn watch(&self) -> broadcast::Receiver<FabricEvent>;
    fn publish_ephemeral(
        &self,
        req: EphemeralPublishRequest,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn subscribe_ephemeral(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn unsubscribe_ephemeral(
        &self,
        domain: AccessDomainId,
        scope: TopicScope,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn open_direct_stream(
        &self,
        spec: DirectStreamSpec,
    ) -> FabricFuture<'_, Result<DirectStreamHandle, FabricError>>;
    fn listen_direct_streams(
        &self,
        filter: DirectStreamFilter,
    ) -> Result<DirectStreamListener, FabricError>;

    // ── Local KV & Sync Control ──
    fn local_kv_get<'a>(
        &'a self,
        key: &'a [u8],
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, FabricError>>;
    fn local_kv_put<'a>(
        &'a self,
        key: &'a [u8],
        value: &'a [u8],
    ) -> FabricFuture<'a, Result<(), FabricError>>;
    fn local_kv_delete<'a>(&'a self, key: &'a [u8]) -> FabricFuture<'a, Result<(), FabricError>>;
    fn set_area_of_interest(
        &self,
        aoi: AreaOfInterest,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn sync_progress(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<DomainSyncProgressSnapshot, FabricError>>;
    fn trigger_sync(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    /// Explicitly promotes `domain` into the hot set (updating persisted domain activity, joining
    /// its Gossip topic, incrementally updating live `BlindDrop::Subscribe` buckets, and starting
    /// an immediate non-blocking catchup sync).
    fn touch_domain_hot(
        &self,
        _domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<(), FabricError>> {
        Box::pin(async { Ok(()) })
    }

    /// Deposits a compact encrypted notification hint payload (`1..=MAX_BLIND_NOTIFY_HINT_BYTES`)
    /// into `(domain, recipient)`'s per-recipient blind notification mailbox.
    fn deposit_notify_hint_blind(
        &self,
        domain: AccessDomainId,
        recipient: UserId,
        sealed_hint_bytes: Vec<u8>,
        ttl_ms: DropTtlMs,
    ) -> FabricFuture<'_, Result<usize, FabricError>>;

    /// Enumerates all active local domains' notification watch bundles sorted by
    /// `(Reverse(activity_tick), domain)`.
    fn list_active_domain_notify_watches(
        &self,
    ) -> FabricFuture<'_, Result<Vec<DomainNotifyWatchEntry>, FabricError>>;
}

/// Interactive identity, device pairing, recovery, and join-grant ceremony contract.
pub trait FabricCeremonies: Send + Sync {
    fn status(&self) -> FabricFuture<'_, Result<FabricNodeStatus, FabricError>>;
    fn lock(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    fn unlock(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    fn initialize_identity(
        &self,
        user: UserIdentity,
        device_seed: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn initialize_identity_with_root_entropy(
        &self,
        root_entropy: [u8; 32],
        device_seed: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn unseal_root_entropy(
        &self,
    ) -> FabricFuture<'_, Result<Option<Zeroizing<[u8; 32]>>, FabricError>>;
    fn mark_recovery_backup_exported(
        &self,
        timestamp_ms: u64,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn list_devices(&self) -> FabricFuture<'_, Result<Vec<UserDeviceSummary>, FabricError>>;
    fn request_management_handover(
        &self,
    ) -> FabricFuture<'_, Result<UserControlRecordV1, FabricError>>;
    fn retire_device(
        &self,
        device: DeviceId,
    ) -> FabricFuture<'_, Result<UserControlRecordV1, FabricError>>;
    fn create_pairing_offer(&self) -> FabricFuture<'_, Result<PairingBundleV1, FabricError>>;
    fn join_pairing(
        &self,
        bundle: PairingBundleV1,
    ) -> FabricFuture<'_, Result<EnrolleePairingSnapshot, FabricError>>;
    fn enrollee_pairing_status(
        &self,
    ) -> FabricFuture<'_, Result<Option<EnrolleePairingSnapshot>, FabricError>>;
    /// Pure read-only snapshot of the current enrollee pairing ceremony state without
    /// issuing any network poll or consuming an approver anti-replay nonce.
    fn enrollee_pairing_snapshot(
        &self,
    ) -> FabricFuture<'_, Result<Option<EnrolleePairingSnapshot>, FabricError>>;
    fn reset_enrollee_pairing(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    fn list_pairings(&self) -> FabricFuture<'_, Result<Vec<ApproverPairingSnapshot>, FabricError>>;
    fn approve_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>>;
    fn reject_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<ApproverPairingSnapshot, FabricError>>;
    fn dismiss_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn create_recovery_assist_bundle(
        &self,
    ) -> FabricFuture<'_, Result<RecoveryAssistBundleV1, FabricError>>;
    fn recover_identity_from_peer(
        &self,
        user: UserIdentity,
        assist: RecoveryAssistBundleV1,
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn recover_identity_from_peer_with_root(
        &self,
        root_entropy: [u8; 32],
        assist: RecoveryAssistBundleV1,
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn recover_identity_standalone(
        &self,
        root_entropy: [u8; 32],
    ) -> FabricFuture<'_, Result<DeviceRef, FabricError>>;
    fn create_invitation(
        &self,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        role: GrantableRole,
        audience: GrantAudience,
        expires_at_unix_secs: Option<NonZeroU64>,
        hint_space_name: Option<String>,
    ) -> FabricFuture<'_, Result<(InvitationId, InvitationBundleV1), FabricError>>;
    fn claim_invitation(
        &self,
        bundle: InvitationBundleV1,
    ) -> FabricFuture<'_, Result<PendingInvitationSnapshot, FabricError>>;
    fn list_pending_invitations(
        &self,
    ) -> FabricFuture<'_, Result<Vec<PendingInvitationSnapshot>, FabricError>>;
    fn cancel_pending_invitation(
        &self,
        invitation_id: InvitationId,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn list_domain_grants(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<JoinGrantState>, FabricError>>;
    fn revoke_domain_grant(
        &self,
        domain: AccessDomainId,
        grant_id: InvitationId,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>>;
}

/// Local storage accounting, quota policy, reclamation, and store recovery contract.
pub trait FabricStorageAdmin: Send + Sync {
    fn storage_accounting(&self) -> FabricFuture<'_, Result<NodeStorageAccounting, FabricError>>;
    fn set_physical_quota_bytes(
        &self,
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn reclaim_storage(&self) -> FabricFuture<'_, Result<StorageReclaimReport, FabricError>>;
    fn recover_from_store(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    fn apply_blind_custodian_policy(
        &self,
        policy: BlindCustodianPolicy,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn blind_custodian_policy(&self)
    -> FabricFuture<'_, Result<BlindCustodianPolicy, FabricError>>;
    fn apply_blind_client_routing_policy(
        &self,
        policy: BlindClientRoutingPolicy,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
    fn blind_client_routing_policy(
        &self,
    ) -> FabricFuture<'_, Result<BlindClientRoutingPolicy, FabricError>>;
    fn blind_custodian_stats(&self) -> FabricFuture<'_, Result<BlindCustodianStats, FabricError>>;
    fn create_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<IssuedBlindAccessToken, FabricError>>;
    fn create_scoped_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
        scope: BlindAccessTokenScope,
    ) -> FabricFuture<'_, Result<IssuedBlindAccessToken, FabricError>>;
    fn list_blind_access_tokens(
        &self,
    ) -> FabricFuture<'_, Result<Vec<BlindAccessTokenInfo>, FabricError>>;
    fn revoke_blind_access_token(
        &self,
        token_id: [u8; 16],
    ) -> FabricFuture<'_, Result<bool, FabricError>>;
    fn update_blind_access_token_quota(
        &self,
        token_id: [u8; 16],
        quota_bytes: Option<u64>,
    ) -> FabricFuture<'_, Result<bool, FabricError>>;
}

/// Composite full-node contract implemented automatically for any node providing all three slices.
pub trait FabricFacade: FabricDataPlane + FabricCeremonies + FabricStorageAdmin {}

impl<T: FabricDataPlane + FabricCeremonies + FabricStorageAdmin> FabricFacade for T {}
