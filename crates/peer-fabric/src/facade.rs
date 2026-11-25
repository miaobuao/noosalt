//! L3 -> L4 sole contract: `FabricFacade` (6 orthogonal primitive groups, LayeredKernel ).

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobCompressionPolicy, BlobRef, BlobWriteSessionId, CanonicalSet,
    DomainControlId, DomainControlOp, DomainVisibility, ObjectGenesisV1, ObjectId, RecordId,
    RecordPayloadV1, RecordPlaintextV1, RecordSummaryPage, RefScope, RetentionRef, Role,
    SignedRecordV1, SubkeyClaimV1, TipsQuery, UserId,
};
use tokio::sync::broadcast;

use crate::drop::{DropBucketId, OfflineDeliveryState, UserDropPayloadV1};
use crate::engine::FabricError;
use crate::wire::EphemeralClass;

pub type FabricFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug)]
pub struct DomainGenesisSpec {
    pub domain: AccessDomainId,
    pub visibility: DomainVisibility,
    pub parent_domain: Option<AccessDomainId>,
    pub initial_members: Vec<(UserId, Role)>,
}

#[derive(Clone, Debug)]
pub struct AppendRecordRequest {
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub parents: CanonicalSet<RecordId>,
    pub subkey: Option<SubkeyClaimV1>,
    pub payload: RecordPayloadV1,
    pub retained_refs: CanonicalSet<RetentionRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenedRecord {
    pub record_id: RecordId,
    pub signed: SignedRecordV1,
    pub plaintext: RecordPlaintextV1,
    pub scope: RefScope,
    pub causal_height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AreaOfInterest {
    pub domain: AccessDomainId,
    /// `None` = all objects in domain; `Some(set)` = bounded object subset.
    pub objects: Option<CanonicalSet<ObjectId>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralPublishRequest {
    pub domain: AccessDomainId,
    pub channel: String,
    pub class: EphemeralClass,
    pub object: Option<ObjectId>,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EphemeralMessage {
    pub domain: AccessDomainId,
    pub channel: String,
    pub class: EphemeralClass,
    pub object: Option<ObjectId>,
    pub author: node_substrate::DeviceRef,
    pub payload: Vec<u8>,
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
        prev_boot_epoch: u64,
        new_boot_epoch: u64,
        expected_seq: u64,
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
}

/// Sole L3 -> L4 contract (6 orthogonal primitive groups: Identity, Domain, Object, Blob, PubSub, Replica).
pub trait FabricFacade: Send + Sync {
    // ── 1. Identity ──
    fn local_user(&self) -> FabricFuture<'_, Result<UserId, FabricError>>;
    fn lock(&self) -> FabricFuture<'_, Result<(), FabricError>>;
    fn unlock(&self) -> FabricFuture<'_, Result<(), FabricError>>;

    // ── 2. Domain ──
    fn create_domain(
        &self,
        spec: DomainGenesisSpec,
    ) -> FabricFuture<'_, Result<AccessDomainId, FabricError>>;
    fn list_domains(&self) -> FabricFuture<'_, Result<Vec<AccessDomainId>, FabricError>>;
    fn domain_members(
        &self,
        domain: AccessDomainId,
    ) -> FabricFuture<'_, Result<Vec<(UserId, Role)>, FabricError>>;
    fn apply_domain_control(
        &self,
        domain: AccessDomainId,
        op: DomainControlOp,
    ) -> FabricFuture<'_, Result<DomainControlId, FabricError>>;

    // ── 3. Object ──
    fn create_object(
        &self,
        domain: AccessDomainId,
        spec: ObjectGenesisV1,
        initial: Option<RecordPayloadV1>,
        retained_refs: CanonicalSet<RetentionRef>,
    ) -> FabricFuture<'_, Result<(ObjectId, RecordId), FabricError>>;
    fn append_record(
        &self,
        req: AppendRecordRequest,
    ) -> FabricFuture<'_, Result<RecordId, FabricError>>;
    fn read_tips(
        &self,
        query: TipsQuery,
    ) -> FabricFuture<'_, Result<RecordSummaryPage, FabricError>>;
    fn get_record(
        &self,
        domain: AccessDomainId,
        record: RecordId,
    ) -> FabricFuture<'_, Result<Option<OpenedRecord>, FabricError>>;
    fn list_object_records(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) -> FabricFuture<'_, Result<Vec<OpenedRecord>, FabricError>>;

    // ── 4. Blob ──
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

    // ── 5. PubSub ──
    fn watch(&self) -> broadcast::Receiver<FabricEvent>;
    fn publish_ephemeral(
        &self,
        req: EphemeralPublishRequest,
    ) -> FabricFuture<'_, Result<(), FabricError>>;

    // ── 6. Replica ──
    fn set_area_of_interest(
        &self,
        aoi: AreaOfInterest,
    ) -> FabricFuture<'_, Result<(), FabricError>>;
}
