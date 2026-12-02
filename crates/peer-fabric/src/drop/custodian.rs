use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, ContentHash, DecodeError, Decoder, DeviceRef, DomainControlId, Encoder,
    EndpointId, FabricKvOp, LocalNode, NodeError, RecordId, SchemaVersion, UserId, WireValue,
};
use tokio::sync::mpsc;

use super::{
    DropBucketId, DropBucketRange, DropBucketWatermark, DropCursorState, DropPendingEntry,
    DropQuotaPolicy, DropStoredMeta, DropStreamFrame, OfflineDeliveryObligation,
};
use crate::engine::FabricBucket;
use crate::wire::{AckScope, DurableAckV1, StorageClass, VerifiedDurableAck};

pub(crate) fn drop_item_kv_key(
    parent_domain: AccessDomainId,
    bucket: DropBucketId,
    seq: NonZeroU64,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(72);
    k.extend_from_slice(parent_domain.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k.extend_from_slice(&seq.get().to_be_bytes());
    k
}

pub(crate) fn drop_seq_kv_key(parent_domain: AccessDomainId, bucket: DropBucketId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(parent_domain.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k
}

pub(crate) fn drop_cursor_kv_key(custodian: EndpointId, bucket: DropBucketId) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(custodian.as_bytes());
    k.extend_from_slice(bucket.as_bytes());
    k
}

pub(crate) fn encode_seq_u64(seq: NonZeroU64) -> Bytes {
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    enc.unsigned(seq.get());
    Bytes::from(enc.into_bytes())
}

pub(crate) fn decode_seq_u64(bytes: &[u8]) -> Result<NonZeroU64, DecodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(2)?;
    SchemaVersion::decode(&mut dec)?;
    let v = NonZeroU64::new(dec.unsigned()?).ok_or(DecodeError::InvalidValue)?;
    dec.finish()?;
    Ok(v)
}

// ==================== Drop Subsystem Runtime State ====================

pub(crate) type ActiveQuotaPartition = (
    Vec<((AccessDomainId, DropBucketId, NonZeroU64), RecordId)>,
    u64,
    BTreeMap<(AccessDomainId, DeviceRef), u64>,
);

#[derive(Debug, Eq, PartialEq)]
pub enum DropPutDecision {
    Accepted {
        ack: Box<VerifiedDurableAck>,
        seq: NonZeroU64,
        custodian_boot_epoch: NonZeroU64,
    },
    Unauthorized,
    QuotaExceeded,
    Rejected,
}

/// Live push subscriber entry registered by `Drop(Subscribe)` (bounded channel, zero polling).
pub(crate) struct DropSubscriber {
    pub id: u64,
    pub tx: mpsc::Sender<DropStreamFrame>,
}

/// RAII guard guaranteeing subscriber cleanup even on `?` errors or task abort.
pub(super) struct SubscriberGuard<'a> {
    pub(super) fabric: &'a crate::engine::FabricNode,
    pub(super) sub_id: u64,
}

impl Drop for SubscriberGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fabric.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.unregister_subscriber(self.sub_id);
        }
    }
}

/// Custodian-only Drop state: exists ONLY on non-Ephemeral nodes (`Option<CustodianState>`).
#[derive(Default)]
pub(crate) struct CustodianState {
    pub quota: DropQuotaPolicy,
    /// Custodian stored metadata strictly namespaced by `(parent_domain, bucket, seq)`.
    pub stored_items: BTreeMap<(AccessDomainId, DropBucketId, NonZeroU64), DropStoredMeta>,
    /// Next sequence number per `(parent_domain, bucket)` on custodian (starts at 1).
    pub next_seq: BTreeMap<(AccessDomainId, DropBucketId), NonZeroU64>,
    /// Live push subscribers per `(parent_domain, bucket)` (bounded channels, event-driven, zero polling).
    pub subscribers: BTreeMap<(AccessDomainId, DropBucketId), Vec<DropSubscriber>>,
    pub next_subscriber_id: u64,
    /// Cached `drop-user` bucket -> user lookup per `parent_domain`, invalidated whenever `dom.head()` advances.
    pub member_bucket_cache:
        BTreeMap<AccessDomainId, (DomainControlId, BTreeMap<DropBucketId, UserId>)>,
}

impl CustodianState {
    /// Computes active bytes & per-`(parent_domain, uploader)` bytes strictly over items
    /// whose L2 `RetentionPin` is still active; collects expired `(bucket, seq, pin_id)` for safe eviction ONLY.
    pub fn partition_expired_and_active(
        &self,
        node: &LocalNode,
    ) -> Result<ActiveQuotaPartition, NodeError> {
        let mut expired = Vec::new();
        let mut total_active: u64 = 0;
        let mut per_uploader: BTreeMap<(AccessDomainId, DeviceRef), u64> = BTreeMap::new();
        for (&key, meta) in &self.stored_items {
            if node.is_retention_pin_active(meta.pin_id)? {
                total_active = total_active.saturating_add(meta.byte_len);
                let entry = per_uploader
                    .entry((meta.parent_domain, meta.uploader))
                    .or_insert(0);
                *entry = entry.saturating_add(meta.byte_len);
            } else {
                expired.push((key, meta.pin_id));
            }
        }
        Ok((expired, total_active, per_uploader))
    }

    pub fn find_active_pin_in_bucket(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        pin_id: RecordId,
    ) -> Option<DropStoredMeta> {
        self.stored_items
            .range(
                (parent_domain, bucket, NonZeroU64::MIN)..=(parent_domain, bucket, NonZeroU64::MAX),
            )
            .find_map(|(_, meta)| (meta.pin_id == pin_id).then(|| meta.clone()))
    }

    /// Computes the bucket watermark strictly for items `seq > start_after` so heterogeneous TTL
    /// expiry (either an interior hole like `{1, 3, 4}` or an expired tail `{1}` with `next_seq = 3`)
    /// is ALWAYS surfaced synchronously in `DropStreamFrame::Hello` without silent sync holes.
    pub fn bucket_watermark_for_cursor(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        start_after: u64,
    ) -> DropBucketWatermark {
        let mut min_seq: Option<NonZeroU64> = None;
        let mut max_seq: Option<NonZeroU64> = None;
        if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
            let mut range = self.stored_items.range(
                (parent_domain, bucket, start_seq)..=(parent_domain, bucket, NonZeroU64::MAX),
            );
            if let Some((&(_, _, first_seq), _)) = range.next() {
                min_seq = Some(first_seq);
                max_seq = match range.next_back() {
                    Some((&(_, _, last_seq), _)) => Some(last_seq),
                    None => Some(first_seq),
                };
            }
        }
        let assigned_latest = self
            .next_seq
            .get(&(parent_domain, bucket))
            .map_or(0, |n| n.get().saturating_sub(1));
        let range = match (min_seq, max_seq) {
            (Some(min_available), Some(max_s)) => {
                let latest = NonZeroU64::new(max_s.get().max(assigned_latest)).unwrap_or(max_s);
                DropBucketRange::Retained {
                    min_available,
                    latest,
                }
            }
            _ => DropBucketRange::Empty {
                latest_seq: assigned_latest,
            },
        };
        DropBucketWatermark { bucket, range }
    }

    pub fn register_subscriber(
        &mut self,
        subscriptions: &BTreeSet<(AccessDomainId, DropBucketId)>,
        tx: mpsc::Sender<DropStreamFrame>,
    ) -> u64 {
        let id = self.next_subscriber_id;
        self.next_subscriber_id = self.next_subscriber_id.saturating_add(1);
        for &(parent_domain, b) in subscriptions {
            self.subscribers
                .entry((parent_domain, b))
                .or_default()
                .push(DropSubscriber { id, tx: tx.clone() });
        }
        id
    }

    pub fn unregister_subscriber(&mut self, id: u64) {
        self.subscribers.retain(|_, subs| {
            subs.retain(|s| s.id != id);
            !subs.is_empty()
        });
    }

    pub fn push_to_subscribers(
        &mut self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        frame: DropStreamFrame,
    ) {
        let key = (parent_domain, bucket);
        if let Some(subs) = self.subscribers.get_mut(&key) {
            subs.retain(|s| match s.tx.try_send(frame.clone()) {
                Ok(()) => true,
                // Bounded backpressure: slow or closed subscribers are pruned cleanly (never OOM!).
                Err(mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_)) => {
                    false
                }
            });
            if subs.is_empty() {
                self.subscribers.remove(&key);
            }
        }
    }
}

pub(crate) struct DropSubsystemState {
    /// Custodian storage & push state: `None` on `StorageClass::Ephemeral` nodes.
    pub custodian: Option<CustodianState>,
    /// Receiver durable cursors indexed by `(custodian, bucket)`.
    pub cursors: BTreeMap<(EndpointId, DropBucketId), DropCursorState>,
    /// Receiver bounded durable `PendingDependency` queue (survives crash/restart).
    pub pending_deps: BTreeMap<RecordId, DropPendingEntry>,
    /// Optional mapping from blind bucket to local domain ID (for gap-triggered fallback `Sync`).
    pub bucket_domain_map: BTreeMap<DropBucketId, AccessDomainId>,
    /// Sender durable `OfflineDeliveryObligation`s.
    pub offline_obligations: BTreeMap<RecordId, OfflineDeliveryObligation>,
    /// Durable domains that observed a Drop cursor gap or custodian reboot and require fallback
    /// `Sync` (survives network partition + receiver crash/reboot until reconciled).
    pub pending_gap_sync_domains: BTreeSet<AccessDomainId>,
}

impl DropSubsystemState {
    pub fn new(storage_class: StorageClass) -> Self {
        Self {
            custodian: (storage_class != StorageClass::Ephemeral).then(CustodianState::default),
            cursors: BTreeMap::new(),
            pending_deps: BTreeMap::new(),
            bucket_domain_map: BTreeMap::new(),
            offline_obligations: BTreeMap::new(),
            pending_gap_sync_domains: BTreeSet::new(),
        }
    }
}

/// Pure helper producing `FabricKvOp`s to clean up expired custodian items (NEVER active pins!).
pub(crate) fn expired_item_delete_ops(
    expired: &[((AccessDomainId, DropBucketId, NonZeroU64), RecordId)],
) -> Vec<FabricKvOp> {
    expired
        .iter()
        .map(|&((parent_domain, bucket, seq), _)| FabricKvOp::Delete {
            bucket: FabricBucket::DropItems as u8,
            key: drop_item_kv_key(parent_domain, bucket, seq),
        })
        .collect()
}

/// Verifies a custodian [`DurableAckV1`] strictly bound to `expected_signer`, `AckScope::DropBucket(bucket)`,
/// and `envelope_digest`, returning a [`VerifiedDurableAck`] witness on success.
pub fn verify_drop_put_ack(
    ack: DurableAckV1,
    expected_signer: DeviceRef,
    bucket: DropBucketId,
    envelope_digest: ContentHash,
) -> Option<VerifiedDurableAck> {
    if ack.ack_node() != expected_signer
        || ack.scope() != AckScope::DropBucket(bucket)
        || ack.frontier_root() != envelope_digest
    {
        return None;
    }
    ack.into_verified()
}
