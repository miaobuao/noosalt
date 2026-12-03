use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, ContentHash, DecodeError, Decoder, DeviceRef, DomainControlId,
    Ed25519PublicKey, Encoder, EndpointId, FabricKvOp, LocalNode, NodeError, RecordId,
    SchemaVersion, WireValue,
};
use tokio::sync::mpsc;

use super::{
    BlindDropCustodianMode, DropBucketId, DropBucketRange, DropBucketWatermark, DropCursorState,
    DropPendingEntry, DropQuotaPolicy, DropStoredMeta, DropStreamFrame, OfflineDeliveryObligation,
};
use crate::engine::FabricBucket;
use crate::wire::{AckScope, DurableAckV1, StorageClass, VerifiedDurableAck};

pub(crate) fn drop_item_kv_key(bucket: DropBucketId, seq: NonZeroU64) -> Vec<u8> {
    let mut k = Vec::with_capacity(40);
    k.extend_from_slice(bucket.as_bytes());
    k.extend_from_slice(&seq.get().to_be_bytes());
    k
}

pub(crate) fn drop_seq_kv_key(bucket: DropBucketId) -> Vec<u8> {
    bucket.as_bytes().to_vec()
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
    Vec<((DropBucketId, NonZeroU64), RecordId)>,
    u64,
    BTreeMap<DropBucketId, (u64, usize)>,
);

#[derive(Debug, Eq, PartialEq)]
pub enum DropPutDecision {
    Accepted {
        ack: Box<VerifiedDurableAck>,
        seq: NonZeroU64,
        custodian_boot_epoch: NonZeroU64,
    },
    Draining,
    Unauthorized,
    QuotaExceeded,
    Rejected,
}

/// Live push subscriber entry registered by `BlindDrop::Subscribe` (bounded channel, zero polling).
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

/// Space-agnostic custodian BlindDrop state: exists ONLY on non-Ephemeral nodes (`Option<CustodianState>`).
pub(crate) struct CustodianState {
    pub mode: BlindDropCustodianMode,
    pub quota: DropQuotaPolicy,
    /// Custodian stored metadata indexed strictly by `(mailbox_id, seq)`.
    pub stored_items: BTreeMap<(DropBucketId, NonZeroU64), DropStoredMeta>,
    /// Next sequence number per `mailbox_id` on custodian (starts at 1).
    pub next_seq: BTreeMap<DropBucketId, NonZeroU64>,
    /// Monotonic LRU access tick per mailbox (used for global LRU eviction in `BlindLru` mode).
    pub mailbox_lru_tick: BTreeMap<DropBucketId, u64>,
    pub lru_clock: u64,
    /// Live push subscribers per `mailbox_id` (bounded channels, event-driven, zero polling).
    pub subscribers: BTreeMap<DropBucketId, Vec<DropSubscriber>>,
    pub next_subscriber_id: u64,
}

impl Default for CustodianState {
    fn default() -> Self {
        Self {
            mode: BlindDropCustodianMode::Active,
            quota: DropQuotaPolicy::default(),
            stored_items: BTreeMap::new(),
            next_seq: BTreeMap::new(),
            mailbox_lru_tick: BTreeMap::new(),
            lru_clock: 0,
            subscribers: BTreeMap::new(),
            next_subscriber_id: 0,
        }
    }
}

impl CustodianState {
    pub fn touch_mailbox(&mut self, bucket: DropBucketId) {
        self.lru_clock = self.lru_clock.saturating_add(1);
        self.mailbox_lru_tick.insert(bucket, self.lru_clock);
    }

    pub fn prune_empty_mailbox_lru(&mut self, bucket: DropBucketId) {
        let has_any = self
            .stored_items
            .range((bucket, NonZeroU64::MIN)..=(bucket, NonZeroU64::MAX))
            .next()
            .is_some();
        if !has_any {
            self.mailbox_lru_tick.remove(&bucket);
        }
    }

    /// Computes active bytes & per-mailbox `(bytes, count)` strictly over items whose substrate
    /// `RetentionPin` is still active; collects expired `(bucket, seq, pin_id)` for safe eviction.
    pub fn partition_expired_and_active(
        &self,
        node: &LocalNode,
    ) -> Result<ActiveQuotaPartition, NodeError> {
        let mut expired = Vec::new();
        let mut total_active: u64 = 0;
        let mut per_mailbox: BTreeMap<DropBucketId, (u64, usize)> = BTreeMap::new();
        for (&key, meta) in &self.stored_items {
            if node.is_retention_pin_active(meta.pin_id)? {
                total_active = total_active.saturating_add(meta.byte_len);
                let entry = per_mailbox.entry(meta.bucket).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(meta.byte_len);
                entry.1 = entry.1.saturating_add(1);
            } else {
                expired.push((key, meta.pin_id));
            }
        }
        Ok((expired, total_active, per_mailbox))
    }

    pub fn find_active_pin_in_bucket(
        &self,
        bucket: DropBucketId,
        pin_id: RecordId,
    ) -> Option<DropStoredMeta> {
        self.stored_items
            .range((bucket, NonZeroU64::MIN)..=(bucket, NonZeroU64::MAX))
            .find_map(|(_, meta)| (meta.pin_id == pin_id).then(|| meta.clone()))
    }

    /// Computes the bucket watermark strictly for items `seq > start_after` so heterogeneous TTL
    /// expiry (either an interior hole like `{1, 3, 4}` or an expired tail `{1}` with `next_seq = 3`)
    /// is ALWAYS surfaced synchronously in `DropStreamFrame::Hello` without silent sync holes.
    pub fn bucket_watermark_for_cursor(
        &self,
        bucket: DropBucketId,
        start_after: u64,
    ) -> DropBucketWatermark {
        let mut min_seq: Option<NonZeroU64> = None;
        let mut max_seq: Option<NonZeroU64> = None;
        if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
            let mut range = self
                .stored_items
                .range((bucket, start_seq)..=(bucket, NonZeroU64::MAX));
            if let Some((&(_, first_seq), _)) = range.next() {
                min_seq = Some(first_seq);
                max_seq = match range.next_back() {
                    Some((&(_, last_seq), _)) => Some(last_seq),
                    None => Some(first_seq),
                };
            }
        }
        let assigned_latest = self
            .next_seq
            .get(&bucket)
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

    /// Plans FIFO per-mailbox ring + global LRU evictions needed to admit an item of `incoming_len`
    /// into `target_bucket` under `(eff_total_limit, eff_mailbox_limit)`.
    pub fn plan_lru_evictions(
        &self,
        target_bucket: DropBucketId,
        incoming_len: u64,
        eff_total_limit: u64,
        eff_mailbox_limit: u64,
        mut total_active: u64,
        mut per_mailbox: BTreeMap<DropBucketId, (u64, usize)>,
    ) -> Option<Vec<((DropBucketId, NonZeroU64), RecordId)>> {
        if incoming_len > eff_total_limit || incoming_len > eff_mailbox_limit {
            return None;
        }
        let mut total_count: usize = per_mailbox.values().map(|(_, c)| *c).sum();
        let mut evicted_keys: BTreeSet<(DropBucketId, NonZeroU64)> = BTreeSet::new();
        let mut evictions: Vec<((DropBucketId, NonZeroU64), RecordId)> = Vec::new();

        // 1. Per-mailbox FIFO ring cap (`eff_mailbox_limit` and `MAX_DROP_ITEMS_PER_BUCKET`).
        loop {
            let (mb_bytes, mb_count) = per_mailbox.get(&target_bucket).copied().unwrap_or((0, 0));
            let bytes_ok = mb_bytes
                .checked_add(incoming_len)
                .is_some_and(|sum| sum <= eff_mailbox_limit);
            let count_ok = mb_count < super::MAX_DROP_ITEMS_PER_BUCKET;
            if bytes_ok && count_ok {
                break;
            }
            let oldest = self
                .stored_items
                .range((target_bucket, NonZeroU64::MIN)..=(target_bucket, NonZeroU64::MAX))
                .find(|(k, _)| !evicted_keys.contains(*k))
                .map(|(&k, m)| (k, m.pin_id, m.byte_len))?;
            evicted_keys.insert(oldest.0);
            evictions.push((oldest.0, oldest.1));
            total_active = total_active.saturating_sub(oldest.2);
            total_count = total_count.saturating_sub(1);
            if let Some(entry) = per_mailbox.get_mut(&target_bucket) {
                entry.0 = entry.0.saturating_sub(oldest.2);
                entry.1 = entry.1.saturating_sub(1);
                if entry.1 == 0 {
                    per_mailbox.remove(&target_bucket);
                }
            }
        }

        // 2. Global LRU eviction across mailboxes (`eff_total_limit` and `MAX_DROP_ITEMS_TOTAL`).
        loop {
            let bytes_ok = total_active
                .checked_add(incoming_len)
                .is_some_and(|sum| sum <= eff_total_limit);
            let count_ok = total_count < super::MAX_DROP_ITEMS_TOTAL;
            if bytes_ok && count_ok {
                break;
            }
            let victim_bucket = per_mailbox
                .keys()
                .filter(|&&b| b != target_bucket)
                .min_by_key(|&&b| (self.mailbox_lru_tick.get(&b).copied().unwrap_or(0), b))
                .copied()
                .or_else(|| {
                    per_mailbox
                        .contains_key(&target_bucket)
                        .then_some(target_bucket)
                })?;
            let oldest = self
                .stored_items
                .range((victim_bucket, NonZeroU64::MIN)..=(victim_bucket, NonZeroU64::MAX))
                .find(|(k, _)| !evicted_keys.contains(*k))
                .map(|(&k, m)| (k, m.pin_id, m.byte_len))?;
            evicted_keys.insert(oldest.0);
            evictions.push((oldest.0, oldest.1));
            total_active = total_active.saturating_sub(oldest.2);
            total_count = total_count.saturating_sub(1);
            if let Some(entry) = per_mailbox.get_mut(&victim_bucket) {
                entry.0 = entry.0.saturating_sub(oldest.2);
                entry.1 = entry.1.saturating_sub(1);
                if entry.1 == 0 {
                    per_mailbox.remove(&victim_bucket);
                }
            }
        }

        Some(evictions)
    }

    pub fn register_subscriber(
        &mut self,
        subscriptions: &BTreeSet<DropBucketId>,
        tx: mpsc::Sender<DropStreamFrame>,
    ) -> u64 {
        let id = self.next_subscriber_id;
        self.next_subscriber_id = self.next_subscriber_id.saturating_add(1);
        for &b in subscriptions {
            self.subscribers
                .entry(b)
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

    pub fn push_to_subscribers(&mut self, bucket: DropBucketId, frame: DropStreamFrame) {
        if let Some(subs) = self.subscribers.get_mut(&bucket) {
            subs.retain(|s| match s.tx.try_send(frame.clone()) {
                Ok(()) => true,
                // Bounded backpressure: slow or closed subscribers are pruned cleanly (never OOM!).
                Err(mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_)) => {
                    false
                }
            });
            if subs.is_empty() {
                self.subscribers.remove(&bucket);
            }
        }
    }
}

pub(crate) struct DropSubsystemState {
    /// Custodian storage & push state: `None` on `StorageClass::Ephemeral` nodes.
    pub custodian: Option<CustodianState>,
    /// Configured stable BlindDrop anchor endpoints (from `NetworkManifest.blind_anchors` or local config).
    pub blind_anchors: BTreeSet<EndpointId>,
    /// Cached solved first-write PoW nonces per `(mailbox_id, write_vk)`.
    pub pow_nonce_cache: BTreeMap<(DropBucketId, Ed25519PublicKey), u64>,
    /// Bounded tracking set of records already acknowledged by at least one BlindDrop custodian.
    pub blind_deposited_records: BTreeSet<RecordId>,
    /// Bounded tracking set of domain controls already acknowledged by at least one BlindDrop custodian.
    pub blind_deposited_controls: BTreeSet<DomainControlId>,
    /// Receiver durable cursors indexed by `(custodian, bucket)`.
    pub cursors: BTreeMap<(EndpointId, DropBucketId), DropCursorState>,
    /// Receiver bounded durable `PendingDependency` queue (survives crash/restart).
    pub pending_deps: BTreeMap<RecordId, DropPendingEntry>,
    /// Optional mapping from blind mailbox ID to local domain ID (for gap-triggered fallback `Sync`).
    pub bucket_domain_map: BTreeMap<DropBucketId, AccessDomainId>,
    /// Sender durable `OfflineDeliveryObligation`s.
    pub offline_obligations: BTreeMap<RecordId, OfflineDeliveryObligation>,
    /// Durable domains that observed a Drop cursor gap or custodian reboot and require fallback
    /// `Sync` (survives network partition + receiver crash/reboot until reconciled).
    pub pending_gap_sync_domains: BTreeSet<AccessDomainId>,
    /// Equal-peer Gossip/PEX volunteer directory & local persisted volunteer cache.
    pub volunteers: super::VolunteerDirectoryState,
}

impl DropSubsystemState {
    pub fn new(storage_class: StorageClass) -> Self {
        Self {
            custodian: (storage_class != StorageClass::Ephemeral).then(CustodianState::default),
            blind_anchors: BTreeSet::new(),
            pow_nonce_cache: BTreeMap::new(),
            blind_deposited_records: BTreeSet::new(),
            blind_deposited_controls: BTreeSet::new(),
            cursors: BTreeMap::new(),
            pending_deps: BTreeMap::new(),
            bucket_domain_map: BTreeMap::new(),
            offline_obligations: BTreeMap::new(),
            pending_gap_sync_domains: BTreeSet::new(),
            volunteers: super::VolunteerDirectoryState::default(),
        }
    }
}

/// Pure helper producing `FabricKvOp`s to delete custodian item metadata rows.
pub(crate) fn expired_item_delete_ops(
    items: &[((DropBucketId, NonZeroU64), RecordId)],
) -> Vec<FabricKvOp> {
    items
        .iter()
        .map(|&((bucket, seq), _)| FabricKvOp::Delete {
            bucket: FabricBucket::DropItems as u8,
            key: drop_item_kv_key(bucket, seq),
        })
        .collect()
}

/// Verifies a custodian [`DurableAckV1`] strictly bound to `AckScope::DropBucket(bucket)` and
/// `envelope_digest` (and `expected_signer` when the custodian's `DeviceRef` is known), returning a
/// [`VerifiedDurableAck`] witness on success.
pub fn verify_drop_put_ack(
    ack: DurableAckV1,
    expected_signer: Option<DeviceRef>,
    bucket: DropBucketId,
    envelope_digest: ContentHash,
) -> Option<VerifiedDurableAck> {
    if expected_signer.is_some_and(|exp| ack.ack_node() != exp)
        || ack.scope() != AckScope::DropBucket(bucket)
        || ack.frontier_root() != envelope_digest
    {
        return None;
    }
    ack.into_verified()
}
