use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, ContentHash, DecodeError, Decoder, DeviceRef, DomainControlId,
    Ed25519PublicKey, Encoder, EndpointId, FabricKvOp, LocalNode, NodeError, RecordId,
    SchemaVersion, WireValue,
};
use tokio::sync::mpsc;

use super::{
    AdaptivePowController, BlindAccessTokenRecord, BlindChunkKey, BlindChunkStore,
    BlindCipherEnvelopeV1, BlindClientRoutingPolicy, BlindCustodianAccessPolicy,
    BlindDropCustodianMode, DropBucketId, DropBucketRange, DropBucketWatermark, DropCursorState,
    DropPendingEntry, DropQuotaPolicy, DropStoredMeta, DropStreamFrame, DropSubDeliveryMode,
    OfflineDeliveryObligation,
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

/// Bounded in-memory cache of recently completed `RecipientDelivered` offline obligations so
/// durable `FabricBucket::OfflineObl` rows are deleted on delivery without breaking same-session
/// inspection of terminal delivery status.
const MAX_DELIVERED_OFFLINE_OBLIGATION_CACHE: usize = 256;

pub(crate) type DropEvictionList = Vec<((DropBucketId, NonZeroU64), RecordId)>;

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

/// Live push subscriber entry registered by `BlindDrop::Subscribe` or local observer hook
/// (bounded channel, zero polling, per-bucket delivery mode).
pub(crate) struct DropSubscriber {
    pub id: u64,
    pub tx: mpsc::Sender<DropStreamFrame>,
    pub mode: DropSubDeliveryMode,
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
    pub access_policy: BlindCustodianAccessPolicy,
    pub quota: DropQuotaPolicy,
    /// Custodian stored metadata indexed strictly by `(mailbox_id, seq)`.
    pub stored_items: BTreeMap<(DropBucketId, NonZeroU64), DropStoredMeta>,
    /// Incrementally maintained total active bytes across all stored items.
    pub total_active_bytes: u64,
    /// Incrementally maintained total active item count across all mailboxes.
    pub total_active_count: usize,
    /// Incrementally maintained per-mailbox `(bytes, count)` aggregates.
    pub per_mailbox_stats: BTreeMap<DropBucketId, (u64, usize)>,
    /// Monotonic expiry index `(deadline_mono_ms, mailbox_id, seq) -> pin_id` for O(k log N) sweeps.
    pub expiry_index: BTreeMap<(u64, DropBucketId, NonZeroU64), RecordId>,
    /// Reverse lookup `(mailbox_id, seq) -> deadline_mono_ms` for O(log N) expiry updates/removals.
    pub item_expiry_deadline: BTreeMap<(DropBucketId, NonZeroU64), u64>,
    /// Reverse lookup `(mailbox_id, pin_id) -> seq` for O(log N) idempotent duplicate detection.
    pub bucket_pin_index: BTreeMap<(DropBucketId, RecordId), NonZeroU64>,
    /// Next sequence number per `mailbox_id` on custodian (starts at 1).
    pub next_seq: BTreeMap<DropBucketId, NonZeroU64>,
    /// Monotonic LRU access tick per mailbox (used for global LRU eviction in `BlindLru` mode).
    pub mailbox_lru_tick: BTreeMap<DropBucketId, u64>,
    pub lru_clock: u64,
    /// Live push subscribers per `mailbox_id` (bounded channels, event-driven, zero polling).
    pub subscribers: BTreeMap<DropBucketId, Vec<DropSubscriber>>,
    /// Per-subscriber channel handle and active per-bucket delivery modes enabling O(|delta|)
    /// incremental updates and in-place delivery mode transitions without dropping the mpsc channel.
    pub subscriber_buckets: BTreeMap<
        u64,
        (
            mpsc::Sender<DropStreamFrame>,
            BTreeMap<DropBucketId, DropSubDeliveryMode>,
        ),
    >,
    pub next_subscriber_id: u64,
    /// Sliding-window adaptive PoW controller for Pool 1 public mailbox writes.
    pub message_pow: AdaptivePowController,
    /// Isolated physical Pool 2 file chunk store (`FabricBucket::BlindChunks`).
    pub chunk_store: BlindChunkStore,
}

impl Default for CustodianState {
    fn default() -> Self {
        Self {
            mode: BlindDropCustodianMode::Active,
            access_policy: BlindCustodianAccessPolicy::Public,
            quota: DropQuotaPolicy::default(),
            stored_items: BTreeMap::new(),
            total_active_bytes: 0,
            total_active_count: 0,
            per_mailbox_stats: BTreeMap::new(),
            expiry_index: BTreeMap::new(),
            item_expiry_deadline: BTreeMap::new(),
            bucket_pin_index: BTreeMap::new(),
            next_seq: BTreeMap::new(),
            mailbox_lru_tick: BTreeMap::new(),
            lru_clock: 0,
            subscribers: BTreeMap::new(),
            subscriber_buckets: BTreeMap::new(),
            next_subscriber_id: 0,
            message_pow: AdaptivePowController::default(),
            chunk_store: BlindChunkStore::default(),
        }
    }
}

impl CustodianState {
    /// Returns `true` strictly when this custodian is `Active` AND open to the `Public` DHT.
    pub const fn is_public_dht_active(&self) -> bool {
        matches!(self.mode, BlindDropCustodianMode::Active)
            && matches!(self.access_policy, BlindCustodianAccessPolicy::Public)
    }
    pub fn clear_indexed_items(&mut self) {
        self.stored_items.clear();
        self.total_active_bytes = 0;
        self.total_active_count = 0;
        self.per_mailbox_stats.clear();
        self.expiry_index.clear();
        self.item_expiry_deadline.clear();
        self.bucket_pin_index.clear();
        self.mailbox_lru_tick.clear();
        self.lru_clock = 0;
    }

    pub fn insert_indexed_item(&mut self, meta: DropStoredMeta, deadline_mono_ms: u64) {
        let key = (meta.bucket, meta.seq);
        if self.stored_items.contains_key(&key) {
            let _ = self.remove_indexed_item(meta.bucket, meta.seq);
        }
        self.total_active_bytes = self.total_active_bytes.saturating_add(meta.byte_len);
        self.total_active_count = self.total_active_count.saturating_add(1);
        let entry = self.per_mailbox_stats.entry(meta.bucket).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(meta.byte_len);
        entry.1 = entry.1.saturating_add(1);
        self.expiry_index
            .insert((deadline_mono_ms, meta.bucket, meta.seq), meta.pin_id);
        self.item_expiry_deadline.insert(key, deadline_mono_ms);
        self.bucket_pin_index
            .insert((meta.bucket, meta.pin_id), meta.seq);
        self.stored_items.insert(key, meta);
    }

    pub fn remove_indexed_item(
        &mut self,
        bucket: DropBucketId,
        seq: NonZeroU64,
    ) -> Option<DropStoredMeta> {
        let key = (bucket, seq);
        let meta = self.stored_items.remove(&key)?;
        self.total_active_bytes = self.total_active_bytes.saturating_sub(meta.byte_len);
        self.total_active_count = self.total_active_count.saturating_sub(1);
        if let Some(entry) = self.per_mailbox_stats.get_mut(&bucket) {
            entry.0 = entry.0.saturating_sub(meta.byte_len);
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                self.per_mailbox_stats.remove(&bucket);
            }
        }
        if let Some(deadline) = self.item_expiry_deadline.remove(&key) {
            self.expiry_index.remove(&(deadline, bucket, seq));
        }
        if self
            .bucket_pin_index
            .get(&(bucket, meta.pin_id))
            .is_some_and(|&s| s == seq)
        {
            self.bucket_pin_index.remove(&(bucket, meta.pin_id));
        }
        self.prune_empty_mailbox_lru(bucket);
        Some(meta)
    }

    pub fn update_item_expiry(
        &mut self,
        bucket: DropBucketId,
        seq: NonZeroU64,
        new_deadline_mono_ms: u64,
    ) {
        let key = (bucket, seq);
        let Some(pin_id) = self.stored_items.get(&key).map(|m| m.pin_id) else {
            return;
        };
        if let Some(old_deadline) = self.item_expiry_deadline.insert(key, new_deadline_mono_ms) {
            self.expiry_index.remove(&(old_deadline, bucket, seq));
        }
        self.expiry_index
            .insert((new_deadline_mono_ms, bucket, seq), pin_id);
    }

    pub fn touch_mailbox(&mut self, bucket: DropBucketId) {
        self.lru_clock = self.lru_clock.saturating_add(1);
        self.mailbox_lru_tick.insert(bucket, self.lru_clock);
    }

    pub fn prune_empty_mailbox_lru(&mut self, bucket: DropBucketId) {
        if !self.per_mailbox_stats.contains_key(&bucket) {
            self.mailbox_lru_tick.remove(&bucket);
        }
    }

    /// Collects only items whose indexed monotonic expiry deadline is `<= now_mono` and whose
    /// substrate `RetentionPin` is confirmed inactive (O(1) when none are expired).
    pub fn collect_expired_items(
        &self,
        now_mono: u64,
        node: &LocalNode,
    ) -> Result<DropEvictionList, NodeError> {
        let upper = (
            now_mono,
            DropBucketId::from_bytes([0xFF; 32]),
            NonZeroU64::MAX,
        );
        let mut expired = Vec::new();
        for (&(_deadline, bucket, seq), &pin_id) in self.expiry_index.range(..=upper) {
            if !node.is_retention_pin_active(pin_id)? {
                expired.push(((bucket, seq), pin_id));
            }
        }
        Ok(expired)
    }

    /// Computes live active bytes in O(1) when no items have crossed their expiry deadline,
    /// subtracting only due-and-inactive items when present.
    pub fn active_bytes_at(&self, now_mono: u64, node: &LocalNode) -> Result<u64, NodeError> {
        let upper = (
            now_mono,
            DropBucketId::from_bytes([0xFF; 32]),
            NonZeroU64::MAX,
        );
        let mut active = self.total_active_bytes;
        for (&(_deadline, bucket, seq), &pin_id) in self.expiry_index.range(..=upper) {
            if !node.is_retention_pin_active(pin_id)?
                && let Some(meta) = self.stored_items.get(&(bucket, seq))
            {
                active = active.saturating_sub(meta.byte_len);
            }
        }
        Ok(active)
    }

    pub fn find_active_pin_in_bucket(
        &self,
        bucket: DropBucketId,
        pin_id: RecordId,
    ) -> Option<DropStoredMeta> {
        let &seq = self.bucket_pin_index.get(&(bucket, pin_id))?;
        self.stored_items.get(&(bucket, seq)).cloned()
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
    /// Runs in O(1) with zero map clones when already within quota limits.
    pub fn plan_lru_evictions(
        &self,
        target_bucket: DropBucketId,
        incoming_len: u64,
        eff_total_limit: u64,
        eff_mailbox_limit: u64,
    ) -> Option<DropEvictionList> {
        if incoming_len > eff_total_limit || incoming_len > eff_mailbox_limit {
            return None;
        }
        let (mb_bytes0, mb_count0) = self
            .per_mailbox_stats
            .get(&target_bucket)
            .copied()
            .unwrap_or((0, 0));
        let mb_ok = mb_bytes0
            .checked_add(incoming_len)
            .is_some_and(|sum| sum <= eff_mailbox_limit)
            && mb_count0 < super::MAX_DROP_ITEMS_PER_BUCKET;
        let global_ok = self
            .total_active_bytes
            .checked_add(incoming_len)
            .is_some_and(|sum| sum <= eff_total_limit)
            && self.total_active_count < super::MAX_DROP_ITEMS_TOTAL;
        if mb_ok && global_ok {
            return Some(Vec::new());
        }

        let mut total_active = self.total_active_bytes;
        let mut total_count = self.total_active_count;
        let mut per_mailbox = self.per_mailbox_stats.clone();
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
        subscriptions: &BTreeMap<DropBucketId, DropSubDeliveryMode>,
        tx: mpsc::Sender<DropStreamFrame>,
    ) -> u64 {
        let id = self.next_subscriber_id;
        self.next_subscriber_id = self.next_subscriber_id.saturating_add(1);
        for (&b, &mode) in subscriptions {
            self.subscribers.entry(b).or_default().push(DropSubscriber {
                id,
                tx: tx.clone(),
                mode,
            });
        }
        self.subscriber_buckets
            .insert(id, (tx, subscriptions.clone()));
        id
    }

    /// Incrementally adds new `buckets` or updates existing buckets' [`DropSubDeliveryMode`]
    /// in-place for an existing live subscriber `sub_id` without replacing its ID or dropping its
    /// mpsc channel. Returns `false` if `sub_id` is no longer registered.
    pub fn add_or_update_subscriber_buckets(
        &mut self,
        sub_id: u64,
        buckets: &[(DropBucketId, DropSubDeliveryMode)],
    ) -> bool {
        let Some((tx, tracked)) = self.subscriber_buckets.get_mut(&sub_id) else {
            return false;
        };
        let tx = tx.clone();
        for &(b, mode) in buckets {
            if tracked.insert(b, mode).is_none() {
                self.subscribers.entry(b).or_default().push(DropSubscriber {
                    id: sub_id,
                    tx: tx.clone(),
                    mode,
                });
            } else if let Some(subs) = self.subscribers.get_mut(&b) {
                for sub in subs.iter_mut() {
                    if sub.id == sub_id {
                        sub.mode = mode;
                    }
                }
            }
        }
        true
    }

    /// Incrementally removes `buckets` from an existing live subscriber `sub_id` without dropping
    /// its mpsc channel. Returns the number of remaining subscribed buckets for `sub_id`.
    pub fn remove_subscriber_buckets(&mut self, sub_id: u64, buckets: &[DropBucketId]) -> usize {
        let Some((_, tracked)) = self.subscriber_buckets.get_mut(&sub_id) else {
            return 0;
        };
        for &b in buckets {
            if tracked.remove(&b).is_some()
                && let Some(subs) = self.subscribers.get_mut(&b)
            {
                subs.retain(|s| s.id != sub_id);
                if subs.is_empty() {
                    self.subscribers.remove(&b);
                }
            }
        }
        tracked.len()
    }

    pub fn unregister_subscriber(&mut self, id: u64) {
        if let Some((_, tracked)) = self.subscriber_buckets.remove(&id) {
            for b in tracked.into_keys() {
                if let Some(subs) = self.subscribers.get_mut(&b) {
                    subs.retain(|s| s.id != id);
                    if subs.is_empty() {
                        self.subscribers.remove(&b);
                    }
                }
            }
        } else {
            self.subscribers.retain(|_, subs| {
                subs.retain(|s| s.id != id);
                !subs.is_empty()
            });
        }
    }

    pub fn push_to_subscribers(
        &mut self,
        bucket: DropBucketId,
        seq: NonZeroU64,
        pin_id: RecordId,
        byte_len: u32,
        envelope: &BlindCipherEnvelopeV1,
    ) {
        let mut lagged_ids: Vec<u64> = Vec::new();
        if let Some(subs) = self.subscribers.get_mut(&bucket) {
            let notify_frame = DropStreamFrame::Notify {
                bucket,
                seq,
                pin_id,
                byte_len,
            };
            subs.retain(|s| {
                let frame = match s.mode {
                    DropSubDeliveryMode::NotifyOnly => notify_frame.clone(),
                    DropSubDeliveryMode::InlineUpTo(limit) if byte_len > limit => {
                        notify_frame.clone()
                    }
                    DropSubDeliveryMode::Full | DropSubDeliveryMode::InlineUpTo(_) => {
                        DropStreamFrame::Item {
                            bucket,
                            seq,
                            envelope: Box::new(envelope.clone()),
                        }
                    }
                };
                match s.tx.try_send(frame) {
                    Ok(()) => true,
                    // Bounded backpressure: slow or closed subscribers are evicted cleanly across
                    // ALL their subscribed buckets (never OOM, never partially-pruned stream!).
                    Err(
                        mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_),
                    ) => {
                        lagged_ids.push(s.id);
                        false
                    }
                }
            });
            if subs.is_empty() {
                self.subscribers.remove(&bucket);
            }
        }
        for id in lagged_ids {
            self.unregister_subscriber(id);
        }
    }
}

pub(crate) struct DropSubsystemState {
    /// Custodian storage & push state: `None` on `StorageClass::Ephemeral` nodes.
    pub custodian: Option<CustodianState>,
    /// Configured stable BlindDrop anchor endpoints (from local config or test harnesses).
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
    /// Sender durable `OfflineDeliveryObligation`s (non-terminal rows).
    pub offline_obligations: BTreeMap<RecordId, OfflineDeliveryObligation>,
    /// Bounded in-memory cache of recently completed `RecipientDelivered` offline obligations
    /// whose durable KV rows have already been deleted.
    pub delivered_offline_obligations: BTreeMap<RecordId, OfflineDeliveryObligation>,
    pub delivered_offline_order: VecDeque<RecordId>,
    /// Durable domains that observed a Drop cursor gap or custodian reboot and require fallback
    /// `Sync` (survives network partition + receiver crash/reboot until reconciled).
    pub pending_gap_sync_domains: BTreeSet<AccessDomainId>,
    /// Blind Kademlia DHT routing table (active servers) / read-only cache (client-only nodes).
    pub dht: super::DhtSubsystemState,
    /// Sealed-KV-backed whitelist Access Tokens issued by this node (cleared on `lock()`).
    pub access_tokens: BTreeMap<[u8; 16], BlindAccessTokenRecord>,
    pub access_tokens_hydrated: bool,
    /// Outbound client routing policy (dedicated nodes, dedicated-only toggle, auto-push limit).
    pub client_routing: BlindClientRoutingPolicy,
    /// Bounded in-memory set of `BlindChunkKey`s already replicated in the current session.
    pub blind_pushed_chunks: BTreeSet<BlindChunkKey>,
}

impl DropSubsystemState {
    pub fn new_with_mode(
        storage_class: StorageClass,
        initial_mode: BlindDropCustodianMode,
    ) -> Self {
        let custodian = (storage_class != StorageClass::Ephemeral).then(|| CustodianState {
            mode: initial_mode,
            ..CustodianState::default()
        });
        Self {
            custodian,
            blind_anchors: BTreeSet::new(),
            pow_nonce_cache: BTreeMap::new(),
            blind_deposited_records: BTreeSet::new(),
            blind_deposited_controls: BTreeSet::new(),
            cursors: BTreeMap::new(),
            pending_deps: BTreeMap::new(),
            bucket_domain_map: BTreeMap::new(),
            offline_obligations: BTreeMap::new(),
            delivered_offline_obligations: BTreeMap::new(),
            delivered_offline_order: VecDeque::new(),
            pending_gap_sync_domains: BTreeSet::new(),
            dht: super::DhtSubsystemState::default(),
            access_tokens: BTreeMap::new(),
            access_tokens_hydrated: false,
            client_routing: BlindClientRoutingPolicy::default(),
            blind_pushed_chunks: BTreeSet::new(),
        }
    }

    pub fn record_delivered_offline(&mut self, obl: OfflineDeliveryObligation) {
        let id = obl.obligation_id;
        self.offline_obligations.remove(&id);
        if self.delivered_offline_obligations.insert(id, obl).is_none() {
            while self.delivered_offline_obligations.len() > MAX_DELIVERED_OFFLINE_OBLIGATION_CACHE
            {
                let Some(evict) = self.delivered_offline_order.pop_front() else {
                    break;
                };
                self.delivered_offline_obligations.remove(&evict);
            }
            self.delivered_offline_order.push_back(id);
        }
    }

    pub fn prune_delivered_offline_for_domains(&mut self, domains: &BTreeSet<AccessDomainId>) {
        self.delivered_offline_obligations.retain(|_, obl| {
            !domains.contains(&obl.domain) && !domains.contains(&obl.parent_domain)
        });
        self.delivered_offline_order
            .retain(|id| self.delivered_offline_obligations.contains_key(id));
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
