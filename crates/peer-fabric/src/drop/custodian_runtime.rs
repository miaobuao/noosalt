use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{
    AccessDomainId, BlobChunkId, DecodeError, EndpointId, FabricKvOp, KernelError, NodeError,
    RecordId, RetentionPinRequest, WireValue, derive_content_hash,
};
use tokio::sync::mpsc;

use super::bucket::derive_drop_pin_id;
use super::custodian::{CustodianState, SubscriberGuard};
use super::{
    BlindAccessTokenScope, BlindAdmissionCredentialV1, BlindAdmissionError, BlindChunkQuotaPolicy,
    BlindCipherEnvelopeV1, BlindClientRoutingPolicy, BlindCustodianAccessPolicy,
    BlindCustodianPolicy, BlindCustodianStats, BlindDropCustodianMode, BlindDropPutReq,
    BlindDropPutResp, BlindDropSubChallenge, BlindDropSubControlFrame, BlindDropSubReq,
    DEFAULT_BLIND_CHUNK_MAX_POW_BITS, DelegatedMailboxWatch, DropBucketId, DropBucketWatermark,
    DropCursorState, DropPendingEntry, DropQuotaPolicy, DropStoredMeta, DropStreamFrame,
    DropSubDeliveryMode, ExternalBlindDropEvent, MAX_DEDICATED_BLIND_NODES,
    MAX_DROP_ITEMS_PER_BUCKET, MAX_DROP_ITEMS_TOTAL, MAX_DROP_SUB_CONTROL_FRAME_BYTES,
    OfflineDeliveryObligation, OfflineDeliveryState, SCAN_PAGE_LIMIT, SUBSCRIBER_CHANNEL_CAPACITY,
    VerifiedBlindCaller, blind_op_digest_drop_put, blind_op_digest_subscribe, decode_seq_u64,
    drop_item_kv_key, drop_seq_kv_key, encode_seq_u64, expired_item_delete_ops,
    verify_first_write_pow,
};
use crate::engine::{FabricBucket, PREAMBLE_TIMEOUT_MS, wait_watch_change};
use crate::wire::{AckScope, DurableAckV1, StorageClass};

fn reject_put_for_mode(mode: BlindDropCustodianMode) -> Option<BlindDropPutResp> {
    match mode {
        BlindDropCustodianMode::Off => Some(BlindDropPutResp::Rejected),
        BlindDropCustodianMode::Draining => Some(BlindDropPutResp::Draining),
        BlindDropCustodianMode::Active => None,
    }
}

pub(super) struct PlannedSubBacklogItem {
    pub(super) meta: DropStoredMeta,
    pub(super) mode: DropSubDeliveryMode,
}

/// Computes `(watermark, backlog_items, optional_tail_anchor_seq)` for one bucket subscription.
///
/// History skipping (`start_at_tail == true` or `NotifyOnly`) applies ONLY when the cursor does
/// NOT hold a valid anchor for `custodian_boot_epoch` (`DropCursorState::Fresh` or a stale boot
/// epoch). When an `Anchored` cursor matches `custodian_boot_epoch`, items with `seq > last_seq`
/// are replayed so in-flight items are never lost across mode switches or reconnects; callers
/// wishing to jump unconditionally to the tail pass `DropCursorState::Fresh` with
/// `start_at_tail: true`.
pub(super) fn plan_bucket_subscription_backlog(
    custodian: &mut CustodianState,
    bucket: DropBucketId,
    cursor: DropCursorState,
    delivery_mode: DropSubDeliveryMode,
    start_at_tail: bool,
    custodian_boot_epoch: NonZeroU64,
) -> (DropBucketWatermark, Vec<PlannedSubBacklogItem>, Option<u64>) {
    let assigned_latest = custodian
        .next_seq
        .get(&bucket)
        .map_or(0, |n| n.get().saturating_sub(1));
    let has_valid_current_anchor = matches!(
        cursor,
        DropCursorState::Anchored {
            custodian_boot_epoch: known_epoch,
            ..
        } if known_epoch == custodian_boot_epoch
    );
    let skip_history = !has_valid_current_anchor
        && (start_at_tail || matches!(delivery_mode, DropSubDeliveryMode::NotifyOnly));
    if skip_history {
        let wm = custodian.bucket_watermark_for_cursor(bucket, assigned_latest);
        return (wm, Vec::new(), Some(assigned_latest));
    }

    let start_after = match cursor {
        DropCursorState::Fresh => 0,
        DropCursorState::Anchored {
            custodian_boot_epoch: known_epoch,
            ..
        } if known_epoch != custodian_boot_epoch => 0,
        DropCursorState::Anchored { last_seq, .. } => last_seq,
    };
    let wm = custodian.bucket_watermark_for_cursor(bucket, start_after);
    let mut backlog = Vec::new();
    let mut had_items = false;
    if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
        for (&(b, _seq), meta) in custodian
            .stored_items
            .range((bucket, start_seq)..=(bucket, NonZeroU64::MAX))
        {
            if b != bucket {
                break;
            }
            had_items = true;
            backlog.push(PlannedSubBacklogItem {
                meta: meta.clone(),
                mode: delivery_mode,
            });
        }
    }
    if had_items {
        custodian.touch_mailbox(bucket);
    }
    (wm, backlog, None)
}

fn enforce_frame_delivery_mode(
    frame: DropStreamFrame,
    mode: DropSubDeliveryMode,
) -> DropStreamFrame {
    match frame {
        DropStreamFrame::Item {
            bucket,
            seq,
            envelope,
        } => match mode {
            DropSubDeliveryMode::Full => DropStreamFrame::Item {
                bucket,
                seq,
                envelope,
            },
            DropSubDeliveryMode::NotifyOnly => {
                let byte_len =
                    u32::try_from(envelope.to_canonical_bytes().len()).unwrap_or(u32::MAX);
                let pin_id = derive_drop_pin_id(bucket, &envelope.ciphertext);
                DropStreamFrame::Notify {
                    bucket,
                    seq,
                    pin_id,
                    byte_len,
                }
            }
            DropSubDeliveryMode::InlineUpTo(limit) => {
                let byte_len =
                    u32::try_from(envelope.to_canonical_bytes().len()).unwrap_or(u32::MAX);
                if byte_len > limit {
                    let pin_id = derive_drop_pin_id(bucket, &envelope.ciphertext);
                    DropStreamFrame::Notify {
                        bucket,
                        seq,
                        pin_id,
                        byte_len,
                    }
                } else {
                    DropStreamFrame::Item {
                        bucket,
                        seq,
                        envelope,
                    }
                }
            }
        },
        other => other,
    }
}

impl crate::engine::FabricNode {
    pub(super) fn current_boot_epoch(&self) -> Result<NonZeroU64, crate::engine::FabricError> {
        NonZeroU64::new(self.node.boot_epoch()?)
            .ok_or_else(|| crate::engine::FabricError::Transport("invalid zero boot_epoch".into()))
    }

    /// Recovers all durable Drop custodian items, seq counters, receiver cursors,
    /// `PendingDependency` entries, and `OfflineDeliveryObligation`s
    /// from `FabricKv` on boot.
    pub(crate) async fn boot_drop_subsystem(&self) -> Result<(), crate::engine::FabricError> {
        let kv = self.node.fabric_kv();
        let boot_epoch = self.current_boot_epoch()?;
        let boot_mono = self.node.env().monotonic_ms();

        // 1. Recover custodian stored item metadata + monotonic expiry deadlines
        let mut stored_items: Vec<(DropStoredMeta, u64)> = Vec::new();
        let mut mailbox_lru_tick = BTreeMap::new();
        let mut lru_clock = 0u64;
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropItems as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                let meta = DropStoredMeta::from_canonical_bytes(&val).map_err(|e| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt DropItems row during boot: {e:?}"
                        )),
                    ))
                })?;
                let rem = self.node.retention_pin_remaining_ms(meta.pin_id)?;
                let deadline_mono_ms = if rem == 0 {
                    0
                } else {
                    boot_mono.saturating_add(rem)
                };
                lru_clock = lru_clock.saturating_add(1);
                mailbox_lru_tick.insert(meta.bucket, lru_clock);
                stored_items.push((meta, deadline_mono_ms));
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 2. Recover custodian per-mailbox next_seq (32B mailbox_id key)
        let mut next_seq = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropSeq as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() != 32 {
                    return Err(crate::engine::FabricError::Node(
                        node_substrate::NodeError::Hal(node_substrate::HalError::Corrupt(format!(
                            "corrupt DropSeq key length {} during boot",
                            k.len()
                        ))),
                    ));
                }
                let bucket_arr = <[u8; 32]>::try_from(k.as_slice()).map_err(|_| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt("corrupt DropSeq bucket key".into()),
                    ))
                })?;
                let seq = decode_seq_u64(&val).map_err(|e| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt DropSeq value during boot: {e:?}"
                        )),
                    ))
                })?;
                next_seq.insert(DropBucketId::from_bytes(bucket_arr), seq);
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 3. Recover receiver durable cursors `(custodian, bucket) -> DropCursorState`
        let mut cursors = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropCursors as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() != 64 {
                    return Err(crate::engine::FabricError::Node(
                        node_substrate::NodeError::Hal(node_substrate::HalError::Corrupt(format!(
                            "corrupt DropCursors key length {} during boot",
                            k.len()
                        ))),
                    ));
                }
                let ep = <[u8; 32]>::try_from(&k[..32]).map_err(|_| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(
                            "corrupt DropCursors custodian key".into(),
                        ),
                    ))
                })?;
                let b = <[u8; 32]>::try_from(&k[32..]).map_err(|_| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt("corrupt DropCursors bucket key".into()),
                    ))
                })?;
                let st = DropCursorState::from_canonical_bytes(&val).map_err(|e| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt DropCursors value during boot: {e:?}"
                        )),
                    ))
                })?;
                cursors.insert(
                    (EndpointId::from_bytes(ep), DropBucketId::from_bytes(b)),
                    st,
                );
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 4. Recover receiver bounded durable `PendingDependency` queue
        let mut pending_deps = BTreeMap::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::PendingDeps as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                let entry = DropPendingEntry::from_canonical_bytes(&val).map_err(|e| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt PendingDeps row during boot: {e:?}"
                        )),
                    ))
                })?;
                pending_deps.insert(entry.item_id, entry);
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 5. Recover sender durable `OfflineDeliveryObligation`s (FAIL-CLOSED on sender reboot!)
        let mut offline_obligations = BTreeMap::new();
        let mut reanchor_ops = Vec::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::OfflineObl as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (_, val) in entries {
                let mut obl =
                    OfflineDeliveryObligation::from_canonical_bytes(&val).map_err(|e| {
                        crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                            node_substrate::HalError::Corrupt(format!(
                                "corrupt OfflineObl row during boot: {e:?}"
                            )),
                        ))
                    })?;
                let prev_state = obl.state.clone();
                match &obl.state {
                    OfflineDeliveryState::CustodianCovered { .. } => {
                        let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                        if surviving.len() < usize::from(obl.required_custodians.get()) {
                            obl.state = OfflineDeliveryState::DeliveryWindowExpired {
                                partial_coverages: surviving,
                            };
                        } else {
                            obl.state = OfflineDeliveryState::CustodianCovered {
                                coverages: surviving,
                            };
                        }
                    }
                    OfflineDeliveryState::Pending { .. } => {
                        let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                        obl.state = OfflineDeliveryState::Pending {
                            partial_coverages: surviving,
                        };
                    }
                    OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                        let surviving = obl.active_coverages_reanchored(boot_epoch, boot_mono);
                        obl.state = OfflineDeliveryState::DeliveryWindowExpired {
                            partial_coverages: surviving,
                        };
                    }
                    OfflineDeliveryState::RecipientDelivered => {
                        reanchor_ops.push(FabricKvOp::Delete {
                            bucket: FabricBucket::OfflineObl as u8,
                            key: obl.obligation_id.as_bytes().to_vec(),
                        });
                        continue;
                    }
                }
                if obl.state != prev_state {
                    reanchor_ops.push(FabricKvOp::Put {
                        bucket: FabricBucket::OfflineObl as u8,
                        key: obl.obligation_id.as_bytes().to_vec(),
                        value: Bytes::from(obl.to_canonical_bytes()),
                    });
                }
                offline_obligations.insert(obl.obligation_id, obl);
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        if !reanchor_ops.is_empty() {
            kv.commit(reanchor_ops).await?;
        }

        // 6. Recover durable Drop gap-sync recovery domains
        let mut pending_gap_sync_domains = BTreeSet::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::DropGapSync as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, _) in entries {
                let raw = <[u8; 32]>::try_from(k.as_slice()).map_err(|_| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt(format!(
                            "corrupt DropGapSync key length {} during boot",
                            k.len()
                        )),
                    ))
                })?;
                pending_gap_sync_domains.insert(AccessDomainId::from_bytes(raw));
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        {
            let mut drop_st = self.lock_drop()?;
            if let Some(custodian) = drop_st.custodian.as_mut() {
                custodian.clear_indexed_items();
                for (meta, deadline_mono_ms) in stored_items {
                    custodian.insert_indexed_item(meta, deadline_mono_ms);
                }
                custodian.next_seq = next_seq;
                custodian.mailbox_lru_tick = mailbox_lru_tick;
                custodian.lru_clock = lru_clock;
            }
            drop_st.cursors = cursors;
            drop_st.pending_deps = pending_deps;
            drop_st.offline_obligations = offline_obligations;
            drop_st.delivered_offline_obligations.clear();
            drop_st.delivered_offline_order.clear();
            drop_st.pending_gap_sync_domains = pending_gap_sync_domains;
        }
        let _ = self.drain_pending_dependencies().await?;
        self.boot_blind_chunks_and_tokens().await?;
        self.boot_dht_subsystem().await?;
        Ok(())
    }

    pub(crate) fn pending_drop_gap_sync_domains(&self) -> BTreeSet<AccessDomainId> {
        self.drop
            .lock()
            .map(|st| st.pending_gap_sync_domains.clone())
            .unwrap_or_default()
    }

    pub(crate) async fn clear_drop_gap_sync_domain(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), crate::engine::FabricError> {
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Delete {
                bucket: FabricBucket::DropGapSync as u8,
                key: domain.as_bytes().to_vec(),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.pending_gap_sync_domains.remove(&domain);
        }
        Ok(())
    }

    pub fn configure_drop_quota(&self, quota: DropQuotaPolicy) {
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.quota = quota;
        }
    }

    pub fn configure_blind_chunk_quota(&self, quota: BlindChunkQuotaPolicy) {
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.chunk_store.quota = quota;
        }
    }

    pub fn blind_custodian_access_policy(&self) -> BlindCustodianAccessPolicy {
        self.drop
            .lock()
            .ok()
            .and_then(|st| st.custodian.as_ref().map(|c| c.access_policy))
            .unwrap_or(BlindCustodianAccessPolicy::Public)
    }

    pub fn set_blind_custodian_access_policy(&self, access_policy: BlindCustodianAccessPolicy) {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return;
        }
        let current_mode = if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.access_policy = access_policy;
            custodian.mode
        } else {
            BlindDropCustodianMode::Off
        };
        self.notify_blind_access_policy_changed();
        self.on_dht_mode_changed(current_mode);
    }

    /// Applies the unified dual-pool custodian policy (Pool 1 mailbox quota, Pool 2 file chunk
    /// quota, and `Public` vs `WhitelistOnly` access policy).
    pub fn apply_blind_custodian_policy(&self, policy: BlindCustodianPolicy) {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return;
        }
        let next_mode = if let Ok(mut st) = self.drop.lock() {
            if let Some(custodian) = st.custodian.as_mut() {
                custodian.quota = policy.message_quota;
                custodian.chunk_store.quota = policy.file_chunk_quota;
                custodian.access_policy = policy.access_policy;
                let mode = if policy.enabled {
                    BlindDropCustodianMode::Active
                } else if custodian.stored_items.is_empty() && custodian.chunk_store.is_empty() {
                    BlindDropCustodianMode::Off
                } else {
                    BlindDropCustodianMode::Draining
                };
                custodian.mode = mode;
                mode
            } else {
                BlindDropCustodianMode::Off
            }
        } else {
            BlindDropCustodianMode::Off
        };
        let _ = self.blind_drop_mode_tx.send_replace(next_mode);
        self.notify_blind_access_policy_changed();
        self.on_dht_mode_changed(next_mode);
    }

    pub fn blind_custodian_policy(&self) -> BlindCustodianPolicy {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return BlindCustodianPolicy {
                enabled: false,
                ..BlindCustodianPolicy::default()
            };
        }
        self.drop
            .lock()
            .ok()
            .and_then(|st| {
                st.custodian.as_ref().map(|c| BlindCustodianPolicy {
                    enabled: c.mode == BlindDropCustodianMode::Active,
                    message_quota: c.quota,
                    file_chunk_quota: c.chunk_store.quota,
                    access_policy: c.access_policy,
                })
            })
            .unwrap_or(BlindCustodianPolicy {
                enabled: false,
                ..BlindCustodianPolicy::default()
            })
    }

    pub fn blind_custodian_stats(&self) -> BlindCustodianStats {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return BlindCustodianStats {
                mode: BlindDropCustodianMode::Off,
                ..BlindCustodianStats::default()
            };
        }
        self.drop
            .lock()
            .ok()
            .and_then(|st| {
                st.custodian.as_ref().map(|c| {
                    let active_access_token_count =
                        st.access_tokens.values().filter(|r| !r.revoked).count();
                    BlindCustodianStats {
                        mode: c.mode,
                        access_policy: c.access_policy,
                        message_pool_bytes: c.total_active_bytes,
                        message_pool_count: c.total_active_count,
                        file_chunk_pool_bytes: c.chunk_store.total_bytes,
                        file_chunk_pool_count: c.chunk_store.chunks.len(),
                        active_access_token_count,
                    }
                })
            })
            .unwrap_or(BlindCustodianStats {
                mode: BlindDropCustodianMode::Off,
                ..BlindCustodianStats::default()
            })
    }

    /// Configures outbound client blind routing (`dedicated_nodes`, `dedicated_only`, and
    /// `auto_blind_file_max_mb`), registering dedicated address hints with the network driver.
    pub fn apply_blind_client_routing_policy(&self, policy: BlindClientRoutingPolicy) {
        let self_ep = self.endpoint_id();
        let mut seen = BTreeSet::new();
        let mut sanitized = Vec::new();
        for mut node in policy.dedicated_nodes {
            if node.endpoint == self_ep || !seen.insert(node.endpoint) {
                continue;
            }
            node.addrs = crate::ceremonies::sanitize_ceremony_addrs(node.addrs);
            if !node.addrs.is_empty() {
                self.node
                    .raw_net()
                    .add_peer_addrs(node.endpoint, node.addrs.clone());
            }
            sanitized.push(node);
            if sanitized.len() >= MAX_DEDICATED_BLIND_NODES {
                break;
            }
        }
        let cleaned = BlindClientRoutingPolicy {
            dedicated_nodes: sanitized,
            dedicated_only: policy.dedicated_only,
            auto_blind_file_max_mb: policy.auto_blind_file_max_mb,
        };
        if let Ok(mut st) = self.drop.lock() {
            st.client_routing = cleaned;
            st.dht.mailbox_custodians_cache.clear();
            st.blind_pushed_chunks.clear();
        }
        if let Some(fabric) = self.weak_self().upgrade() {
            #[cfg(not(target_arch = "wasm32"))]
            let can_spawn = tokio::runtime::Handle::try_current().is_ok();
            #[cfg(target_arch = "wasm32")]
            let can_spawn = true;
            if can_spawn {
                drop(n0_future::task::spawn(async move {
                    fabric.reconcile_drop_subscriptions().await;
                }));
            }
        }
    }

    pub fn blind_client_routing_policy(&self) -> BlindClientRoutingPolicy {
        self.drop
            .lock()
            .map(|st| st.client_routing.clone())
            .unwrap_or_default()
    }

    /// Configures the node's BlindDrop custodian mode (`Off | Active | Draining`).
    /// Ephemeral nodes (Web/mobile) remain permanently `Off`.
    pub fn set_blind_drop_custodian_mode(&self, mode: BlindDropCustodianMode) {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return;
        }
        let effective = if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.mode = mode;
            mode
        } else {
            BlindDropCustodianMode::Off
        };
        let _ = self.blind_drop_mode_tx.send_replace(effective);
        self.on_dht_mode_changed(effective);
    }

    /// Applies desktop/CLI single-toggle network preference (`assist_offline_sync`, `cache_mb`):
    /// delegates cleanly to [`Self::apply_blind_custodian_policy`] with default file pool limits
    /// and `Public` access policy.
    pub fn apply_blind_drop_assist_policy(&self, assist_offline_sync: bool, cache_mb: u32) {
        let clamped_mb = cache_mb.clamp(64, 8192);
        self.apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: assist_offline_sync,
            message_quota: DropQuotaPolicy::blind_lru_with_cache_mb(clamped_mb),
            file_chunk_quota: BlindChunkQuotaPolicy::default(),
            access_policy: BlindCustodianAccessPolicy::Public,
        });
    }

    pub fn blind_drop_custodian_mode(&self) -> BlindDropCustodianMode {
        if self.caps.storage_class == StorageClass::Ephemeral {
            return BlindDropCustodianMode::Off;
        }
        self.drop
            .lock()
            .ok()
            .and_then(|st| st.custodian.as_ref().map(|c| c.mode))
            .unwrap_or(BlindDropCustodianMode::Off)
    }

    /// Subscribes to live [`BlindDropCustodianMode`] policy transitions (`Off | Active | Draining`).
    pub fn subscribe_blind_drop_mode(
        &self,
    ) -> tokio::sync::watch::Receiver<BlindDropCustodianMode> {
        self.blind_drop_mode_tx.subscribe()
    }

    /// Replaces the configured stable BlindDrop anchor endpoints.
    pub fn set_blind_anchors(&self, anchors: impl IntoIterator<Item = EndpointId>) {
        let local_ep = self.endpoint_id();
        if let Ok(mut st) = self.drop.lock() {
            st.blind_anchors = anchors.into_iter().filter(|&ep| ep != local_ep).collect();
            st.dht.mailbox_custodians_cache.clear();
        }
    }

    pub fn blind_anchors_snapshot(&self) -> Vec<EndpointId> {
        self.drop
            .lock()
            .map(|st| st.blind_anchors.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn register_drop_bucket_domain(&self, bucket: DropBucketId, domain: AccessDomainId) {
        if let Ok(mut st) = self.drop.lock() {
            st.bucket_domain_map.insert(bucket, domain);
        }
    }

    pub fn drop_cursor(
        &self,
        custodian: EndpointId,
        bucket: DropBucketId,
    ) -> Option<DropCursorState> {
        self.drop
            .lock()
            .ok()
            .and_then(|st| st.cursors.get(&(custodian, bucket)).copied())
    }

    pub fn pending_drop_dependencies(&self) -> Vec<DropPendingEntry> {
        self.drop
            .lock()
            .map(|st| st.pending_deps.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn custodian_stored_count(&self, bucket: DropBucketId) -> usize {
        self.drop
            .lock()
            .map(|st| {
                st.custodian.as_ref().map_or(0, |c| {
                    c.per_mailbox_stats
                        .get(&bucket)
                        .map_or(0, |&(_, count)| count)
                })
            })
            .unwrap_or(0)
    }

    pub fn custodian_total_stored_count(&self) -> usize {
        self.drop
            .lock()
            .map(|st| st.custodian.as_ref().map_or(0, |c| c.total_active_count))
            .unwrap_or(0)
    }

    /// Returns the total number of `BlindDrop::Subscribe` streams ever registered on this
    /// custodian since boot (monotonic; incremental `AddBuckets`/`RemoveBuckets` updates do not
    /// increment this counter).
    pub fn custodian_total_subscriptions_registered(&self) -> u64 {
        self.drop
            .lock()
            .map(|st| st.custodian.as_ref().map_or(0, |c| c.next_subscriber_id))
            .unwrap_or(0)
    }

    pub fn custodian_active_bytes(&self) -> Result<u64, crate::engine::FabricError> {
        let now_mono = self.node.env().monotonic_ms();
        let st = self
            .drop
            .lock()
            .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
        let Some(custodian) = st.custodian.as_ref() else {
            return Ok(0);
        };
        Ok(custodian.active_bytes_at(now_mono, &self.node)?)
    }

    /// Sweeps ONLY expired custodian Drop metadata AND atomically releases their expired substrate
    /// `RetentionPin`s (NEVER evicts active pins; prevents pin leaks and reboot resurrection).
    pub async fn sweep_expired_drop_items(&self) -> Result<usize, crate::engine::FabricError> {
        let _drop_gate = self.drop_write_gate.lock().await;
        self.sweep_expired_drop_items_locked().await
    }

    pub(super) async fn sweep_expired_drop_items_locked(
        &self,
    ) -> Result<usize, crate::engine::FabricError> {
        let now_mono = self.node.env().monotonic_ms();
        let expired = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(0);
            };
            custodian.collect_expired_items(now_mono, &self.node)?
        };
        if expired.is_empty() {
            return Ok(0);
        }
        let del_ops = expired_item_delete_ops(&expired);
        let pin_ids: Vec<RecordId> = expired.iter().map(|&(_, pid)| pid).collect();
        // Persist-Before-Commit: delete expired RetentionPins + FabricKv metadata atomically FIRST!
        let _ = self
            .node
            .release_expired_retention_pins(&pin_ids, del_ops)
            .await?;
        let count = expired.len();
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            for ((bucket, seq), _) in expired {
                let _ = custodian.remove_indexed_item(bucket, seq);
            }
        }
        Ok(count)
    }

    /// Space-agnostic inbound stream handler for `ConnectionPreambleV1::BlindDrop(Put)`.
    pub(crate) async fn handle_blind_drop_put_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), crate::engine::FabricError> {
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        let resp = match BlindDropPutReq::from_canonical_bytes(&frame) {
            Ok(req) => {
                self.process_blind_drop_put(
                    peer_endpoint,
                    remote_ip,
                    *req.envelope,
                    req.ttl_ms,
                    req.credential,
                )
                .await?
            }
            Err(_) => BlindDropPutResp::Rejected,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply frame before closing BlindDrop Put stream"
        )]
        let _ = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(resp.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    async fn process_blind_drop_put(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        envelope: BlindCipherEnvelopeV1,
        ttl_ms: crate::wire::DropTtlMs,
        credential: BlindAdmissionCredentialV1,
    ) -> Result<BlindDropPutResp, crate::engine::FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.is_local_device_unlocked_and_active()
        {
            return Ok(BlindDropPutResp::Rejected);
        }
        if let Some(resp) = reject_put_for_mode(self.blind_drop_custodian_mode()) {
            return Ok(resp);
        }
        // Self-certifying check: mailbox_id == BLAKE3(write_vk || read_vk) AND valid write_sig.
        if !envelope.verify_self_certifying() {
            return Ok(BlindDropPutResp::Rejected);
        }

        let bucket = envelope.mailbox_id;
        let envelope_bytes = Bytes::from(envelope.to_canonical_bytes());
        let byte_len = envelope_bytes.len() as u64;
        let envelope_digest = derive_content_hash(&envelope_bytes);
        let op_digest = blind_op_digest_drop_put(envelope_digest);
        let mut caller = match self.verify_blind_admission_for_scope(
            &credential,
            peer_endpoint,
            remote_ip,
            *bucket.as_bytes(),
            op_digest,
            BlindAccessTokenScope::FullCustodian,
        ) {
            Ok(c) => c,
            Err(BlindAdmissionError::Unauthorized) => return Ok(BlindDropPutResp::Unauthorized),
        };
        let pin_id = derive_drop_pin_id(bucket, &envelope.ciphertext);

        let _drop_gate = self.drop_write_gate.lock().await;

        // Sweep ONLY expired Drop items (and release their expired RetentionPins) FIRST!
        let _ = self.sweep_expired_drop_items_locked().await?;

        if !self.is_local_device_unlocked_and_active() {
            return Ok(BlindDropPutResp::Rejected);
        }
        let Some(refreshed) = self
            .refresh_verified_blind_caller_for_scope(caller, BlindAccessTokenScope::FullCustodian)
        else {
            return Ok(BlindDropPutResp::Unauthorized);
        };
        caller = refreshed;

        let now_mono = self.node.env().monotonic_ms();
        let (
            mode,
            quota,
            existing_active,
            total_active,
            total_count,
            bucket_bytes,
            bucket_count,
            seq,
            required_pow_bits,
        ) =
            {
                let st = self.drop.lock().map_err(|_| {
                    crate::engine::FabricError::Transport("drop lock poisoned".into())
                })?;
                let Some(custodian) = st.custodian.as_ref() else {
                    return Ok(BlindDropPutResp::Rejected);
                };
                if envelope_bytes.len() > custodian.quota.max_envelope_bytes() {
                    return Ok(BlindDropPutResp::Rejected);
                }
                let existing = custodian.find_active_pin_in_bucket(bucket, pin_id);
                let (mb_bytes, mb_count) = custodian
                    .per_mailbox_stats
                    .get(&bucket)
                    .copied()
                    .unwrap_or((0, 0));
                let next = custodian
                    .next_seq
                    .get(&bucket)
                    .copied()
                    .unwrap_or(NonZeroU64::MIN);
                let req_pow = match caller {
                    VerifiedBlindCaller::Public {
                        source_endpoint,
                        source_subnet,
                    } => custodian.message_pow.required_difficulty_bits(
                        now_mono,
                        source_endpoint,
                        source_subnet,
                        custodian.quota.pow_difficulty_bits(),
                        DEFAULT_BLIND_CHUNK_MAX_POW_BITS,
                    ),
                    VerifiedBlindCaller::AccountDevice(_)
                    | VerifiedBlindCaller::AccessToken { .. } => 0,
                };
                (
                    custodian.mode,
                    custodian.quota,
                    existing,
                    custodian.total_active_bytes,
                    custodian.total_active_count,
                    mb_bytes,
                    mb_count,
                    next,
                    req_pow,
                )
            };
        if let Some(resp) = reject_put_for_mode(mode) {
            return Ok(resp);
        }

        // Idempotent duplicate / renewal path: monotonically extend the existing RetentionPin on
        // `existing.chunk_id` without writing a second redundant blob when `pow_nonce` differs,
        // while signing `DurableAckV1` over the caller's submitted `envelope_digest`.
        if let Some(existing) = existing_active {
            let mut protected_chunks = BTreeSet::new();
            protected_chunks.insert(existing.chunk_id);
            let receipt = match self
                .node
                .pin_retention(
                    RetentionPinRequest {
                        pin_id,
                        protected_chunks,
                        ttl_ms: ttl_ms.as_non_zero(),
                    },
                    Vec::new(),
                )
                .await
            {
                Ok(r) => r,
                Err(NodeError::QuotaExceeded) => {
                    return Ok(BlindDropPutResp::QuotaExceeded);
                }
                Err(err) => return Err(err.into()),
            };
            let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
                return Ok(BlindDropPutResp::Rejected);
            };
            let renewed_deadline = self
                .node
                .env()
                .monotonic_ms()
                .saturating_add(receipt_ttl.get());
            if let Ok(mut st) = self.drop.lock()
                && let Some(custodian) = st.custodian.as_mut()
            {
                custodian.update_item_expiry(bucket, existing.seq, renewed_deadline);
                custodian.touch_mailbox(bucket);
            }
            let dev = self.node.local_device()?;
            let custodian_boot_epoch = self.current_boot_epoch()?;
            let ack = DurableAckV1::sign(
                &dev,
                AckScope::DropBucket(bucket),
                envelope_digest,
                receipt_ttl,
            );
            return Ok(BlindDropPutResp::Ok {
                ack: Box::new(ack),
                seq: existing.seq,
                custodian_boot_epoch,
            });
        }

        // Adaptive PoW gate for unauthenticated public mailbox writes:
        // - Empty mailbox requires base difficulty (`12` bits).
        // - Escalated burst/eviction pressure enforces raised difficulty on subsequent public writes.
        // - Verified same-account devices and whitelist Access Tokens are exempt (`0` bits).
        let base_pow = quota.pow_difficulty_bits();
        let enforce_pow = match caller {
            VerifiedBlindCaller::Public { .. } => {
                required_pow_bits > 0 && (bucket_count == 0 || required_pow_bits > base_pow)
            }
            VerifiedBlindCaller::AccountDevice(_) | VerifiedBlindCaller::AccessToken { .. } => {
                false
            }
        };
        if enforce_pow
            && !verify_first_write_pow(
                bucket,
                envelope.write_vk,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {
            return Ok(BlindDropPutResp::PowRequired {
                min_difficulty_bits: required_pow_bits,
            });
        }

        // Enforce quota: BlindLru performs per-mailbox FIFO ring + global LRU eviction;
        // StrictExplicit rejects fail-closed with QuotaExceeded without evicting active items.
        let available_disk = self.node.available_storage_bytes().await;
        if !self.is_local_device_unlocked_and_active() {
            return Ok(BlindDropPutResp::Rejected);
        }
        if let Some(resp) = reject_put_for_mode(self.blind_drop_custodian_mode()) {
            return Ok(resp);
        }
        let Some(refreshed) = self
            .refresh_verified_blind_caller_for_scope(caller, BlindAccessTokenScope::FullCustodian)
        else {
            return Ok(BlindDropPutResp::Unauthorized);
        };
        caller = refreshed;
        let (eff_total_limit, eff_mailbox_limit) = quota.effective_limits(available_disk);
        let mut eviction_count = 0usize;

        if quota.evicts_lru() {
            let evictions = {
                let st = self.drop.lock().map_err(|_| {
                    crate::engine::FabricError::Transport("drop lock poisoned".into())
                })?;
                let Some(custodian) = st.custodian.as_ref() else {
                    return Ok(BlindDropPutResp::Rejected);
                };
                match custodian.plan_lru_evictions(
                    bucket,
                    byte_len,
                    eff_total_limit,
                    eff_mailbox_limit,
                ) {
                    Some(ev) => ev,
                    None => return Ok(BlindDropPutResp::QuotaExceeded),
                }
            };
            eviction_count = evictions.len();
            if !evictions.is_empty() {
                if !self.is_local_device_unlocked_and_active() {
                    return Ok(BlindDropPutResp::Rejected);
                }
                if let Some(resp) = reject_put_for_mode(self.blind_drop_custodian_mode()) {
                    return Ok(resp);
                }
                if self
                    .refresh_verified_blind_caller_for_scope(
                        caller,
                        BlindAccessTokenScope::FullCustodian,
                    )
                    .is_none()
                {
                    return Ok(BlindDropPutResp::Unauthorized);
                }
                let del_ops = expired_item_delete_ops(&evictions);
                let pin_ids: Vec<RecordId> = evictions.iter().map(|&(_, pid)| pid).collect();
                let _ = self
                    .node
                    .release_retention_pins_with_ops(&pin_ids, del_ops)
                    .await?;
                if let Ok(mut st) = self.drop.lock()
                    && let Some(custodian) = st.custodian.as_mut()
                {
                    for ((ev_bucket, ev_seq), _) in evictions {
                        let _ = custodian.remove_indexed_item(ev_bucket, ev_seq);
                    }
                }
                if !self.is_local_device_unlocked_and_active() {
                    return Ok(BlindDropPutResp::Rejected);
                }
                if let Some(resp) = reject_put_for_mode(self.blind_drop_custodian_mode()) {
                    return Ok(resp);
                }
                if self
                    .refresh_verified_blind_caller_for_scope(
                        caller,
                        BlindAccessTokenScope::FullCustodian,
                    )
                    .is_none()
                {
                    return Ok(BlindDropPutResp::Unauthorized);
                }
            }
        } else {
            if total_count >= MAX_DROP_ITEMS_TOTAL || bucket_count >= MAX_DROP_ITEMS_PER_BUCKET {
                return Ok(BlindDropPutResp::QuotaExceeded);
            }
            if total_active
                .checked_add(byte_len)
                .is_none_or(|sum| sum > eff_total_limit)
                || bucket_bytes
                    .checked_add(byte_len)
                    .is_none_or(|sum| sum > eff_mailbox_limit)
            {
                return Ok(BlindDropPutResp::QuotaExceeded);
            }
        }

        let chunk_id = BlobChunkId::from_bytes(*envelope_digest.as_bytes());
        let meta = DropStoredMeta {
            bucket,
            seq,
            pin_id,
            chunk_id,
            byte_len,
        };
        let next_seq_val = seq.saturating_add(1);
        let fabric_ops = vec![
            FabricKvOp::Put {
                bucket: FabricBucket::DropItems as u8,
                key: drop_item_kv_key(bucket, seq),
                value: Bytes::from(meta.to_canonical_bytes()),
            },
            FabricKvOp::Put {
                bucket: FabricBucket::DropSeq as u8,
                key: drop_seq_kv_key(bucket),
                value: encode_seq_u64(next_seq_val),
            },
        ];

        // Persist opaque blind chunk + RetentionPin + FabricKv metadata atomically FIRST!
        let receipt = match self
            .node
            .put_pinned_opaque_chunk(envelope_bytes, pin_id, ttl_ms.as_non_zero(), fabric_ops)
            .await
        {
            Ok((_, r)) => r,
            Err(NodeError::QuotaExceeded) => {
                return Ok(BlindDropPutResp::QuotaExceeded);
            }
            Err(err) => return Err(err.into()),
        };
        let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
            return Ok(BlindDropPutResp::Rejected);
        };
        let now_after = self.node.env().monotonic_ms();
        let item_deadline = now_after.saturating_add(receipt_ttl.get());

        // ONLY AFTER durable RetentionPinReceipt: update index, LRU tick, notify subscribers, sign ack!
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.insert_indexed_item(meta, item_deadline);
            custodian.next_seq.insert(bucket, next_seq_val);
            custodian.touch_mailbox(bucket);
            if let VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } = caller
            {
                custodian.message_pow.record_public_write(
                    now_after,
                    source_endpoint,
                    source_subnet,
                    eviction_count,
                );
            }
            let byte_len_u32 = u32::try_from(byte_len).unwrap_or(u32::MAX);
            custodian.push_to_subscribers(bucket, seq, pin_id, byte_len_u32, &envelope);
        }

        let dev = self.node.local_device()?;
        let custodian_boot_epoch = self.current_boot_epoch()?;
        let ack = DurableAckV1::sign(
            &dev,
            AckScope::DropBucket(bucket),
            envelope_digest,
            receipt_ttl,
        );
        Ok(BlindDropPutResp::Ok {
            ack: Box::new(ack),
            seq,
            custodian_boot_epoch,
        })
    }

    async fn send_drop_subscribe_unauthorized(&self, stream: &dyn node_substrate::ByteStream) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort rejection frame on unauthorized subscribe stream"
        )]
        let _ = self
            .send_frame_timed(
                stream,
                Bytes::from(DropStreamFrame::Unauthorized.to_canonical_bytes()),
            )
            .await;
    }

    async fn reject_drop_subscribe_stream(&self, stream: &dyn node_substrate::ByteStream) {
        self.send_drop_subscribe_unauthorized(stream).await;
        stream.close().await;
    }

    async fn build_backlog_frame(
        &self,
        item: &PlannedSubBacklogItem,
    ) -> Result<Option<DropStreamFrame>, crate::engine::FabricError> {
        let byte_len = u32::try_from(item.meta.byte_len).unwrap_or(u32::MAX);
        match item.mode {
            DropSubDeliveryMode::NotifyOnly => Ok(Some(DropStreamFrame::Notify {
                bucket: item.meta.bucket,
                seq: item.meta.seq,
                pin_id: item.meta.pin_id,
                byte_len,
            })),
            DropSubDeliveryMode::InlineUpTo(limit) if byte_len > limit => {
                Ok(Some(DropStreamFrame::Notify {
                    bucket: item.meta.bucket,
                    seq: item.meta.seq,
                    pin_id: item.meta.pin_id,
                    byte_len,
                }))
            }
            DropSubDeliveryMode::Full | DropSubDeliveryMode::InlineUpTo(_) => {
                if let Some(raw_chunk) = self.node.get_raw_blob_chunk(item.meta.chunk_id).await?
                    && let Ok(envelope) = BlindCipherEnvelopeV1::from_canonical_bytes(&raw_chunk)
                {
                    Ok(Some(DropStreamFrame::Item {
                        bucket: item.meta.bucket,
                        seq: item.meta.seq,
                        envelope: Box::new(envelope),
                    }))
                } else {
                    Ok(None)
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries live subscribe stream state for incremental AddBuckets/RemoveBuckets handling"
    )]
    async fn handle_blind_sub_control_frame(
        &self,
        stream: &dyn node_substrate::ByteStream,
        sub_id: u64,
        challenge_nonce: [u8; 32],
        caller: VerifiedBlindCaller,
        custodian_boot_epoch: NonZeroU64,
        subscribed_buckets: &mut BTreeMap<DropBucketId, DropSubDeliveryMode>,
        sent_high: &mut BTreeMap<DropBucketId, u64>,
        raw: &[u8],
    ) -> Result<bool, crate::engine::FabricError> {
        if raw.len() > MAX_DROP_SUB_CONTROL_FRAME_BYTES
            || !self.is_local_device_unlocked_and_active()
            || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
            || !self.is_blind_caller_still_authorized_for_scope(
                caller,
                BlindAccessTokenScope::SubscribeOnly,
            )
        {
            self.send_drop_subscribe_unauthorized(stream).await;
            return Ok(false);
        }
        let Ok(ctrl) = BlindDropSubControlFrame::from_canonical_bytes(raw) else {
            self.send_drop_subscribe_unauthorized(stream).await;
            return Ok(false);
        };

        match ctrl {
            BlindDropSubControlFrame::AddBuckets {
                subscriptions,
                auths,
            } => {
                if subscriptions.is_empty() || subscriptions.len() != auths.len() {
                    self.send_drop_subscribe_unauthorized(stream).await;
                    return Ok(false);
                }
                let local_ep = self.endpoint_id();
                let mut frame_seen = BTreeSet::new();
                let mut new_bucket_count = 0usize;
                for (sub, auth) in subscriptions.iter().zip(auths.iter()) {
                    if !frame_seen.insert(sub.bucket)
                        || auth.mailbox_id != sub.bucket
                        || auth.cursor != sub.cursor
                        || auth.delivery_mode != sub.delivery_mode
                        || auth.start_at_tail != sub.start_at_tail
                        || !auth.verify(local_ep, challenge_nonce)
                    {
                        self.send_drop_subscribe_unauthorized(stream).await;
                        return Ok(false);
                    }
                    if !subscribed_buckets.contains_key(&sub.bucket) {
                        new_bucket_count = new_bucket_count.saturating_add(1);
                    }
                }
                if subscribed_buckets.len().saturating_add(new_bucket_count)
                    > crate::wire::MAX_DROP_BUCKETS_PER_STREAM
                {
                    self.send_drop_subscribe_unauthorized(stream).await;
                    return Ok(false);
                }

                let _ = self.sweep_expired_drop_items().await?;

                let bucket_modes: Vec<(DropBucketId, DropSubDeliveryMode)> = subscriptions
                    .iter()
                    .map(|s| (s.bucket, s.delivery_mode))
                    .collect();
                let added = {
                    let mut st = self.drop.lock().map_err(|_| {
                        crate::engine::FabricError::Transport("drop lock poisoned".into())
                    })?;
                    let caller_authorized = self.is_local_device_unlocked_and_active()
                        && Self::is_blind_caller_authorized_locked(
                            &self.node,
                            &st,
                            caller,
                            BlindAccessTokenScope::SubscribeOnly,
                        );
                    if caller_authorized
                        && let Some(custodian) = st.custodian.as_mut()
                        && custodian.mode != BlindDropCustodianMode::Off
                        && custodian.add_or_update_subscriber_buckets(sub_id, &bucket_modes)
                    {
                        let mut watermarks = Vec::with_capacity(subscriptions.len());
                        let mut backlog = Vec::new();
                        let mut tail_anchors = Vec::new();
                        for sub in &subscriptions {
                            let (wm, items, tail_anchor) = plan_bucket_subscription_backlog(
                                custodian,
                                sub.bucket,
                                sub.cursor,
                                sub.delivery_mode,
                                sub.start_at_tail,
                                custodian_boot_epoch,
                            );
                            watermarks.push(wm);
                            backlog.extend(items);
                            if let Some(tail_seq) = tail_anchor {
                                tail_anchors.push((sub.bucket, tail_seq));
                            }
                        }
                        Some((watermarks, backlog, tail_anchors))
                    } else {
                        None
                    }
                };
                let Some((watermarks, backlog_items, tail_anchors)) = added else {
                    self.send_drop_subscribe_unauthorized(stream).await;
                    return Ok(false);
                };

                for &(bucket, mode) in &bucket_modes {
                    subscribed_buckets.insert(bucket, mode);
                }
                for (bucket, tail_seq) in tail_anchors {
                    let entry = sent_high.entry(bucket).or_insert(0);
                    *entry = (*entry).max(tail_seq);
                }

                let hello = DropStreamFrame::Hello {
                    custodian_boot_epoch,
                    watermarks,
                };
                if self
                    .send_frame_timed(stream, Bytes::from(hello.to_canonical_bytes()))
                    .await
                    .is_err()
                {
                    return Ok(false);
                }
                for item in backlog_items {
                    if !self.is_local_device_unlocked_and_active()
                        || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                        || !self.is_blind_caller_still_authorized_for_scope(
                            caller,
                            BlindAccessTokenScope::SubscribeOnly,
                        )
                    {
                        return Ok(false);
                    }
                    if let Some(frame) = self.build_backlog_frame(&item).await? {
                        if self
                            .send_frame_timed(stream, Bytes::from(frame.to_canonical_bytes()))
                            .await
                            .is_err()
                        {
                            return Ok(false);
                        }
                        let entry = sent_high.entry(item.meta.bucket).or_insert(0);
                        *entry = (*entry).max(item.meta.seq.get());
                    }
                }
                Ok(true)
            }
            BlindDropSubControlFrame::RemoveBuckets { buckets } => {
                if buckets.is_empty() || buckets.len() > crate::wire::MAX_DROP_BUCKETS_PER_STREAM {
                    self.send_drop_subscribe_unauthorized(stream).await;
                    return Ok(false);
                }
                let unique_remove: Vec<DropBucketId> = buckets
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let allowed = {
                    let mut st = self.drop.lock().map_err(|_| {
                        crate::engine::FabricError::Transport("drop lock poisoned".into())
                    })?;
                    let caller_authorized = self.is_local_device_unlocked_and_active()
                        && Self::is_blind_caller_authorized_locked(
                            &self.node,
                            &st,
                            caller,
                            BlindAccessTokenScope::SubscribeOnly,
                        );
                    if caller_authorized
                        && let Some(custodian) = st.custodian.as_mut()
                        && custodian.mode != BlindDropCustodianMode::Off
                    {
                        let _ = custodian.remove_subscriber_buckets(sub_id, &unique_remove);
                        true
                    } else {
                        false
                    }
                };
                if !allowed {
                    self.send_drop_subscribe_unauthorized(stream).await;
                    return Ok(false);
                }
                for bucket in unique_remove {
                    subscribed_buckets.remove(&bucket);
                    sent_high.remove(&bucket);
                }
                Ok(!subscribed_buckets.is_empty())
            }
        }
    }

    /// Space-agnostic long-lived push stream handler for `ConnectionPreambleV1::BlindDrop(Subscribe)`:
    /// - Sends 32B fresh challenge nonce.
    /// - Authenticates every requested mailbox purely via self-certifying `read_sig` over
    ///   `(custodian, nonce, mailbox_id, write_vk, read_vk, delivery_mode, start_at_tail)`.
    /// - Serves BOTH `Active` and `Draining` modes (stops immediately on `Off` or node lock).
    /// - Zero Space lookups, zero polling, RAII subscriber cleanup.
    pub(crate) async fn handle_blind_drop_subscribe_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), crate::engine::FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.is_local_device_unlocked_and_active()
            || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
        {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }

        let mut challenge_nonce = [0u8; 32];
        self.node.env().fill_random(&mut challenge_nonce);
        let challenge = BlindDropSubChallenge {
            nonce: challenge_nonce,
        };
        if self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(challenge.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
            .is_err()
        {
            stream.close().await;
            return Ok(());
        }

        let Some(req_bytes) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        let Ok(req) = BlindDropSubReq::from_canonical_bytes(&req_bytes) else {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        };

        // Authenticate every mailbox read capability against `(custodian, challenge_nonce)` (reject duplicates).
        let local_ep = self.endpoint_id();
        let mut bucket_modes = BTreeMap::new();
        for sub in &req.subscriptions {
            if bucket_modes
                .insert(sub.mailbox_id, sub.delivery_mode)
                .is_some()
                || !sub.verify(local_ep, challenge_nonce)
            {
                self.reject_drop_subscribe_stream(stream.as_ref()).await;
                return Ok(());
            }
        }
        if bucket_modes.is_empty() {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }

        let op_digest = blind_op_digest_subscribe(&req.subscriptions);
        let Ok(caller) = self.verify_blind_admission_for_scope(
            &req.credential,
            peer_endpoint,
            remote_ip,
            challenge_nonce,
            op_digest,
            BlindAccessTokenScope::SubscribeOnly,
        ) else {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        };

        let mut shutdown_rx = self.session_shutdown_tx.subscribe();
        let start_shutdown_gen = *shutdown_rx.borrow();
        let mut mode_rx = self.blind_drop_mode_tx.subscribe();
        let mut access_rev_rx = self.blind_access_rev_tx.subscribe();

        // Sweep expired items first so watermarks reflect live retained ranges accurately.
        let _ = self.sweep_expired_drop_items().await?;

        if !self.is_local_device_unlocked_and_active()
            || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
            || !self.is_blind_caller_still_authorized_for_scope(
                caller,
                BlindAccessTokenScope::SubscribeOnly,
            )
        {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }

        let custodian_boot_epoch = self.current_boot_epoch()?;
        let (tx, mut rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);

        let maybe_subscribed = {
            let mut st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let caller_authorized = self.is_local_device_unlocked_and_active()
                && Self::is_blind_caller_authorized_locked(
                    &self.node,
                    &st,
                    caller,
                    BlindAccessTokenScope::SubscribeOnly,
                );
            if caller_authorized && let Some(custodian) = st.custodian.as_mut() {
                if custodian.mode == BlindDropCustodianMode::Off {
                    None
                } else {
                    let sub_id = custodian.register_subscriber(&bucket_modes, tx);
                    let mut watermarks = Vec::with_capacity(req.subscriptions.len());
                    let mut backlog = Vec::new();
                    let mut tail_anchors = Vec::new();
                    for sub in &req.subscriptions {
                        let (wm, items, tail_anchor) = plan_bucket_subscription_backlog(
                            custodian,
                            sub.mailbox_id,
                            sub.cursor,
                            sub.delivery_mode,
                            sub.start_at_tail,
                            custodian_boot_epoch,
                        );
                        watermarks.push(wm);
                        backlog.extend(items);
                        if let Some(tail_seq) = tail_anchor {
                            tail_anchors.push((sub.mailbox_id, tail_seq));
                        }
                    }
                    Some((sub_id, watermarks, backlog, tail_anchors))
                }
            } else {
                None
            }
        };
        let Some((sub_id, watermarks, backlog_items, tail_anchors)) = maybe_subscribed else {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        };
        let _sub_guard = SubscriberGuard {
            fabric: self,
            sub_id,
        };

        let hello = DropStreamFrame::Hello {
            custodian_boot_epoch,
            watermarks,
        };
        let hello_bytes = Bytes::from(hello.to_canonical_bytes());
        if self
            .send_frame_timed(stream.as_ref(), hello_bytes)
            .await
            .is_err()
        {
            stream.close().await;
            return Ok(());
        }

        let mut subscribed_buckets: BTreeMap<DropBucketId, DropSubDeliveryMode> = bucket_modes;
        let mut sent_high: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        for (bucket, tail_seq) in tail_anchors {
            sent_high.insert(bucket, tail_seq);
        }
        for item in backlog_items {
            if !self.is_local_device_unlocked_and_active()
                || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                || !self.is_blind_caller_still_authorized_for_scope(
                    caller,
                    BlindAccessTokenScope::SubscribeOnly,
                )
            {
                stream.close().await;
                return Ok(());
            }
            if let Some(frame) = self.build_backlog_frame(&item).await? {
                let frame_bytes = Bytes::from(frame.to_canonical_bytes());
                if self
                    .send_frame_timed(stream.as_ref(), frame_bytes)
                    .await
                    .is_err()
                {
                    stream.close().await;
                    return Ok(());
                }
                let entry = sent_high.entry(item.meta.bucket).or_insert(0);
                *entry = (*entry).max(item.meta.seq.get());
            }
        }

        // Event-driven live push loop (ZERO polling!) + cancel-safe incremental Add/RemoveBuckets
        // + disconnect detection + lock/Off/access cutoff.
        let mut recv_fut = stream.recv_frame_bounded(MAX_DROP_SUB_CONTROL_FRAME_BYTES);
        loop {
            if !self.is_local_device_unlocked_and_active()
                || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                || !self.is_blind_caller_still_authorized_for_scope(
                    caller,
                    BlindAccessTokenScope::SubscribeOnly,
                )
            {
                break;
            }
            tokio::select! {
                biased;
                _ = wait_watch_change(&mut shutdown_rx, |g| g != start_shutdown_gen) => {
                    break;
                }
                _ = wait_watch_change(&mut mode_rx, |m| m == BlindDropCustodianMode::Off) => {
                    break;
                }
                changed = access_rev_rx.changed() => {
                    if changed.is_err()
                        || !self.is_blind_caller_still_authorized_for_scope(
                            caller,
                            BlindAccessTokenScope::SubscribeOnly,
                        )
                    {
                        break;
                    }
                }
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    let live_bucket_seq = match &frame {
                        DropStreamFrame::Item { bucket, seq, .. }
                        | DropStreamFrame::Notify { bucket, seq, .. } => Some((*bucket, *seq)),
                        DropStreamFrame::Hello { .. } | DropStreamFrame::Unauthorized => None,
                    };
                    let frame = if let Some((bucket, seq)) = live_bucket_seq {
                        let Some(&current_mode) = subscribed_buckets.get(&bucket) else {
                            continue;
                        };
                        if sent_high.get(&bucket).copied().unwrap_or(0) >= seq.get() {
                            continue;
                        }
                        sent_high.insert(bucket, seq.get());
                        enforce_frame_delivery_mode(frame, current_mode)
                    } else {
                        frame
                    };
                    let frame_bytes = Bytes::from(frame.to_canonical_bytes());
                    if self.send_frame_timed(stream.as_ref(), frame_bytes).await.is_err() {
                        break;
                    }
                }
                client_read = &mut recv_fut => {
                    let Ok(Some(raw)) = client_read else {
                        break;
                    };
                    let keep_open = Box::pin(self.handle_blind_sub_control_frame(
                        stream.as_ref(),
                        sub_id,
                        challenge_nonce,
                        caller,
                        custodian_boot_epoch,
                        &mut subscribed_buckets,
                        &mut sent_high,
                        &raw,
                    ))
                    .await?;
                    if !keep_open {
                        break;
                    }
                    recv_fut = stream.recv_frame_bounded(MAX_DROP_SUB_CONTROL_FRAME_BYTES);
                }
            }
        }

        drop(recv_fut);
        stream.close().await;
        Ok(())
    }

    /// Subscribes directly to this node's co-located local `CustodianState::subscribers` in-process
    /// with ZERO network dial, validating each watch's self-certifying `(write_vk, read_vk) ->
    /// mailbox_id` binding. Active while the local node is unlocked and the local custodian is
    /// `Active` or `Draining`; stops cleanly on lock, shutdown, or custodian `Off`.
    pub async fn subscribe_local_custodian_observer(
        self: &Arc<Self>,
        watches: Vec<(
            DelegatedMailboxWatch,
            DropCursorState,
            DropSubDeliveryMode,
            bool,
        )>,
    ) -> Result<LocalObserverHandle, crate::engine::FabricError> {
        let mut shutdown_rx = self.session_shutdown_tx.subscribe();
        let start_shutdown_gen = *shutdown_rx.borrow();
        let mut mode_rx = self.blind_drop_mode_tx.subscribe();

        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.is_local_device_unlocked_and_active()
            || *mode_rx.borrow() == BlindDropCustodianMode::Off
            || *self.session_shutdown_tx.borrow() != start_shutdown_gen
        {
            return Err(crate::engine::FabricError::Unauthorized);
        }
        let mut deduped: BTreeMap<
            DropBucketId,
            (
                DelegatedMailboxWatch,
                DropCursorState,
                DropSubDeliveryMode,
                bool,
            ),
        > = BTreeMap::new();
        for (watch, cursor, mode, start_at_tail) in watches {
            if !watch.verify_self_certifying() {
                return Err(crate::engine::FabricError::Unauthorized);
            }
            if !mode.is_valid() {
                return Err(KernelError::Decode(DecodeError::InvalidValue).into());
            }
            deduped.insert(watch.mailbox_id(), (watch, cursor, mode, start_at_tail));
        }

        let _ = self.sweep_expired_drop_items().await?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_shutdown_gen
            || *mode_rx.borrow() == BlindDropCustodianMode::Off
        {
            return Err(crate::engine::FabricError::Unauthorized);
        }

        let local_ep = self.endpoint_id();
        let custodian_boot_epoch = self.current_boot_epoch()?;
        let (raw_tx, mut raw_rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(32);

        let bucket_modes: BTreeMap<DropBucketId, DropSubDeliveryMode> = deduped
            .iter()
            .map(|(&bucket, (_, _, mode, _))| (bucket, *mode))
            .collect();

        let registered = {
            let mut st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            if self.is_local_device_unlocked_and_active()
                && *self.session_shutdown_tx.borrow() == start_shutdown_gen
                && let Some(custodian) = st.custodian.as_mut()
                && custodian.mode != BlindDropCustodianMode::Off
            {
                let sub_id = custodian.register_subscriber(&bucket_modes, raw_tx);
                let mut backlog = Vec::new();
                let mut tail_anchors = Vec::new();
                for (&bucket, (_, cursor, mode, start_at_tail)) in &deduped {
                    let (_wm, items, tail_anchor) = plan_bucket_subscription_backlog(
                        custodian,
                        bucket,
                        *cursor,
                        *mode,
                        *start_at_tail,
                        custodian_boot_epoch,
                    );
                    backlog.extend(items);
                    if let Some(tail_seq) = tail_anchor {
                        tail_anchors.push((bucket, tail_seq));
                    }
                }
                Some((sub_id, backlog, tail_anchors))
            } else {
                None
            }
        };
        let Some((sub_id, backlog_items, tail_anchors)) = registered else {
            return Err(crate::engine::FabricError::Unauthorized);
        };

        let alive = Arc::new(AtomicBool::new(true));
        let alive_task = Arc::clone(&alive);
        let fabric_weak = Arc::downgrade(self);

        let mut subscribed_buckets: BTreeMap<DropBucketId, DropSubDeliveryMode> = bucket_modes;
        let mut sent_high: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        for (bucket, tail_seq) in tail_anchors {
            sent_high.insert(bucket, tail_seq);
        }
        let mut pending_backlog: VecDeque<PlannedSubBacklogItem> = backlog_items.into();

        let task = AbortOnDropHandle::new(spawn(async move {
            let mut pending_event: Option<ExternalBlindDropEvent> = None;
            let mut cmd_open = true;
            loop {
                let Some(fabric) = fabric_weak.upgrade() else {
                    break;
                };
                if !fabric.is_local_device_unlocked_and_active()
                    || fabric.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                    || *shutdown_rx.borrow() != start_shutdown_gen
                {
                    break;
                }
                drop(fabric);
                let has_outbound = pending_event.is_some() || !pending_backlog.is_empty();
                tokio::select! {
                    biased;
                    _ = wait_watch_change(&mut shutdown_rx, |g| g != start_shutdown_gen) => {
                        break;
                    }
                    _ = wait_watch_change(&mut mode_rx, |m| m == BlindDropCustodianMode::Off) => {
                        break;
                    }
                    maybe_cmd = cmd_rx.recv(), if cmd_open => {
                        let Some(cmd) = maybe_cmd else {
                            cmd_open = false;
                            continue;
                        };
                        let Some(fabric) = fabric_weak.upgrade() else {
                            break;
                        };
                        match cmd {
                            LocalObserverCmd::AddOrUpdate { watches, reply } => {
                                let updated_buckets: BTreeSet<DropBucketId> = watches
                                    .iter()
                                    .map(|(watch, _, _, _)| watch.mailbox_id())
                                    .collect();
                                let planned = fabric
                                    .plan_local_observer_add_or_update(
                                        sub_id,
                                        start_shutdown_gen,
                                        custodian_boot_epoch,
                                        watches,
                                        &mut subscribed_buckets,
                                        &mut sent_high,
                                    )
                                    .await;
                                match planned {
                                    Ok(items) => {
                                        pending_backlog.retain(|item| {
                                            !updated_buckets.contains(&item.meta.bucket)
                                        });
                                        if let Some(ev) = pending_event.as_mut()
                                            && let Some(&mode) = subscribed_buckets.get(&ev.bucket)
                                        {
                                            super::client_runtime::enforce_external_event_delivery_mode(
                                                ev, mode,
                                            );
                                        }
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have dropped reply receiver"
                                        )]
                                        let _ = reply.send(Ok(()));
                                        pending_backlog.extend(items);
                                    }
                                    Err(err) => {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have dropped reply receiver"
                                        )]
                                        let _ = reply.send(Err(err));
                                    }
                                }
                            }
                            LocalObserverCmd::Remove { buckets, reply } => {
                                let removed_ok = if let Ok(mut st) = fabric.drop.lock()
                                    && let Some(custodian) = st.custodian.as_mut()
                                {
                                    let removed_set: BTreeSet<DropBucketId> =
                                        buckets.iter().copied().collect();
                                    let _ = custodian.remove_subscriber_buckets(sub_id, &buckets);
                                    for b in &removed_set {
                                        subscribed_buckets.remove(b);
                                        sent_high.remove(b);
                                    }
                                    pending_backlog
                                        .retain(|item| !removed_set.contains(&item.meta.bucket));
                                    if pending_event
                                        .as_ref()
                                        .is_some_and(|ev| !subscribed_buckets.contains_key(&ev.bucket))
                                    {
                                        pending_event = None;
                                    }
                                    Ok(())
                                } else {
                                    Err(crate::engine::FabricError::Unauthorized)
                                };
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "caller may have dropped reply receiver"
                                )]
                                let _ = reply.send(removed_ok);
                            }
                        }
                    }
                    permit_res = event_tx.reserve(), if has_outbound => {
                        let Ok(permit) = permit_res else {
                            break;
                        };
                        if let Some(ev) = pending_event.take() {
                            if subscribed_buckets.contains_key(&ev.bucket) {
                                permit.send(ev);
                            }
                            continue;
                        }
                        let Some(item) = pending_backlog.pop_front() else {
                            continue;
                        };
                        let Some(&current_mode) = subscribed_buckets.get(&item.meta.bucket) else {
                            continue;
                        };
                        if sent_high.get(&item.meta.bucket).copied().unwrap_or(0) >= item.meta.seq.get() {
                            continue;
                        }
                        let Some(fabric) = fabric_weak.upgrade() else {
                            break;
                        };
                        if !fabric.is_local_device_unlocked_and_active()
                            || fabric.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                            || *shutdown_rx.borrow() != start_shutdown_gen
                        {
                            break;
                        }
                        let effective_item = PlannedSubBacklogItem {
                            meta: item.meta,
                            mode: current_mode,
                        };
                        let Ok(Some(frame)) = fabric.build_backlog_frame(&effective_item).await else {
                            continue;
                        };
                        if !fabric.is_local_device_unlocked_and_active()
                            || fabric.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
                            || *shutdown_rx.borrow() != start_shutdown_gen
                        {
                            break;
                        }
                        if let Some(ev) =
                            drop_stream_frame_to_external_event(local_ep, custodian_boot_epoch, frame)
                        {
                            let entry = sent_high.entry(ev.bucket).or_insert(0);
                            *entry = (*entry).max(ev.seq.get());
                            permit.send(ev);
                        }
                    }
                    maybe_frame = raw_rx.recv(), if !has_outbound => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let live_bucket_seq = match &frame {
                            DropStreamFrame::Item { bucket, seq, .. }
                            | DropStreamFrame::Notify { bucket, seq, .. } => Some((*bucket, *seq)),
                            DropStreamFrame::Hello { .. } | DropStreamFrame::Unauthorized => None,
                        };
                        let Some((bucket, seq)) = live_bucket_seq else {
                            continue;
                        };
                        let Some(&current_mode) = subscribed_buckets.get(&bucket) else {
                            continue;
                        };
                        if sent_high.get(&bucket).copied().unwrap_or(0) >= seq.get() {
                            continue;
                        }
                        let effective_frame = enforce_frame_delivery_mode(frame, current_mode);
                        let Some(ev) = drop_stream_frame_to_external_event(
                            local_ep,
                            custodian_boot_epoch,
                            effective_frame,
                        ) else {
                            continue;
                        };
                        sent_high.insert(ev.bucket, ev.seq.get());
                        pending_event = Some(ev);
                    }
                }
            }
            if let Some(fabric) = fabric_weak.upgrade()
                && let Ok(mut st) = fabric.drop.lock()
                && let Some(custodian) = st.custodian.as_mut()
            {
                custodian.unregister_subscriber(sub_id);
            }
            alive_task.store(false, Ordering::Release);
        }));

        let control = LocalObserverControl {
            custodian: local_ep,
            custodian_boot_epoch,
            alive,
            cmd_tx,
            _task: task,
            _sub_guard: OwnedSubscriberGuard {
                fabric: Arc::downgrade(self),
                sub_id,
            },
        };
        Ok(LocalObserverHandle { event_rx, control })
    }

    async fn plan_local_observer_add_or_update(
        &self,
        sub_id: u64,
        start_shutdown_gen: u64,
        custodian_boot_epoch: NonZeroU64,
        watches: Vec<(
            DelegatedMailboxWatch,
            DropCursorState,
            DropSubDeliveryMode,
            bool,
        )>,
        subscribed_buckets: &mut BTreeMap<DropBucketId, DropSubDeliveryMode>,
        sent_high: &mut BTreeMap<DropBucketId, u64>,
    ) -> Result<Vec<PlannedSubBacklogItem>, crate::engine::FabricError> {
        let mut deduped = BTreeMap::new();
        for (watch, cursor, mode, start_at_tail) in watches {
            if !watch.verify_self_certifying() {
                return Err(crate::engine::FabricError::Unauthorized);
            }
            if !mode.is_valid() {
                return Err(KernelError::Decode(DecodeError::InvalidValue).into());
            }
            deduped.insert(watch.mailbox_id(), (cursor, mode, start_at_tail));
        }
        if deduped.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.sweep_expired_drop_items().await?;
        let bucket_modes: Vec<(DropBucketId, DropSubDeliveryMode)> = deduped
            .iter()
            .map(|(&bucket, &(_, mode, _))| (bucket, mode))
            .collect();
        let planned = {
            let mut st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            if self.is_local_device_unlocked_and_active()
                && *self.session_shutdown_tx.borrow() == start_shutdown_gen
                && let Some(custodian) = st.custodian.as_mut()
                && custodian.mode != BlindDropCustodianMode::Off
                && custodian.add_or_update_subscriber_buckets(sub_id, &bucket_modes)
            {
                let mut backlog = Vec::new();
                let mut tail_anchors = Vec::new();
                for (&bucket, &(cursor, mode, start_at_tail)) in &deduped {
                    let (_wm, items, tail_anchor) = plan_bucket_subscription_backlog(
                        custodian,
                        bucket,
                        cursor,
                        mode,
                        start_at_tail,
                        custodian_boot_epoch,
                    );
                    backlog.extend(items);
                    if let Some(tail_seq) = tail_anchor {
                        tail_anchors.push((bucket, tail_seq));
                    }
                }
                Some((backlog, tail_anchors))
            } else {
                None
            }
        };
        let Some((backlog_items, tail_anchors)) = planned else {
            return Err(crate::engine::FabricError::Unauthorized);
        };
        for (bucket, mode) in bucket_modes {
            subscribed_buckets.insert(bucket, mode);
        }
        for (bucket, tail_seq) in tail_anchors {
            let entry = sent_high.entry(bucket).or_insert(0);
            *entry = (*entry).max(tail_seq);
        }
        Ok(backlog_items)
    }
}

pub(super) fn drop_stream_frame_to_external_event(
    custodian: EndpointId,
    custodian_boot_epoch: NonZeroU64,
    frame: DropStreamFrame,
) -> Option<ExternalBlindDropEvent> {
    match frame {
        DropStreamFrame::Notify {
            bucket,
            seq,
            pin_id,
            byte_len,
        } => Some(ExternalBlindDropEvent {
            custodian,
            custodian_boot_epoch,
            bucket,
            seq,
            pin_id,
            byte_len,
            envelope: None,
        }),
        DropStreamFrame::Item {
            bucket,
            seq,
            envelope,
        } => {
            let canon = envelope.to_canonical_bytes();
            let pin_id = derive_drop_pin_id(bucket, &envelope.ciphertext);
            let byte_len = u32::try_from(canon.len()).unwrap_or(u32::MAX);
            Some(ExternalBlindDropEvent {
                custodian,
                custodian_boot_epoch,
                bucket,
                seq,
                pin_id,
                byte_len,
                envelope: Some(*envelope),
            })
        }
        DropStreamFrame::Hello { .. } | DropStreamFrame::Unauthorized => None,
    }
}

struct OwnedSubscriberGuard {
    fabric: Weak<crate::engine::FabricNode>,
    sub_id: u64,
}

impl Drop for OwnedSubscriberGuard {
    fn drop(&mut self) {
        if let Some(fabric) = self.fabric.upgrade()
            && let Ok(mut st) = fabric.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.unregister_subscriber(self.sub_id);
        }
    }
}

enum LocalObserverCmd {
    AddOrUpdate {
        watches: Vec<(
            DelegatedMailboxWatch,
            DropCursorState,
            DropSubDeliveryMode,
            bool,
        )>,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::engine::FabricError>>,
    },
    Remove {
        buckets: Vec<DropBucketId>,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::engine::FabricError>>,
    },
}

/// Control handle for an in-process co-located local custodian observer subscription.
/// Dropping this control handle immediately unregisters the local subscriber and stops forwarding.
pub struct LocalObserverControl {
    custodian: EndpointId,
    custodian_boot_epoch: NonZeroU64,
    alive: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<LocalObserverCmd>,
    _task: AbortOnDropHandle<()>,
    _sub_guard: OwnedSubscriberGuard,
}

impl LocalObserverControl {
    pub const fn custodian(&self) -> EndpointId {
        self.custodian
    }

    pub const fn custodian_boot_epoch(&self) -> NonZeroU64 {
        self.custodian_boot_epoch
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub async fn add_or_update_watches(
        &self,
        watches: Vec<(
            DelegatedMailboxWatch,
            DropCursorState,
            DropSubDeliveryMode,
            bool,
        )>,
    ) -> Result<(), crate::engine::FabricError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(LocalObserverCmd::AddOrUpdate {
                watches,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                crate::engine::FabricError::Transport("local observer control closed".into())
            })?;
        reply_rx.await.map_err(|_| {
            crate::engine::FabricError::Transport("local observer reply dropped".into())
        })?
    }

    pub async fn remove_buckets(
        &self,
        buckets: Vec<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        if buckets.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(LocalObserverCmd::Remove {
                buckets,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                crate::engine::FabricError::Transport("local observer control closed".into())
            })?;
        reply_rx.await.map_err(|_| {
            crate::engine::FabricError::Transport("local observer reply dropped".into())
        })?
    }
}

/// Active handle for an in-process co-located local custodian observer subscription.
pub struct LocalObserverHandle {
    event_rx: mpsc::Receiver<ExternalBlindDropEvent>,
    control: LocalObserverControl,
}

impl LocalObserverHandle {
    pub const fn custodian(&self) -> EndpointId {
        self.control.custodian()
    }

    pub const fn custodian_boot_epoch(&self) -> NonZeroU64 {
        self.control.custodian_boot_epoch()
    }

    pub fn is_alive(&self) -> bool {
        self.control.is_alive()
    }

    pub async fn recv(&mut self) -> Option<ExternalBlindDropEvent> {
        self.event_rx.recv().await
    }

    pub fn try_recv(&mut self) -> Result<ExternalBlindDropEvent, mpsc::error::TryRecvError> {
        self.event_rx.try_recv()
    }

    pub async fn add_or_update_watches(
        &self,
        watches: Vec<(
            DelegatedMailboxWatch,
            DropCursorState,
            DropSubDeliveryMode,
            bool,
        )>,
    ) -> Result<(), crate::engine::FabricError> {
        self.control.add_or_update_watches(watches).await
    }

    pub async fn remove_buckets(
        &self,
        buckets: Vec<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        self.control.remove_buckets(buckets).await
    }

    pub fn into_parts(self) -> (mpsc::Receiver<ExternalBlindDropEvent>, LocalObserverControl) {
        (self.event_rx, self.control)
    }
}
