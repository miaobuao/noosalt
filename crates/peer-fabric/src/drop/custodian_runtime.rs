use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobChunkId, DeviceRef, EndpointId, FabricKvOp, NodeError, RecordId, UserId,
    WireValue, derive_content_hash,
};
use tokio::sync::mpsc;

use super::bucket::derive_drop_pin_id;
use super::custodian::SubscriberGuard;
use super::{
    DropBucketId, DropCursorState, DropEnvelopeV1, DropPendingEntry, DropQuotaPolicy,
    DropStoredMeta, DropStreamFrame, DropSubscribeCursor, MAX_DROP_ITEMS_PER_BUCKET,
    MAX_DROP_ITEMS_TOTAL, OfflineDeliveryObligation, OfflineDeliveryState, SCAN_PAGE_LIMIT,
    SUBSCRIBER_CHANNEL_CAPACITY, decode_seq_u64, derive_user_drop_bucket, drop_item_kv_key,
    drop_seq_kv_key, encode_seq_u64, expired_item_delete_ops,
};
use crate::engine::FabricBucket;
use crate::wire::{AckScope, DropTtlMs, DurableAckV1, StorageClass};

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

        // 1. Recover custodian stored item metadata
        let mut stored_items = BTreeMap::new();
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
                stored_items.insert((meta.parent_domain, meta.bucket, meta.seq), meta);
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        // 2. Recover custodian per-(parent_domain, bucket) next_seq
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
                if k.len() != 64 {
                    return Err(crate::engine::FabricError::Node(
                        node_substrate::NodeError::Hal(node_substrate::HalError::Corrupt(format!(
                            "corrupt DropSeq key length {} during boot",
                            k.len()
                        ))),
                    ));
                }
                let parent_arr = <[u8; 32]>::try_from(&k[..32]).map_err(|_| {
                    crate::engine::FabricError::Node(node_substrate::NodeError::Hal(
                        node_substrate::HalError::Corrupt("corrupt DropSeq parent key".into()),
                    ))
                })?;
                let bucket_arr = <[u8; 32]>::try_from(&k[32..]).map_err(|_| {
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
                next_seq.insert(
                    (
                        AccessDomainId::from_bytes(parent_arr),
                        DropBucketId::from_bytes(bucket_arr),
                    ),
                    seq,
                );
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
                    OfflineDeliveryState::RecipientDelivered => {}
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
                custodian.stored_items = stored_items;
                custodian.next_seq = next_seq;
            }
            drop_st.cursors = cursors;
            drop_st.pending_deps = pending_deps;
            drop_st.offline_obligations = offline_obligations;
            drop_st.pending_gap_sync_domains = pending_gap_sync_domains;
        }
        let _ = self.drain_pending_dependencies().await?;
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
                    c.stored_items
                        .keys()
                        .filter(|(_, b, _)| *b == bucket)
                        .count()
                })
            })
            .unwrap_or(0)
    }

    pub fn custodian_stored_count_in_parent(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
    ) -> usize {
        self.drop
            .lock()
            .map(|st| {
                st.custodian.as_ref().map_or(0, |c| {
                    c.stored_items
                        .range(
                            (parent_domain, bucket, NonZeroU64::MIN)
                                ..=(parent_domain, bucket, NonZeroU64::MAX),
                        )
                        .count()
                })
            })
            .unwrap_or(0)
    }

    pub fn custodian_active_bytes(&self) -> Result<u64, crate::engine::FabricError> {
        let st = self
            .drop
            .lock()
            .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
        let Some(custodian) = st.custodian.as_ref() else {
            return Ok(0);
        };
        let (_, total_active, _) = custodian.partition_expired_and_active(&self.node)?;
        Ok(total_active)
    }

    /// Computes all `drop-user` buckets belonging to current and historical members of `parent_domain`
    /// (preventing other parent members from subscribing to a freshly-revoked member's residual bucket).
    /// Cached per `(parent_domain, dom.head())` so custodian `DropPut` does not re-hash all members per request.
    pub(super) fn parent_member_user_buckets(
        &self,
        parent_domain: AccessDomainId,
    ) -> Result<BTreeMap<DropBucketId, UserId>, crate::engine::FabricError> {
        let Some(dom) = self.node.domain_state(parent_domain)? else {
            return Ok(BTreeMap::new());
        };
        let head = dom.head();
        if let Ok(st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_ref()
            && let Some((cached_head, cached_map)) =
                custodian.member_bucket_cache.get(&parent_domain)
            && *cached_head == head
        {
            return Ok(cached_map.clone());
        }
        let mut map = BTreeMap::new();
        for user in dom.all_historical_members() {
            map.insert(derive_user_drop_bucket(parent_domain, user), user);
        }
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian
                .member_bucket_cache
                .insert(parent_domain, (head, map.clone()));
        }
        Ok(map)
    }

    fn is_parent_member_user_bucket(
        &self,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
    ) -> Result<bool, crate::engine::FabricError> {
        let Some(dom) = self.node.domain_state(parent_domain)? else {
            return Ok(false);
        };
        let head = dom.head();
        if let Ok(st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_ref()
            && let Some((cached_head, cached_map)) =
                custodian.member_bucket_cache.get(&parent_domain)
            && *cached_head == head
        {
            return Ok(cached_map.contains_key(&bucket));
        }
        let map = self.parent_member_user_buckets(parent_domain)?;
        Ok(map.contains_key(&bucket))
    }

    /// Sweeps ONLY expired custodian Drop metadata AND atomically releases their expired L2
    /// `RetentionPin`s (NEVER evicts active pins; prevents pin leaks and reboot resurrection).
    pub async fn sweep_expired_drop_items(&self) -> Result<usize, crate::engine::FabricError> {
        let _drop_gate = self.drop_write_gate.lock().await;
        self.sweep_expired_drop_items_locked().await
    }

    pub(super) async fn sweep_expired_drop_items_locked(
        &self,
    ) -> Result<usize, crate::engine::FabricError> {
        let expired = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(0);
            };
            let (exp, _, _) = custodian.partition_expired_and_active(&self.node)?;
            exp
        };
        if expired.is_empty() {
            return Ok(0);
        }
        let del_ops = expired_item_delete_ops(&expired);
        let pin_ids: Vec<RecordId> = expired.iter().map(|&(_, pid)| pid).collect();
        // Persist-Before-Commit: delete expired L2 RetentionPins + FabricKv metadata atomically FIRST!
        let _ = self
            .node
            .release_expired_retention_pins(&pin_ids, del_ops)
            .await?;
        let count = expired.len();
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            for (key, _) in expired {
                custodian.stored_items.remove(&key);
            }
        }
        Ok(count)
    }

    /// Custodian handler for `PeerLinkReq::DropPut`: enforces `VerifiedBlindScope`, bucket-type
    /// binding, commitment-first quota, duplicate/renewal deduplication, and L2
    /// `put_pinned_opaque_chunk` BEFORE signing `DurableAckV1`.
    pub(crate) async fn handle_drop_put_request(
        &self,
        peer: DeviceRef,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<crate::wire::PeerLinkResp, crate::engine::FabricError> {
        // Ephemeral nodes MUST NEVER act as Drop custodians.
        if self.caps.storage_class == StorageClass::Ephemeral {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        }
        // VerifiedBlindScope: authenticate uploader device liveness & membership in `parent_domain` ONLY.
        // Custodian holds ZERO child domain decrypt keys (`OuterAuthenticated`).
        if !self.node.is_device_active(peer)?
            || self
                .node
                .effective_role(parent_domain, peer.user)?
                .is_none()
        {
            return Ok(crate::wire::PeerLinkResp::Unauthorized);
        }
        if !envelope.verify_blind_outer_auth(peer, parent_domain) {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        }

        // Strict bucket-to-envelope type binding & inner author validation (prevents cross-bucket
        // injection and bogus unknown-author spam into `drop-user` buckets).
        match &envelope {
            DropEnvelopeV1::UserPayload(env) => {
                if bucket != derive_user_drop_bucket(parent_domain, env.recipient)
                    || self
                        .node
                        .effective_role(parent_domain, env.recipient)?
                        .is_none()
                {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
            }
            DropEnvelopeV1::DomainRecord(_) | DropEnvelopeV1::DomainControl(_) => {
                // Forbid injecting domain envelopes into ANY member's `drop-user` bucket!
                if self.is_parent_member_user_bucket(parent_domain, bucket)? {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
                let inner_author = envelope.inner_author();
                if !self.node.is_device_active(inner_author)?
                    || self
                        .node
                        .effective_role(parent_domain, inner_author.user)?
                        .is_none()
                {
                    return Ok(crate::wire::PeerLinkResp::DropRejected);
                }
            }
        }

        let envelope_bytes = Bytes::from(envelope.to_canonical_bytes());
        let byte_len = envelope_bytes.len() as u64;
        let envelope_digest = derive_content_hash(&envelope_bytes);
        let pin_id = derive_drop_pin_id(parent_domain, bucket, &envelope_bytes);

        let _drop_gate = self.drop_write_gate.lock().await;

        // Sweep ONLY expired Drop items (and release their expired L2 RetentionPins) FIRST!
        let _ = self.sweep_expired_drop_items_locked().await?;

        let (quota, existing_active, total_active, uploader_active, seq, total_count, bucket_count) = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            };
            if envelope_bytes.len() > custodian.quota.max_envelope_bytes() {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            }
            let existing = custodian.find_active_pin_in_bucket(parent_domain, bucket, pin_id);
            let (_, total_act, per_up) = custodian.partition_expired_and_active(&self.node)?;
            let up_act = per_up.get(&(parent_domain, peer)).copied().unwrap_or(0);
            let next = custodian
                .next_seq
                .get(&(parent_domain, bucket))
                .copied()
                .unwrap_or(NonZeroU64::MIN);
            let total_items = custodian.stored_items.len();
            let bucket_items = custodian
                .stored_items
                .range(
                    (parent_domain, bucket, NonZeroU64::MIN)
                        ..=(parent_domain, bucket, NonZeroU64::MAX),
                )
                .count();
            (
                custodian.quota,
                existing,
                total_act,
                up_act,
                next,
                total_items,
                bucket_items,
            )
        };

        // Idempotent duplicate / renewal path: monotonically extend existing L2 RetentionPin
        // (NEVER truncates active TTL, zero extra quota charge, zero duplicate row or fan-out!).
        if let Some(existing) = existing_active {
            let receipt = match self
                .node
                .put_pinned_opaque_chunk(envelope_bytes, pin_id, ttl_ms.as_non_zero(), Vec::new())
                .await
            {
                Ok((_, r)) => r,
                Err(NodeError::QuotaExceeded) => {
                    return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
                }
                Err(err) => return Err(err.into()),
            };
            let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
                return Ok(crate::wire::PeerLinkResp::DropRejected);
            };
            let dev = self.node.local_device()?;
            let custodian_boot_epoch = self.current_boot_epoch()?;
            let ack = DurableAckV1::sign(
                &dev,
                AckScope::DropBucket(bucket),
                envelope_digest,
                receipt_ttl,
            );
            return Ok(crate::wire::PeerLinkResp::DropPutOk {
                ack: Box::new(ack),
                seq: existing.seq,
                custodian_boot_epoch,
            });
        }

        // Enforce hard item-count bounds alongside commitment-first byte quotas to prevent
        // tiny-envelope key flooding.
        if total_count >= MAX_DROP_ITEMS_TOTAL || bucket_count >= MAX_DROP_ITEMS_PER_BUCKET {
            return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
        }

        // Commitment-first elastic quota enforcement (1/4 headroom above 4 GiB disk floor).
        let available_disk = self.node.available_storage_bytes().await;
        let (eff_total_limit, eff_uploader_limit) = quota.effective_limits(available_disk);
        if total_active
            .checked_add(byte_len)
            .is_none_or(|sum| sum > eff_total_limit)
            || uploader_active
                .checked_add(byte_len)
                .is_none_or(|sum| sum > eff_uploader_limit)
        {
            return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
        }

        let chunk_id = BlobChunkId::from_bytes(*envelope_digest.as_bytes());
        let meta = DropStoredMeta {
            bucket,
            seq,
            pin_id,
            chunk_id,
            parent_domain,
            uploader: peer,
            byte_len,
        };
        let next_seq_val = seq.saturating_add(1);
        let fabric_ops = vec![
            FabricKvOp::Put {
                bucket: FabricBucket::DropItems as u8,
                key: drop_item_kv_key(parent_domain, bucket, seq),
                value: Bytes::from(meta.to_canonical_bytes()),
            },
            FabricKvOp::Put {
                bucket: FabricBucket::DropSeq as u8,
                key: drop_seq_kv_key(parent_domain, bucket),
                value: encode_seq_u64(next_seq_val),
            },
        ];

        // Persist opaque blind chunk + L2 RetentionPin + FabricKv metadata atomically FIRST!
        let receipt = match self
            .node
            .put_pinned_opaque_chunk(envelope_bytes, pin_id, ttl_ms.as_non_zero(), fabric_ops)
            .await
        {
            Ok((_, r)) => r,
            Err(NodeError::QuotaExceeded) => {
                return Ok(crate::wire::PeerLinkResp::DropQuotaExceeded);
            }
            Err(err) => return Err(err.into()),
        };
        let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
            return Ok(crate::wire::PeerLinkResp::DropRejected);
        };

        // ONLY AFTER durable L2 RetentionPinReceipt: update in-memory index, notify live subscribers, sign DurableAckV1!
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian
                .stored_items
                .insert((parent_domain, bucket, seq), meta);
            custodian
                .next_seq
                .insert((parent_domain, bucket), next_seq_val);
            custodian.push_to_subscribers(
                parent_domain,
                bucket,
                DropStreamFrame::Item {
                    bucket,
                    seq,
                    envelope: Box::new(envelope),
                },
            );
        }

        let dev = self.node.local_device()?;
        let custodian_boot_epoch = self.current_boot_epoch()?;
        let ack = DurableAckV1::sign(
            &dev,
            AckScope::DropBucket(bucket),
            envelope_digest,
            receipt_ttl,
        );
        Ok(crate::wire::PeerLinkResp::DropPutOk {
            ack: Box::new(ack),
            seq,
            custodian_boot_epoch,
        })
    }

    async fn reject_drop_subscribe_stream(&self, stream: &dyn node_substrate::ByteStream) {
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
        stream.close().await;
    }

    /// Custodian handler for long-lived multiplexed `StreamOpenHeaderV1::DropSubscribe` push stream
    /// (1 stream per custodian covering 1..=64 parent domains, zero polling, private `drop-user`
    /// bucket isolation, RAII subscriber cleanup, client-disconnect detection, and immediate
    /// real-time revocation cutoff via `StreamCancellationRegistry`).
    pub(crate) async fn handle_drop_subscribe_stream(
        &self,
        peer: DeviceRef,
        stream: Box<dyn node_substrate::ByteStream>,
        domains: Vec<crate::wire::DropDomainSubscription>,
    ) -> Result<(), crate::engine::FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || domains.is_empty()
            || !self.is_local_device_unlocked_and_active()
            || !self.node.is_device_active(peer)?
        {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }

        // Validate every requested parent_domain, reject empty/cross-domain duplicate buckets,
        // and enforce per-user privacy on `drop-user` buckets.
        let mut dedup_subs: Vec<(AccessDomainId, DropSubscribeCursor)> = Vec::new();
        let mut unique_pairs: BTreeSet<(AccessDomainId, DropBucketId)> = BTreeSet::new();
        let mut seen_bucket_domain: BTreeMap<DropBucketId, AccessDomainId> = BTreeMap::new();
        let mut domain_set: BTreeSet<AccessDomainId> = BTreeSet::new();
        for dom_sub in domains {
            let parent_domain = dom_sub.parent_domain;
            if self
                .node
                .effective_role(parent_domain, peer.user)?
                .is_none()
            {
                self.reject_drop_subscribe_stream(stream.as_ref()).await;
                return Ok(());
            }
            domain_set.insert(parent_domain);
            let user_buckets = self.parent_member_user_buckets(parent_domain)?;
            for sub in dom_sub.subscriptions {
                if let Some(&prev_domain) = seen_bucket_domain.get(&sub.bucket)
                    && prev_domain != parent_domain
                {
                    self.reject_drop_subscribe_stream(stream.as_ref()).await;
                    return Ok(());
                }
                seen_bucket_domain.insert(sub.bucket, parent_domain);
                if let Some(&owner_user) = user_buckets.get(&sub.bucket)
                    && owner_user != peer.user
                {
                    self.reject_drop_subscribe_stream(stream.as_ref()).await;
                    return Ok(());
                }
                if unique_pairs.insert((parent_domain, sub.bucket)) {
                    dedup_subs.push((parent_domain, sub));
                }
            }
        }
        if dedup_subs.is_empty() {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }
        let subscribed_domains: Vec<AccessDomainId> = domain_set.into_iter().collect();

        // Register live cancellation BEFORE awaiting expiry sweep / backlog reads to close the TOCTOU window!
        let (mut cancel_rx, _cancel_guard) =
            self.register_multi_domain_stream_cancel(peer, subscribed_domains.clone());

        // Sweep expired items first so watermarks reflect live retained ranges accurately.
        let _ = self.sweep_expired_drop_items().await?;

        // Re-verify peer + local authorization after registering cancel_rx and sweeping.
        let still_authorized =
            |domains: &[AccessDomainId]| -> Result<bool, crate::engine::FabricError> {
                if !self.is_local_device_unlocked_and_active()
                    || !self.node.is_device_active(peer)?
                {
                    return Ok(false);
                }
                for &pd in domains {
                    if self.node.effective_role(pd, peer.user)?.is_none() {
                        return Ok(false);
                    }
                }
                Ok(true)
            };
        if *cancel_rx.borrow() || !still_authorized(&subscribed_domains)? {
            self.reject_drop_subscribe_stream(stream.as_ref()).await;
            return Ok(());
        }

        let custodian_boot_epoch = self.current_boot_epoch()?;
        let (tx, mut rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);

        // Register subscriber BEFORE snapshotting backlog to avoid missing concurrent puts.
        let maybe_subscribed = {
            let mut st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            if let Some(custodian) = st.custodian.as_mut() {
                let sub_id = custodian.register_subscriber(&unique_pairs, tx);
                let mut watermarks = Vec::with_capacity(dedup_subs.len());
                let mut backlog = Vec::new();
                for (parent_domain, sub) in &dedup_subs {
                    let start_after = match sub.cursor {
                        DropCursorState::Fresh => 0,
                        DropCursorState::Anchored {
                            custodian_boot_epoch: known_epoch,
                            ..
                        } if known_epoch != custodian_boot_epoch => 0,
                        DropCursorState::Anchored { last_seq, .. } => last_seq,
                    };
                    watermarks.push(custodian.bucket_watermark_for_cursor(
                        *parent_domain,
                        sub.bucket,
                        start_after,
                    ));
                    if let Some(start_seq) = NonZeroU64::new(start_after.saturating_add(1)) {
                        for (&(p, b, _seq), meta) in custodian.stored_items.range(
                            (*parent_domain, sub.bucket, start_seq)
                                ..=(*parent_domain, sub.bucket, NonZeroU64::MAX),
                        ) {
                            if p != *parent_domain || b != sub.bucket {
                                break;
                            }
                            if meta.parent_domain == *parent_domain {
                                backlog.push(meta.clone());
                            }
                        }
                    }
                }
                Some((sub_id, watermarks, backlog))
            } else {
                None
            }
        };
        let Some((sub_id, watermarks, backlog_metas)) = maybe_subscribed else {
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
        let hello_sent = tokio::select! {
            biased;
            _ = cancel_rx.changed() => false,
            res = self.send_frame_timed(stream.as_ref(), hello_bytes) => res.is_ok(),
        };
        if !hello_sent {
            stream.close().await;
            return Ok(());
        }

        let mut sent_high: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        for meta in backlog_metas {
            if *cancel_rx.borrow() || !still_authorized(&subscribed_domains)? {
                stream.close().await;
                return Ok(());
            }
            if let Some(raw) = self.node.get_raw_blob_chunk(meta.chunk_id).await?
                && let Ok(envelope) = DropEnvelopeV1::from_canonical_bytes(&raw)
            {
                let frame = DropStreamFrame::Item {
                    bucket: meta.bucket,
                    seq: meta.seq,
                    envelope: Box::new(envelope),
                };
                let frame_bytes = Bytes::from(frame.to_canonical_bytes());
                let sent = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => false,
                    res = self.send_frame_timed(stream.as_ref(), frame_bytes) => res.is_ok(),
                };
                if !sent {
                    stream.close().await;
                    return Ok(());
                }
                sent_high.insert(meta.bucket, meta.seq.get());
            }
        }

        // Event-driven live push loop (ZERO polling!) + disconnect detection + immediate revocation cutoff!
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    break;
                }
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    // Live authorization cutoff: stop pushing immediately if member revoked, device retired, or node locked!
                    if !still_authorized(&subscribed_domains)? {
                        break;
                    }
                    if let DropStreamFrame::Item { bucket, seq, .. } = &frame {
                        if sent_high.get(bucket).copied().unwrap_or(0) >= seq.get() {
                            continue;
                        }
                        sent_high.insert(*bucket, seq.get());
                    }
                    let frame_bytes = Bytes::from(frame.to_canonical_bytes());
                    let sent = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => false,
                        res = self.send_frame_timed(stream.as_ref(), frame_bytes) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
                client_read = stream.recv_frame() => {
                    // Server-push stream: any client EOF, error, or unsolicited frame closes immediately.
                    match client_read {
                        Ok(None) | Ok(Some(_)) | Err(_) => break,
                    }
                }
            }
        }

        stream.close().await;
        Ok(())
    }
}
