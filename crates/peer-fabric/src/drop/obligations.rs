use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, ContentHash, DecodeError, EndpointId, FabricKvOp, KernelError, ObjectId,
    RecordId, UserId, WireValue,
};

use super::{
    BlindMailboxKeys, CustodianCoverage, DHT_DEFAULT_REPLICATION_K, DropBucketId, DropEnvelopeV1,
    DropPutDecision, OfflineDeliveryObligation, OfflineDeliveryState,
};
use crate::engine::FabricBucket;
use crate::wire::{
    AckScope, DropTtlMs, ObjectScope, StorageClass, VerifiedDurableAck, VerifiedFabricPeerLink,
};

impl crate::engine::FabricNode {
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit domain, parent, blind bucket, optional object, recipients, and custodian quorum K"
    )]
    pub async fn register_offline_obligation(
        &self,
        obligation_id: RecordId,
        domain: AccessDomainId,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        object: Option<ObjectId>,
        expected_recipients: BTreeSet<UserId>,
        required_custodians: NonZeroU8,
    ) -> Result<OfflineDeliveryObligation, crate::engine::FabricError> {
        if expected_recipients.is_empty() {
            return Err(KernelError::Decode(DecodeError::InvalidValue).into());
        }
        let obl = OfflineDeliveryObligation {
            obligation_id,
            domain,
            parent_domain,
            bucket,
            object,
            expected_recipients,
            delivered_recipients: BTreeSet::new(),
            required_custodians,
            state: OfflineDeliveryState::Pending {
                partial_coverages: BTreeMap::new(),
            },
        };
        self.node
            .fabric_kv()
            .commit(vec![FabricKvOp::Put {
                bucket: FabricBucket::OfflineObl as u8,
                key: obligation_id.as_bytes().to_vec(),
                value: Bytes::from(obl.to_canonical_bytes()),
            }])
            .await?;
        if let Ok(mut st) = self.drop.lock() {
            st.offline_obligations.insert(obligation_id, obl.clone());
        }
        Ok(obl)
    }

    pub fn offline_obligation(&self, obligation_id: RecordId) -> Option<OfflineDeliveryObligation> {
        self.drop.lock().ok().and_then(|st| {
            st.offline_obligations
                .get(&obligation_id)
                .or_else(|| st.delivered_offline_obligations.get(&obligation_id))
                .cloned()
        })
    }

    /// Delivers `envelope` via `Drop(Put)` to `custodians` (excluding `self`; if empty, discovers
    /// XOR-closest active custodians via the Blind Kademlia DHT), merging verified `DurableAckV1`s
    /// with any existing active partial coverages and transitioning `Pending | DeliveryWindowExpired
    /// -> CustodianCovered` ONLY when `>= required_custodians` unique active custodians cover the
    /// obligation (with atomic re-read merge preventing lost updates against concurrent
    /// `RecipientDelivered`).
    pub async fn fulfill_offline_obligation_via_drop(
        &self,
        obligation_id: RecordId,
        keys: &BlindMailboxKeys,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
        custodians: &[EndpointId],
    ) -> Result<OfflineDeliveryState, crate::engine::FabricError> {
        let initial = self.offline_obligation(obligation_id).ok_or_else(|| {
            crate::engine::FabricError::Transport("unknown offline obligation".into())
        })?;
        if keys.mailbox_id != initial.bucket {
            return Err(crate::engine::FabricError::Unauthorized);
        }
        if matches!(initial.state, OfflineDeliveryState::RecipientDelivered) {
            return Ok(initial.state);
        }

        let k = usize::from(initial.required_custodians.get());
        let self_ep = self.endpoint_id();
        let selected: Vec<EndpointId> = if custodians.is_empty() {
            self.discover_blind_drop_custodians_async(
                initial.bucket,
                k.max(DHT_DEFAULT_REPLICATION_K),
            )
            .await
        } else {
            let mut dedup = Vec::with_capacity(custodians.len());
            for &ep in custodians {
                if ep != self_ep && !dedup.contains(&ep) {
                    dedup.push(ep);
                }
            }
            dedup
        };
        let boot_epoch = self.current_boot_epoch()?;
        let mut newly_acquired: BTreeMap<EndpointId, CustodianCoverage> = BTreeMap::new();
        for custodian_ep in selected {
            if let Ok(DropPutDecision::Accepted { ack, .. }) = self
                .drop_put(custodian_ep, keys, envelope.clone(), ttl_ms)
                .await
            {
                let mono_now = self.node.env().monotonic_ms();
                // Clamp sender-side trusted TTL to requested bound & MAX_DROP_TTL_MS!
                let effective_ttl = ack.ttl_ms().min(ttl_ms.as_non_zero());
                newly_acquired.insert(
                    custodian_ep,
                    CustodianCoverage {
                        custodian: custodian_ep,
                        remaining_ttl_ms: effective_ttl,
                        ack: *ack,
                        anchor_boot_epoch: boot_epoch,
                        anchor_mono_ms: mono_now,
                    },
                );
                if newly_acquired.len() >= k {
                    break;
                }
            }
        }

        // Re-read LIVE obligation AFTER network awaits to prevent clobbering concurrent RecipientDelivered!
        let mut latest = self.offline_obligation(obligation_id).ok_or_else(|| {
            crate::engine::FabricError::Transport("unknown offline obligation".into())
        })?;
        if matches!(latest.state, OfflineDeliveryState::RecipientDelivered) {
            return Ok(latest.state);
        }
        let now_mono = self.node.env().monotonic_ms();
        let mut merged = latest.active_coverages_reanchored(boot_epoch, now_mono);
        merged.extend(newly_acquired);
        let next_state = if merged.len() >= k {
            OfflineDeliveryState::CustodianCovered { coverages: merged }
        } else {
            match latest.state {
                OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                    OfflineDeliveryState::DeliveryWindowExpired {
                        partial_coverages: merged,
                    }
                }
                OfflineDeliveryState::Pending { .. }
                | OfflineDeliveryState::CustodianCovered { .. } => OfflineDeliveryState::Pending {
                    partial_coverages: merged,
                },
                OfflineDeliveryState::RecipientDelivered => {
                    OfflineDeliveryState::RecipientDelivered
                }
            }
        };
        latest.state = next_state.clone();
        self.persist_offline_obligation(latest).await?;
        Ok(next_state)
    }

    /// Evaluates Fail-Closed Monotonic TTL on all non-delivered offline obligations:
    /// if fewer than `required_custodians` remain active before `RecipientDelivered`,
    /// transitions explicitly to `DeliveryWindowExpired` (retaining any still-active partial
    /// coverages, dropping expired ones; Persist-Before-Commit; NEVER silently clears!).
    pub async fn refresh_offline_obligations(
        &self,
    ) -> Result<Vec<(RecordId, OfflineDeliveryState)>, crate::engine::FabricError> {
        let boot_epoch = self.current_boot_epoch()?;
        let now_mono = self.node.env().monotonic_ms();
        let mut staged_updates = Vec::new();
        let mut changed = Vec::new();
        let mut ops = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for obl in st.offline_obligations.values() {
                if matches!(obl.state, OfflineDeliveryState::RecipientDelivered) {
                    continue;
                }
                let mut updated = obl.clone();
                let surviving = updated.active_coverages_reanchored(boot_epoch, now_mono);
                let next_state = match &obl.state {
                    OfflineDeliveryState::CustodianCovered { .. } => {
                        if surviving.len() < usize::from(updated.required_custodians.get()) {
                            let expired_state = OfflineDeliveryState::DeliveryWindowExpired {
                                partial_coverages: surviving,
                            };
                            changed.push((updated.obligation_id, expired_state.clone()));
                            expired_state
                        } else {
                            OfflineDeliveryState::CustodianCovered {
                                coverages: surviving,
                            }
                        }
                    }
                    OfflineDeliveryState::Pending { .. } => OfflineDeliveryState::Pending {
                        partial_coverages: surviving,
                    },
                    OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                        OfflineDeliveryState::DeliveryWindowExpired {
                            partial_coverages: surviving,
                        }
                    }
                    OfflineDeliveryState::RecipientDelivered => continue,
                };
                if next_state != updated.state {
                    updated.state = next_state;
                    ops.push(FabricKvOp::Put {
                        bucket: FabricBucket::OfflineObl as u8,
                        key: updated.obligation_id.as_bytes().to_vec(),
                        value: Bytes::from(updated.to_canonical_bytes()),
                    });
                    staged_updates.push(updated);
                }
            }
        }

        // Persist-Before-Commit: commit durable KV FIRST, then commit in-memory state!
        if !ops.is_empty() {
            self.node.fabric_kv().commit(ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for obl in staged_updates {
                    st.offline_obligations.insert(obl.obligation_id, obl);
                }
            }
        }
        for (id, state) in &changed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                    obligation_id: *id,
                    state: state.clone(),
                });
        }
        Ok(changed)
    }

    /// Honest `Sync` feedback hook:
    /// - Requires `converged_in_shared`, `obl.object_in_scope(shared_objects)`, AND a verified
    ///   `DurableAckV1` signed by `verified.peer()` covering `shared_scope_root`!
    /// - If `verified.peer().user` is an `expected_recipient` of an obligation in `domain`,
    ///   marks that recipient delivered (reaching `RecipientDelivered` once all expected recipients sync).
    /// - If `verified.peer().user` is NOT an expected recipient:
    ///   * `StorageClass::Durable` (or `Intermittent`/`Ephemeral`) member peer **NEVER** satisfies
    ///     `OfflineDeliveryObligation`!
    ///   * Only `>= required_custodians` unique `StorageClass::AlwaysOn` peers with valid non-expired
    ///     `VerifiedDurableAck`s can transition `Pending | DeliveryWindowExpired -> CustodianCovered`
    ///     (preserving partial coverages across `k >= 2` AlwaysOn syncs!).
    #[allow(
        clippy::too_many_arguments,
        reason = "passes full verified Sync convergence proof (peer, caps, domain, shared AOI, root, ack)"
    )]
    pub(crate) async fn on_peer_sync_completed(
        &self,
        peer_endpoint: EndpointId,
        verified: VerifiedFabricPeerLink,
        domain: AccessDomainId,
        shared_objects: &ObjectScope,
        converged_in_shared: bool,
        shared_scope_root: ContentHash,
        verified_ack: Option<&VerifiedDurableAck>,
    ) -> Result<(), crate::engine::FabricError> {
        let Some(ack) = verified_ack else {
            return Ok(());
        };
        if !converged_in_shared
            || ack.ack_node() != verified.peer()
            || !matches!(ack.scope(), AckScope::Domain { domain: d, .. } if d == domain)
            || ack.frontier_root() != shared_scope_root
        {
            return Ok(());
        }

        let boot_epoch = self.current_boot_epoch()?;
        let now_mono = self.node.env().monotonic_ms();
        let clamped_ttl = DropTtlMs::clamped_non_zero(ack.ttl_ms()).as_non_zero();
        let mut staged_updates = Vec::new();
        let mut events = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for obl in st.offline_obligations.values() {
                if obl.domain != domain
                    || matches!(obl.state, OfflineDeliveryState::RecipientDelivered)
                    || !obl.object_in_scope(shared_objects)
                {
                    continue;
                }
                let mut updated = obl.clone();
                let mut dirty = false;
                if updated.expected_recipients.contains(&verified.peer().user) {
                    if updated.delivered_recipients.insert(verified.peer().user) {
                        dirty = true;
                    }
                    if updated
                        .expected_recipients
                        .is_subset(&updated.delivered_recipients)
                    {
                        updated.state = OfflineDeliveryState::RecipientDelivered;
                        events.push((updated.obligation_id, updated.state.clone()));
                        dirty = true;
                    }
                } else if verified.caps().storage_class == StorageClass::AlwaysOn {
                    // Only AlwaysOn peers may count toward CustodianCovered, respecting required_custodians
                    // and preserving partial coverages across multiple AlwaysOn peers!
                    let mut covs = updated.active_coverages_reanchored(boot_epoch, now_mono);
                    covs.insert(
                        peer_endpoint,
                        CustodianCoverage {
                            custodian: peer_endpoint,
                            remaining_ttl_ms: clamped_ttl,
                            ack: ack.clone(),
                            anchor_boot_epoch: boot_epoch,
                            anchor_mono_ms: now_mono,
                        },
                    );
                    let next_state = if covs.len() >= usize::from(updated.required_custodians.get())
                    {
                        OfflineDeliveryState::CustodianCovered { coverages: covs }
                    } else {
                        match updated.state {
                            OfflineDeliveryState::DeliveryWindowExpired { .. } => {
                                OfflineDeliveryState::DeliveryWindowExpired {
                                    partial_coverages: covs,
                                }
                            }
                            OfflineDeliveryState::Pending { .. }
                            | OfflineDeliveryState::CustodianCovered { .. } => {
                                OfflineDeliveryState::Pending {
                                    partial_coverages: covs,
                                }
                            }
                            OfflineDeliveryState::RecipientDelivered => {
                                OfflineDeliveryState::RecipientDelivered
                            }
                        }
                    };
                    if next_state != updated.state {
                        updated.state = next_state;
                        events.push((updated.obligation_id, updated.state.clone()));
                        dirty = true;
                    }
                }
                // Note: StorageClass::Durable / Intermittent / Ephemeral non-recipient peer
                // intentionally leaves OfflineDeliveryObligation untouched!
                if dirty {
                    staged_updates.push(updated);
                }
            }
        }

        // Persist-Before-Commit: commit durable KV FIRST!
        // Terminal `RecipientDelivered` obligations are deleted from `FabricBucket::OfflineObl`
        // so durable storage stays bounded strictly to active pending deliveries.
        if !staged_updates.is_empty() {
            let ops: Vec<FabricKvOp> = staged_updates
                .iter()
                .map(|obl| {
                    if matches!(obl.state, OfflineDeliveryState::RecipientDelivered) {
                        FabricKvOp::Delete {
                            bucket: FabricBucket::OfflineObl as u8,
                            key: obl.obligation_id.as_bytes().to_vec(),
                        }
                    } else {
                        FabricKvOp::Put {
                            bucket: FabricBucket::OfflineObl as u8,
                            key: obl.obligation_id.as_bytes().to_vec(),
                            value: Bytes::from(obl.to_canonical_bytes()),
                        }
                    }
                })
                .collect();
            self.node.fabric_kv().commit(ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for obl in staged_updates {
                    if matches!(obl.state, OfflineDeliveryState::RecipientDelivered) {
                        st.record_delivered_offline(obl);
                    } else {
                        st.offline_obligations.insert(obl.obligation_id, obl);
                    }
                }
            }
        }
        for (id, state) in events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                    obligation_id: id,
                    state,
                });
        }
        Ok(())
    }

    /// Explicitly marks an expected recipient as having received `obligation_id` (Persist-Before-Commit).
    pub async fn mark_offline_recipient_delivered(
        &self,
        obligation_id: RecordId,
        recipient: UserId,
    ) -> Result<Option<OfflineDeliveryState>, crate::engine::FabricError> {
        let mut updated = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let Some(obl) = st.offline_obligations.get(&obligation_id) else {
                return Ok(None);
            };
            obl.clone()
        };
        if updated.expected_recipients.contains(&recipient) {
            updated.delivered_recipients.insert(recipient);
            if updated
                .expected_recipients
                .is_subset(&updated.delivered_recipients)
            {
                updated.state = OfflineDeliveryState::RecipientDelivered;
            }
        }
        let state = updated.state.clone();
        self.persist_offline_obligation(updated).await?;
        Ok(Some(state))
    }

    async fn persist_offline_obligation(
        &self,
        obl: OfflineDeliveryObligation,
    ) -> Result<(), crate::engine::FabricError> {
        let id = obl.obligation_id;
        let state = obl.state.clone();
        let is_delivered = matches!(state, OfflineDeliveryState::RecipientDelivered);
        // Persist-Before-Commit: commit durable KV FIRST! Delete terminal delivered rows.
        let op = if is_delivered {
            FabricKvOp::Delete {
                bucket: FabricBucket::OfflineObl as u8,
                key: id.as_bytes().to_vec(),
            }
        } else {
            FabricKvOp::Put {
                bucket: FabricBucket::OfflineObl as u8,
                key: id.as_bytes().to_vec(),
                value: Bytes::from(obl.to_canonical_bytes()),
            }
        };
        self.node.fabric_kv().commit(vec![op]).await?;
        if let Ok(mut st) = self.drop.lock() {
            if is_delivered {
                st.record_delivered_offline(obl);
            } else {
                st.offline_obligations.insert(id, obl);
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch channel may have no subscribers"
        )]
        let _ = self
            .events_tx
            .send(crate::facade::FabricEvent::OfflineDeliveryStateChanged {
                obligation_id: id,
                state,
            });
        Ok(())
    }
}
