//! Authenticated `PeerLink` request dispatch, Negentropy/RBSR record reconciliation,
//! topological batch record admission, and `FinalizeSync` with `RetentionPin`-backed `DurableAckV1`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, DeviceRef, DomainControlId,
    DomainReconcileStore, DomainRetentionPinRequest, EndpointId, FabricKvOp, KernelError,
    NodeError, RecordId, SignedRecordV1, UserControlOp, WireValue, domain_separated_hash,
    initial_message_for_store, reconcile_step_with_store,
};

use crate::control_sync::{CachedControlSyncUsers, domain_frontier_id};
use crate::engine::{
    ConvergedSharedCache, DEFAULT_SYNC_PIN_TTL_MS, FabricBucket, FabricError, FabricNode,
    MAX_FETCH_CHUNKS_RESP_BYTES, MAX_RBSR_ROUNDS, MAX_SYNC_RECORDS_BYTES,
    MAX_SYNC_RECORDS_PER_ROUND, PURPOSE_SYNC_PIN_ID,
};
use crate::facade::FabricEvent;
use crate::wire::{
    AckCoverageKind, AckScope, DurableAckV1, FinalizeSyncResponsePayload, HandoverRootSecret,
    MAX_SYNC_CONTROL_PAGE_ITEMS, ObjectScope, PeerLinkReq, PeerLinkResp, StorageClass,
};

const MAX_CONSECUTIVE_EMPTY_FETCH_ROUNDS: usize = 16;

fn derive_sync_pin_id(peer: DeviceRef, domain: AccessDomainId) -> RecordId {
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_SYNC_PIN_ID,
        &[
            peer.user.as_bytes(),
            peer.device.as_bytes(),
            domain.as_bytes(),
        ],
    ))
}

/// Orders a batch of `SignedRecordV1`s topologically (parents before children within the batch)
/// in O((N + E) log N) time so sync intake admits causal chains in a single pass.
pub(crate) fn topo_sort_records(records: Vec<SignedRecordV1>) -> Vec<SignedRecordV1> {
    let n = records.len();
    if n <= 1 {
        return records;
    }
    let ids: Vec<RecordId> = records.iter().map(SignedRecordV1::record_id).collect();
    let mut id_to_idx: BTreeMap<RecordId, usize> = BTreeMap::new();
    for (idx, &rid) in ids.iter().enumerate() {
        id_to_idx.entry(rid).or_insert(idx);
    }
    let mut in_degree = vec![0usize; n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, rec) in records.iter().enumerate() {
        for &p in rec.context.parents.iter() {
            if let Some(&p_idx) = id_to_idx.get(&p)
                && p_idx != idx
            {
                in_degree[idx] = in_degree[idx].saturating_add(1);
                children[p_idx].push(idx);
            }
        }
    }
    let mut queue: Vec<usize> = Vec::with_capacity(n);
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            queue.push(idx);
        }
    }
    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        for &v in &children[u] {
            in_degree[v] = in_degree[v].saturating_sub(1);
            if in_degree[v] == 0 {
                queue.push(v);
            }
        }
    }
    if queue.len() < n {
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg > 0 {
                queue.push(idx);
            }
        }
    }
    let mut slots: Vec<Option<SignedRecordV1>> = records.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(n);
    for idx in queue {
        if let Some(rec) = slots[idx].take() {
            ordered.push(rec);
        }
    }
    ordered
}

impl FabricNode {
    pub(crate) async fn admit_synced_records_topo(
        &self,
        domain: AccessDomainId,
        records: Vec<SignedRecordV1>,
    ) -> Result<(u32, Vec<SignedRecordV1>), FabricError> {
        let (admitted, _newly, pending) = self
            .admit_synced_records_topo_counted(domain, records, true)
            .await?;
        Ok((admitted, pending))
    }

    pub(crate) async fn admit_synced_records_topo_counted(
        &self,
        domain: AccessDomainId,
        records: Vec<SignedRecordV1>,
        refresh_lru: bool,
    ) -> Result<(u32, u32, Vec<SignedRecordV1>), FabricError> {
        let mut pending = topo_sort_records(
            records
                .into_iter()
                .filter(|rec| rec.context.domain == domain)
                .collect(),
        );
        let candidate_ids: Vec<RecordId> = pending.iter().map(SignedRecordV1::record_id).collect();
        let already_known = if candidate_ids.is_empty() {
            BTreeSet::new()
        } else {
            self.node
                .domain_has_records_batch_async(domain, &candidate_ids)
                .await?
        };
        let mut newly_admitted_ids: BTreeSet<RecordId> = BTreeSet::new();
        let mut admitted_total = 0u32;
        let mut newly_admitted_total = 0u32;
        for _ in 0..8 {
            if pending.is_empty() {
                break;
            }
            let outcomes = self
                .node
                .admit_record_batch(pending.clone(), AdmissionOrigin::Remote, Vec::new())
                .await?;
            let mut next_pending = Vec::new();
            let mut progressed = false;
            for (rec, outcome) in pending.into_iter().zip(outcomes) {
                let obj_id = rec.context.object;
                match outcome {
                    AcceptOutcome::Admitted {
                        record_id,
                        is_genesis_idempotent_replay,
                        ..
                    } => {
                        progressed = true;
                        admitted_total = admitted_total.saturating_add(1);
                        let is_newly_admitted = !already_known.contains(&record_id)
                            && !is_genesis_idempotent_replay
                            && newly_admitted_ids.insert(record_id);
                        if is_newly_admitted {
                            newly_admitted_total = newly_admitted_total.saturating_add(1);
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                            domain,
                            object: obj_id,
                            record_id,
                        });
                    }
                    AcceptOutcome::PendingDependency { .. } => next_pending.push(rec),
                    AcceptOutcome::RoutedToLocalWork(_)
                    | AcceptOutcome::DeterministicallyRejected(_) => {}
                }
            }
            pending = next_pending;
            if !progressed {
                break;
            }
        }
        if refresh_lru && newly_admitted_total > 0 {
            let drop_mode = if self.has_blind_drop_targets() {
                crate::hot_cold::DropReconcileMode::SpawnOnChange
            } else {
                crate::hot_cold::DropReconcileMode::None
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort domain LRU refresh after admitting genuinely new synced records"
            )]
            let _ = self
                .record_domain_activity_and_reconcile(domain, drop_mode)
                .await;
        }
        Ok((admitted_total, newly_admitted_total, pending))
    }

    pub(crate) async fn process_peer_request(
        &self,
        peer: DeviceRef,
        req: PeerLinkReq,
        cached_reconcile: &mut Option<(AccessDomainId, ObjectScope, DomainReconcileStore)>,
        cached_uc_users: &mut Option<CachedControlSyncUsers>,
    ) -> Result<PeerLinkResp, FabricError> {
        if !self.node.is_device_active(peer)? {
            return Ok(PeerLinkResp::Unauthorized);
        }
        if let Some(target_domain) = req.member_gated_domain()
            && self
                .node
                .effective_role(target_domain, peer.user)?
                .is_none()
        {
            return Ok(PeerLinkResp::Unauthorized);
        }
        match req {
            PeerLinkReq::SyncControls {
                domain,
                aoi: remote_aoi,
                known_domain_head,
                known_parent_head,
                domain_control_offset,
                user_control_offset,
                push_only,
                offered_domain_controls,
                offered_user_controls,
                offered_endpoint_beacons,
            } => {
                self.handle_sync_controls_request(
                    peer,
                    domain,
                    remote_aoi,
                    known_domain_head,
                    known_parent_head,
                    domain_control_offset,
                    user_control_offset,
                    push_only,
                    offered_domain_controls,
                    offered_user_controls,
                    offered_endpoint_beacons,
                    cached_uc_users,
                )
                .await
            }
            PeerLinkReq::Reconcile {
                domain,
                aoi: remote_aoi,
                message,
            } => {
                let local_aoi = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).map(|(_, a)| a.clone()))
                    .unwrap_or(ObjectScope::All);
                let shared_s = local_aoi.intersect(&remote_aoi);

                let needs_rebuild = match cached_reconcile.as_ref() {
                    Some((d, s, _)) => *d != domain || *s != shared_s,
                    None => true,
                };
                if needs_rebuild {
                    let store = self
                        .node
                        .load_domain_reconcile_store(domain, shared_s.as_subset())
                        .await?;
                    *cached_reconcile = Some((domain, shared_s, store));
                }
                let Some((_, _, store)) = cached_reconcile.as_mut() else {
                    return Err(FabricError::Transport("reconcile index missing".into()));
                };
                store.prepare_for_incoming(&self.node, &message).await?;
                let step = reconcile_step_with_store(store, &message).map_err(KernelError::from)?;
                Ok(PeerLinkResp::Reconcile {
                    message: step.response,
                    request_ids: step.need_from_peer,
                    offer_ids: step.have_for_peer,
                })
            }
            PeerLinkReq::PushRecords { domain, records } => {
                let (admitted, _) = self.admit_synced_records_topo(domain, records).await?;
                Ok(PeerLinkResp::PushRecordsAck { admitted })
            }
            PeerLinkReq::FetchRecords {
                domain,
                aoi: remote_aoi,
                record_ids,
            } => {
                let local_aoi = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).map(|(_, a)| a.clone()))
                    .unwrap_or(ObjectScope::All);
                let shared_s = local_aoi.intersect(&remote_aoi);
                let mut records = Vec::new();
                let mut packed_bytes = 0usize;
                let mut seen = BTreeSet::new();
                let mut phases = Vec::new();
                for rid in record_ids {
                    if !seen.insert(rid) {
                        continue;
                    }
                    if let Some((rec, _, _, _)) = self.node.get_record_async(domain, rid).await? {
                        if !shared_s.contains(&rec.context.object) {
                            continue;
                        }
                        let est = rec.ciphertext.ciphertext().len().saturating_add(512);
                        if !records.is_empty()
                            && packed_bytes.saturating_add(est) > MAX_SYNC_RECORDS_BYTES
                        {
                            break;
                        }
                        packed_bytes = packed_bytes.saturating_add(est);
                        phases.push(rec.context.policy_phase);
                        records.push(rec);
                    }
                }
                let phase_secret_envelopes =
                    self.seal_authorized_phase_secrets(domain, peer, phases)?;
                Ok(PeerLinkResp::FetchRecords {
                    records,
                    phase_secret_envelopes,
                })
            }
            PeerLinkReq::FinalizeSync {
                domain,
                aoi: remote_aoi,
            } => {
                let (local_aoi_version, local_aoi) = self
                    .state
                    .lock()
                    .ok()
                    .and_then(|st| st.aoi.get(&domain).cloned())
                    .unwrap_or((0, ObjectScope::All));
                let shared_s = local_aoi.intersect(&remote_aoi);
                let (shared_scope_hash, shared_scope_root) =
                    self.compute_scoped_root(domain, &shared_s).await?;
                let (_, peer_aoi_digest) = self.compute_scoped_root(domain, &local_aoi).await?;

                let all_blobs_present = self
                    .node
                    .missing_blob_chunks_for_domain(domain, shared_s.as_subset())
                    .await?
                    .is_empty();
                let dev = self.node.local_device()?;
                let durable_ack = if self.caps.storage_class == StorageClass::Ephemeral {
                    None
                } else if all_blobs_present {
                    // Use one compact O(1) domain-scoped RetentionPin instead of chunk-enumerating
                    // pin shards so multi-million-chunk Spaces commit in constant time and
                    // `forget_domain` purges sync pins cleanly in O(1).
                    match self
                        .node
                        .pin_domain_retention(
                            DomainRetentionPinRequest {
                                pin_id: derive_sync_pin_id(peer, domain),
                                domain,
                                ttl_ms: DEFAULT_SYNC_PIN_TTL_MS,
                            },
                            Vec::new(),
                        )
                        .await
                    {
                        Ok(receipt) => NonZeroU64::new(receipt.remaining_ttl_ms).map(|ttl| {
                            DurableAckV1::sign(
                                &dev,
                                AckScope::Domain {
                                    domain,
                                    coverage: AckCoverageKind::FullClosureWithBlobs,
                                },
                                shared_scope_root,
                                ttl,
                            )
                        }),
                        Err(_) => Some(DurableAckV1::sign(
                            &dev,
                            AckScope::Domain {
                                domain,
                                coverage: AckCoverageKind::RecordsOnly,
                            },
                            shared_scope_root,
                            DEFAULT_SYNC_PIN_TTL_MS,
                        )),
                    }
                } else {
                    Some(DurableAckV1::sign(
                        &dev,
                        AckScope::Domain {
                            domain,
                            coverage: AckCoverageKind::RecordsOnly,
                        },
                        shared_scope_root,
                        DEFAULT_SYNC_PIN_TTL_MS,
                    ))
                };

                let dom_state = self.node.domain_state(domain)?;
                let remote_control_head = dom_state.as_ref().map(domain_frontier_id);
                let can_serve_key_dist = self
                    .responder_can_serve_head_key_dist(domain, dom_state.as_ref())
                    .await?;
                let phase_secret_envelopes = if !can_serve_key_dist {
                    if let Some(ref dom) = dom_state {
                        let tips: Vec<DomainControlId> = dom.tips().iter().copied().collect();
                        self.seal_authorized_phase_secrets(domain, peer, tips)?
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                Ok(PeerLinkResp::FinalizeSync(Box::new(
                    FinalizeSyncResponsePayload {
                        remote_control_head,
                        shared_scope_hash,
                        shared_scope_root,
                        shared_objects: shared_s,
                        peer_aoi_digest,
                        remote_aoi_version: local_aoi_version,
                        durable_ack,
                        phase_secret_envelopes,
                    },
                )))
            }
            PeerLinkReq::FetchChunks { domain, chunk_ids } => {
                let mut chunks = Vec::new();
                let mut seen = BTreeSet::new();
                let mut total_bytes = 0usize;
                for id in chunk_ids {
                    if !seen.insert(id) {
                        continue;
                    }
                    if self.node.domain_owns_blob_chunk_async(domain, id).await?
                        && let Some(raw) = self.node.get_raw_blob_chunk(id).await?
                    {
                        let next_bytes = total_bytes.saturating_add(raw.len()).saturating_add(64);
                        if !chunks.is_empty() && next_bytes > MAX_FETCH_CHUNKS_RESP_BYTES {
                            break;
                        }
                        total_bytes = next_bytes;
                        chunks.push((id, raw.to_vec()));
                    }
                }
                Ok(PeerLinkResp::FetchChunks { chunks })
            }
            PeerLinkReq::FetchKeyShard {
                domain,
                phase,
                user,
            } => {
                if peer.user != user {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                match self
                    .node
                    .find_key_shard_for_user(domain, phase, user)
                    .await?
                {
                    Some((shard, proof)) => Ok(PeerLinkResp::KeyShard {
                        shard: Box::new(shard),
                        proof: Box::new(proof),
                    }),
                    None => Ok(PeerLinkResp::KeyShardNotFound),
                }
            }
            PeerLinkReq::FetchPhaseSecrets { domain, phases } => {
                let phase_secret_envelopes =
                    self.seal_authorized_phase_secrets(domain, peer, phases)?;
                Ok(PeerLinkResp::PhaseSecrets {
                    phase_secret_envelopes,
                })
            }
            PeerLinkReq::RequestManagementHandover {
                known_user_control_seq,
            } => {
                let local = self.node.local_device()?;
                if peer.user != local.user_id() || peer.device == local.device_id() {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                let root_entropy = match self
                    .node
                    .unseal_root_entropy_for_handover(peer.device)
                    .await
                {
                    Ok(opt) => opt.map(|z| HandoverRootSecret::from_bytes(*z)),
                    Err(NodeError::Kernel(KernelError::Unauthorized)) => {
                        return Ok(PeerLinkResp::Unauthorized);
                    }
                    Err(err) => return Err(err.into()),
                };
                let user_controls_tail = self
                    .node
                    .user_control_records(local.user_id())?
                    .into_iter()
                    .filter(|r| r.seq >= known_user_control_seq)
                    .take(MAX_SYNC_CONTROL_PAGE_ITEMS)
                    .collect();
                Ok(PeerLinkResp::ManagementHandoverPayload {
                    root_entropy,
                    user_controls_tail,
                })
            }
            PeerLinkReq::CommitManagementHandover => {
                let local = self.node.local_device()?;
                if peer.user != local.user_id() || peer.device == local.device_id() {
                    return Ok(PeerLinkResp::Unauthorized);
                }
                match self
                    .node
                    .apply_local_user_control(UserControlOp::SetManagementHost {
                        device: peer.device,
                    })
                    .await
                {
                    Ok(control) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ = self.events_tx.send(FabricEvent::HostChanged);
                        Ok(PeerLinkResp::ManagementHandoverCommitted {
                            control: Box::new(control),
                        })
                    }
                    Err(NodeError::Kernel(
                        KernelError::Unauthorized | KernelError::InvalidControlChain,
                    )) => Ok(PeerLinkResp::Unauthorized),
                    Err(err) => Err(err.into()),
                }
            }
        }
    }

    /// Executes an authenticated streaming Sync over ONE `PeerLink` stream:
    /// 1. Paginated `SyncControls` + sharded HPKE phase-secret exchange,
    /// 2. Multi-round Negentropy/RBSR `Reconcile` over normalized KV record IDs,
    /// 3. Exact-delta `PushRecords` / `FetchRecords` admitted via Group Commit,
    /// 4. Recursive Merkle B-tree blob backfill + `FinalizeSync` honest `DurableAckV1`.
    pub async fn sync_with_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        let _ = self.sync_with_peer_counted(peer, domain).await?;
        Ok(())
    }

    /// Runs [`Self::sync_with_peer`] and returns `true` iff any genuinely new domain control or
    /// record was admitted locally during this sync round.
    pub(crate) async fn sync_with_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
    ) -> Result<bool, FabricError> {
        let (verified, stream) = self.open_authenticated_peer_stream(peer).await?;
        if self.node.domain_state(domain)?.is_some()
            && self
                .node
                .effective_role(domain, verified.peer().user)?
                .is_none()
        {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        }

        let control_tips_before = self
            .node
            .domain_state(domain)?
            .map(|dom| dom.tips().clone());

        let (local_aoi_version, local_aoi) = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.aoi.get(&domain).cloned())
            .unwrap_or((0, ObjectScope::All));

        let negotiated_shared_objects = match self
            .sync_controls_with_peer(stream.as_ref(), peer, verified, domain, &local_aoi)
            .await
        {
            Ok(shared) => shared,
            Err(err) => {
                stream.close().await;
                return Err(err);
            }
        };
        let control_tips_after = self
            .node
            .domain_state(domain)?
            .map(|dom| dom.tips().clone());
        let controls_progressed = control_tips_before != control_tips_after;

        let rbsr_scope = if negotiated_shared_objects.is_subset_of(&local_aoi) {
            negotiated_shared_objects.clone()
        } else {
            local_aoi.clone()
        };

        // Multi-Round Streaming Negentropy / RBSR Record Set Reconciliation backed by persisted
        // incremental range fingerprints (no arbitrary round cap when rounds make forward progress).
        let mut local_store = self
            .node
            .load_domain_reconcile_store(domain, rbsr_scope.as_subset())
            .await?;
        local_store.prepare_initial(&self.node).await?;
        let mut outgoing_msg = Some(initial_message_for_store(&local_store));
        let mut to_push: BTreeSet<RecordId> = BTreeSet::new();
        let mut to_fetch: BTreeSet<RecordId> = BTreeSet::new();
        let mut stalled_rounds: usize = 0;

        while let Some(msg) = outgoing_msg.take() {
            let discovered_before = to_push.len().saturating_add(to_fetch.len());
            let req = PeerLinkReq::Reconcile {
                domain,
                aoi: rbsr_scope.clone(),
                message: msg,
            };
            let resp = self.stream_rpc(stream.as_ref(), &req).await?;
            let PeerLinkResp::Reconcile {
                message: remote_msg,
                request_ids,
                offer_ids,
            } = resp
            else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            to_push.extend(request_ids);
            to_fetch.extend(offer_ids);

            if let Some(rm) = remote_msg {
                local_store.prepare_for_incoming(&self.node, &rm).await?;
                let step =
                    reconcile_step_with_store(&local_store, &rm).map_err(KernelError::from)?;
                to_fetch.extend(step.need_from_peer);
                to_push.extend(step.have_for_peer);
                outgoing_msg = step.response;
            } else {
                break;
            }

            let discovered_after = to_push.len().saturating_add(to_fetch.len());
            if discovered_after > discovered_before {
                stalled_rounds = 0;
            } else {
                stalled_rounds = stalled_rounds.saturating_add(1);
                if stalled_rounds >= MAX_RBSR_ROUNDS {
                    stream.close().await;
                    return Err(FabricError::Transport(
                        "reconcile failed to converge within round limit".into(),
                    ));
                }
            }
        }

        // Push exact missing records to responder
        if !to_push.is_empty() {
            let mut push_recs = Vec::new();
            for rid in to_push {
                if let Some((rec, _, _, _)) = self.node.get_record_async(domain, rid).await?
                    && rbsr_scope.contains(&rec.context.object)
                {
                    push_recs.push(rec);
                }
            }
            push_recs = topo_sort_records(push_recs);
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            for rec in push_recs {
                let est = rec.ciphertext.ciphertext().len().saturating_add(512);
                if !batch.is_empty()
                    && (batch.len() >= MAX_SYNC_RECORDS_PER_ROUND
                        || batch_bytes.saturating_add(est) > MAX_SYNC_RECORDS_BYTES)
                {
                    let req = PeerLinkReq::PushRecords {
                        domain,
                        records: std::mem::take(&mut batch),
                    };
                    let resp = self.stream_rpc(stream.as_ref(), &req).await?;
                    if !matches!(resp, PeerLinkResp::PushRecordsAck { .. }) {
                        stream.close().await;
                        return Err(FabricError::Unauthorized);
                    }
                    batch_bytes = 0;
                }
                batch_bytes = batch_bytes.saturating_add(est);
                batch.push(rec);
            }
            if !batch.is_empty() {
                let req = PeerLinkReq::PushRecords {
                    domain,
                    records: batch,
                };
                let resp = self.stream_rpc(stream.as_ref(), &req).await?;
                if !matches!(resp, PeerLinkResp::PushRecordsAck { .. }) {
                    stream.close().await;
                    return Err(FabricError::Unauthorized);
                }
            }
        }

        // Progress-based streaming FetchRecords: no arbitrary 256-round / 65,536-record ceiling
        // when the responder returns records, while failing closed on stalled Byzantine peers.
        let mut fetch_remaining: Vec<RecordId> = to_fetch.into_iter().collect();
        let mut deferred_pending: Vec<SignedRecordV1> = Vec::new();
        let mut consecutive_empty_rounds: usize = 0;
        let mut newly_admitted_records: u32 = 0;
        while !fetch_remaining.is_empty() {
            let take = fetch_remaining.len().min(MAX_SYNC_RECORDS_PER_ROUND);
            let req_ids: Vec<RecordId> = fetch_remaining.drain(..take).collect();
            let requested_set: BTreeSet<RecordId> = req_ids.iter().copied().collect();
            let req = PeerLinkReq::FetchRecords {
                domain,
                aoi: rbsr_scope.clone(),
                record_ids: req_ids,
            };
            let resp = self.stream_rpc(stream.as_ref(), &req).await?;
            let PeerLinkResp::FetchRecords {
                records,
                phase_secret_envelopes,
            } = resp
            else {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            };
            if self
                .open_and_register_phase_secrets(domain, phase_secret_envelopes)
                .await?
            {
                self.refresh_or_leave_domain_topic(domain).await?;
            }
            let mut received_ids: BTreeSet<RecordId> = BTreeSet::new();
            let mut batch_to_admit = std::mem::take(&mut deferred_pending);
            for rec in records {
                let rid = rec.record_id();
                if requested_set.contains(&rid) && rec.context.domain == domain {
                    received_ids.insert(rid);
                    batch_to_admit.push(rec);
                }
            }
            if received_ids.is_empty() {
                consecutive_empty_rounds = consecutive_empty_rounds.saturating_add(1);
                if consecutive_empty_rounds >= MAX_CONSECUTIVE_EMPTY_FETCH_ROUNDS {
                    stream.close().await;
                    return Err(FabricError::Transport(
                        "fetch_records stalled with consecutive empty responses".into(),
                    ));
                }
            } else {
                consecutive_empty_rounds = 0;
                if received_ids.len() < requested_set.len() {
                    for rid in requested_set {
                        if !received_ids.contains(&rid) {
                            fetch_remaining.push(rid);
                        }
                    }
                }
            }
            if !batch_to_admit.is_empty() {
                let (_, newly, still_pending) = self
                    .admit_synced_records_topo_counted(domain, batch_to_admit, true)
                    .await?;
                newly_admitted_records = newly_admitted_records.saturating_add(newly);
                deferred_pending = still_pending;
            }
        }
        if !deferred_pending.is_empty() {
            let (_, newly, _) = self
                .admit_synced_records_topo_counted(domain, deferred_pending, true)
                .await?;
            newly_admitted_records = newly_admitted_records.saturating_add(newly);
        }

        // Recursive Merkle B-tree Blob Closure for full replicas; inline + tree-root-only
        // backfill for intermittent/ephemeral peers (tree data chunks pull on demand on read).
        let blob_scope = rbsr_scope.as_subset();
        let blob_mode = match self.caps.storage_class {
            StorageClass::Durable | StorageClass::AlwaysOn => {
                node_substrate::BlobSyncMode::FullClosure
            }
            StorageClass::Intermittent | StorageClass::Ephemeral => {
                node_substrate::BlobSyncMode::SmallInlineAndRootsOnly
            }
        };
        self.fetch_blob_closure_from_peer_with_mode(peer, domain, blob_scope, blob_mode)
            .await?;

        let fin_resp = self
            .stream_rpc(
                stream.as_ref(),
                &PeerLinkReq::FinalizeSync {
                    domain,
                    aoi: local_aoi.clone(),
                },
            )
            .await?;
        stream.close().await;
        let PeerLinkResp::FinalizeSync(fin_payload) = fin_resp else {
            return Err(FabricError::Unauthorized);
        };
        let FinalizeSyncResponsePayload {
            remote_control_head,
            shared_scope_hash,
            shared_scope_root,
            shared_objects,
            peer_aoi_digest,
            remote_aoi_version,
            durable_ack,
            phase_secret_envelopes,
        } = *fin_payload;
        if self
            .open_and_register_phase_secrets(domain, phase_secret_envelopes)
            .await?
        {
            self.refresh_or_leave_domain_topic(domain).await?;
        }

        let shared_subset_valid = shared_objects.is_subset_of(&local_aoi);
        let (_, local_shared_root_after) =
            self.compute_scoped_root(domain, &shared_objects).await?;
        let converged_in_shared =
            shared_subset_valid && local_shared_root_after == shared_scope_root;
        let verified_ack = durable_ack.and_then(DurableAckV1::into_verified);

        let mut staged_deleted_ids = Vec::new();
        let mut staged_partial_updates = Vec::new();
        let mut obligation_ops = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            if converged_in_shared
                && verified.caps().storage_class != StorageClass::Ephemeral
                && let Some(ref ack) = verified_ack
                && ack.ack_node() == verified.peer()
                && ack.frontier_root() == shared_scope_root
                && let AckScope::Domain {
                    domain: ack_domain,
                    coverage,
                } = ack.scope()
                && ack_domain == domain
            {
                let ack_peer = ack.ack_node();
                for obl in st.obligations.values() {
                    if obl.domain != domain || obl.is_satisfied() {
                        continue;
                    }
                    if !shared_objects.contains(&obl.object) {
                        continue;
                    }
                    let coverage_ok =
                        !obl.requires_blobs() || coverage == AckCoverageKind::FullClosureWithBlobs;
                    if coverage_ok && !obl.acked_by.contains(&ack_peer) {
                        let mut updated = obl.clone();
                        updated.acked_by.insert(ack_peer);
                        if updated.is_satisfied() {
                            staged_deleted_ids.push(updated.record_id);
                            obligation_ops.push(FabricKvOp::Delete {
                                bucket: FabricBucket::Obligations as u8,
                                key: updated.record_id.as_bytes().to_vec(),
                            });
                        } else {
                            obligation_ops.push(FabricKvOp::Put {
                                bucket: FabricBucket::Obligations as u8,
                                key: updated.record_id.as_bytes().to_vec(),
                                value: Bytes::from(updated.to_canonical_bytes()),
                            });
                            staged_partial_updates.push(updated);
                        }
                    }
                }
            }

            if let Some(remote_head) = remote_control_head
                && converged_in_shared
            {
                st.converged_shared.insert(
                    (peer, domain),
                    ConvergedSharedCache {
                        shared_scope_hash,
                        shared_objects: shared_objects.clone(),
                        peer_control_head: remote_head,
                        peer_aoi_version: remote_aoi_version,
                        local_aoi_version,
                        peer_digest: peer_aoi_digest,
                        converged_shared_root: local_shared_root_after,
                    },
                );
            }
        }
        if !obligation_ops.is_empty() {
            self.node.fabric_kv().commit(obligation_ops).await?;
            if let Ok(mut st) = self.state.lock() {
                for id in staged_deleted_ids {
                    if let Some(obl) = st.obligations.remove(&id) {
                        let stats = st.completed_obligations.entry(obl.domain).or_default();
                        stats.meta_done = stats.meta_done.saturating_add(1);
                        if obl.requires_blobs() {
                            stats.files_done = stats.files_done.saturating_add(1);
                            stats.bytes_done =
                                stats.bytes_done.saturating_add(obl.logical_blob_bytes);
                        }
                    }
                }
                for updated in staged_partial_updates {
                    st.obligations.insert(updated.record_id, updated);
                }
            }
        }
        let _ = self.drain_pending_dependencies().await?;
        self.on_peer_sync_completed(
            peer,
            verified,
            domain,
            &shared_objects,
            converged_in_shared,
            shared_scope_root,
            verified_ack.as_ref(),
        )
        .await?;
        Ok(controls_progressed || newly_admitted_records > 0)
    }
}
