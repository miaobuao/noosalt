use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{
    AccessDomainId, DomainControlId, DomainControlOp, DomainTopology, EndpointId, FabricKvOp,
    NodeError, Role, UserId, WireValue, derive_content_hash,
};

use super::{
    DROP_MAINTENANCE_INTERVAL_MS, DropBucketId, DropBucketRange, DropBucketWatermark,
    DropCandidate, DropCursorState, DropEnvelopeV1, DropPendingEntry, DropPutDecision,
    DropStreamFrame, DropSubscribeCursor, DropUserEnvelopeV1, MAX_PENDING_DEP_QUEUE,
    UserDropPayloadV1, derive_domain_drop_bucket, derive_user_drop_bucket, drop_cursor_kv_key,
    select_drop_custodians, verify_drop_put_ack,
};
use crate::engine::{ActiveDropSubscription, FabricBucket};
use crate::wire::{DropTtlMs, StorageClass};

#[derive(Debug)]
enum UserPayloadApplyOutcome {
    Applied { made_progress: bool },
    PendingDependency,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DomainControlDropRejection {
    PendingDependency,
    Rejected,
}

/// Exhaustively distinguishes deterministic kernel protocol rejections (which advance the Drop
/// cursor or retire pending entries to avoid head-of-line poison-pill stalls) from transient or
/// fatal node/storage errors (which MUST propagate without advancing the cursor or dropping items).
fn classify_domain_control_node_error(
    err: NodeError,
) -> Result<DomainControlDropRejection, crate::engine::FabricError> {
    match err {
        NodeError::Kernel(
            node_substrate::KernelError::UnknownDomain
            | node_substrate::KernelError::InvalidControlChain
            | node_substrate::KernelError::MissingParentControlAnchor,
        ) => Ok(DomainControlDropRejection::PendingDependency),
        NodeError::Kernel(_) => Ok(DomainControlDropRejection::Rejected),
        err @ (NodeError::Hal(_)
        | NodeError::Locked
        | NodeError::SessionNotFound
        | NodeError::QuotaExceeded
        | NodeError::IndeterminateCommit(_)) => Err(err.into()),
    }
}

/// Exhaustively distinguishes deterministic forged/invalid phase secrets from transient or fatal
/// node/storage errors during `register_phase_secret`.
fn classify_phase_secret_node_error(err: NodeError) -> Result<(), crate::engine::FabricError> {
    match err {
        NodeError::Kernel(_) => Ok(()),
        err @ (NodeError::Hal(_)
        | NodeError::Locked
        | NodeError::SessionNotFound
        | NodeError::QuotaExceeded
        | NodeError::IndeterminateCommit(_)) => Err(err.into()),
    }
}

impl crate::engine::FabricNode {
    /// Client `Drop(Put)` to one custodian over authenticated `PeerLink`.
    /// Verifies `verified.caps().storage_class != Ephemeral`, `DurableAckV1` signer (`ack_node ==
    /// verified.peer()`), blind bucket scope, and envelope digest.
    pub async fn drop_put(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        bucket: DropBucketId,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let envelope_bytes = envelope.to_canonical_bytes();
        let envelope_digest = derive_content_hash(&envelope_bytes);
        // Authenticate custodian FIRST and verify membership in `parent_domain` BEFORE
        // sending any blind envelope or bucket ID (prevents cross-Space metadata leakage!).
        let (verified, stream) = self.open_authenticated_peer_stream(custodian).await?;
        if self
            .node
            .effective_role(parent_domain, verified.peer().user)?
            .is_none()
        {
            stream.close().await;
            return Ok(DropPutDecision::Unauthorized);
        }
        let req = crate::wire::PeerLinkReq::DropPut {
            parent_domain,
            bucket,
            envelope: Box::new(envelope),
            ttl_ms,
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            return Err(err);
        }
        let resp_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "drop put stream closed before reply".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        let resp = crate::wire::PeerLinkResp::from_canonical_bytes(&resp_bytes)
            .map_err(node_substrate::KernelError::from)?;
        match resp {
            crate::wire::PeerLinkResp::DropPutOk {
                ack,
                seq,
                custodian_boot_epoch,
            } => {
                if verified.caps().storage_class == StorageClass::Ephemeral {
                    return Ok(DropPutDecision::Rejected);
                }
                let Some(verified_ack) =
                    verify_drop_put_ack(*ack, verified.peer(), bucket, envelope_digest)
                else {
                    return Ok(DropPutDecision::Rejected);
                };
                Ok(DropPutDecision::Accepted {
                    ack: Box::new(verified_ack),
                    seq,
                    custodian_boot_epoch,
                })
            }
            crate::wire::PeerLinkResp::Unauthorized => Ok(DropPutDecision::Unauthorized),
            crate::wire::PeerLinkResp::DropQuotaExceeded => Ok(DropPutDecision::QuotaExceeded),
            _ => Ok(DropPutDecision::Rejected),
        }
    }

    /// Seals and sends a sharded RFC 9180 HPKE `drop-user` onboarding/grant/approval payload to `recipient`.
    pub async fn send_user_drop_hpke(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        recipient: UserId,
        payload: &UserDropPayloadV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let recipient_devices = self.node.user_active_device_hpke_keys(recipient)?;
        let signer = self.node.local_device()?;
        let env = self.node.env();
        let user_env = DropUserEnvelopeV1::seal(
            parent_domain,
            recipient,
            &recipient_devices,
            payload,
            &signer,
            |buf| env.fill_random(buf),
        )
        .map_err(node_substrate::KernelError::from)?;
        let bucket = derive_user_drop_bucket(parent_domain, recipient);
        self.drop_put(
            custodian,
            parent_domain,
            bucket,
            DropEnvelopeV1::UserPayload(user_env),
            ttl_ms,
        )
        .await
    }

    /// Opens a zero-polling long-lived `Drop(Subscribe)` push stream to `custodian`,
    /// awaits the initial `Hello` (immediately detecting any `boot_epoch` change or `seq` gap
    /// Opens a long-lived `StreamOpenHeaderV1::DropSubscribe` push stream on `custodian` for one
    /// `parent_domain`, synchronously validates `DropStreamFrame::Hello` watermarks, and spawns the
    /// portable push receiver task.
    pub async fn subscribe_drop(
        self: &Arc<Self>,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        buckets: Vec<DropBucketId>,
    ) -> Result<AbortOnDropHandle<()>, crate::engine::FabricError> {
        let mut map = BTreeMap::new();
        map.insert(parent_domain, buckets);
        let (_, handle) = self.subscribe_drop_multi_tracked(custodian, map).await?;
        Ok(handle)
    }

    /// Opens ONE multiplexed `StreamOpenHeaderV1::DropSubscribe` stream on `custodian` covering all
    /// `(parent_domain -> buckets)` entries for that custodian.
    pub async fn subscribe_drop_multi(
        self: &Arc<Self>,
        custodian: EndpointId,
        domain_buckets: BTreeMap<AccessDomainId, Vec<DropBucketId>>,
    ) -> Result<AbortOnDropHandle<()>, crate::engine::FabricError> {
        let (_, handle) = self
            .subscribe_drop_multi_tracked(custodian, domain_buckets)
            .await?;
        Ok(handle)
    }

    async fn subscribe_drop_multi_tracked(
        self: &Arc<Self>,
        custodian: EndpointId,
        domain_buckets: BTreeMap<AccessDomainId, Vec<DropBucketId>>,
    ) -> Result<(Arc<AtomicBool>, AbortOnDropHandle<()>), crate::engine::FabricError> {
        let mut subscribed_set: BTreeSet<DropBucketId> = BTreeSet::new();
        let domains: Vec<crate::wire::DropDomainSubscription> = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            domain_buckets
                .iter()
                .map(|(&parent_domain, buckets)| {
                    let subscriptions = buckets
                        .iter()
                        .map(|&bucket| {
                            subscribed_set.insert(bucket);
                            DropSubscribeCursor {
                                bucket,
                                cursor: st
                                    .cursors
                                    .get(&(custodian, bucket))
                                    .copied()
                                    .unwrap_or_default(),
                            }
                        })
                        .collect();
                    crate::wire::DropDomainSubscription {
                        parent_domain,
                        subscriptions,
                    }
                })
                .collect()
        };
        let header = crate::wire::StreamOpenHeaderV1::DropSubscribe { domains };
        let (_verified, stream) = self.open_session_stream(custodian, &header).await?;

        // Synchronously await initial Hello so boot_epoch / gap detection completes immediately!
        let hello_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "drop subscribe closed before hello".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                return Err(err);
            }
        };
        let hello = match DropStreamFrame::from_canonical_bytes(&hello_bytes) {
            Ok(h) => h,
            Err(err) => {
                stream.close().await;
                return Err(node_substrate::KernelError::from(err).into());
            }
        };
        let custodian_boot_epoch = match hello {
            DropStreamFrame::Hello {
                custodian_boot_epoch,
                watermarks,
            } => {
                if let Err(err) = self
                    .process_drop_hello(
                        custodian,
                        custodian_boot_epoch,
                        &watermarks,
                        &subscribed_set,
                    )
                    .await
                {
                    stream.close().await;
                    return Err(err);
                }
                custodian_boot_epoch
            }
            DropStreamFrame::Unauthorized => {
                stream.close().await;
                return Err(crate::engine::FabricError::Unauthorized);
            }
            DropStreamFrame::Item { .. } => {
                stream.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "unexpected item before drop hello".into(),
                ));
            }
        };

        let alive = Arc::new(AtomicBool::new(true));
        let alive_task = Arc::clone(&alive);
        let fabric_weak = Arc::downgrade(self);
        let handle = AbortOnDropHandle::new(spawn(async move {
            while let Ok(Some(bytes)) = stream.recv_frame().await {
                let Some(fabric) = fabric_weak.upgrade() else {
                    break;
                };
                let Ok(DropStreamFrame::Item {
                    bucket,
                    seq,
                    envelope,
                }) = DropStreamFrame::from_canonical_bytes(&bytes)
                else {
                    break;
                };
                // Reject unsolicited items for buckets not in this subscription!
                if !subscribed_set.contains(&bucket) {
                    break;
                }
                // NEVER skip an unpersisted item (`seq = N`) and advance cursor on `N+1`!
                // Any transient/full-queue/lock failure breaks & closes the stream so reconnect retries `N`.
                if fabric
                    .handle_inbound_drop_item(
                        custodian,
                        custodian_boot_epoch,
                        bucket,
                        seq,
                        *envelope,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            stream.close().await;
            alive_task.store(false, Ordering::Release);
        }));
        Ok((alive, handle))
    }

    async fn process_drop_hello(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        watermarks: &[DropBucketWatermark],
        subscribed_buckets: &BTreeSet<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        let mut cursor_ops = Vec::new();
        let mut staged_cursors = Vec::new();
        let mut gap_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut gap_events = Vec::new();

        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            for wm in watermarks {
                if !subscribed_buckets.contains(&wm.bucket) {
                    continue;
                }
                let prev = st
                    .cursors
                    .get(&(custodian, wm.bucket))
                    .copied()
                    .unwrap_or_default();
                let prev_last_seq = prev.last_seq();
                let prev_boot_epoch = prev.boot_epoch();
                let boot_changed =
                    prev_boot_epoch.is_some_and(|epoch| epoch != custodian_boot_epoch);
                let latest_seq = wm.range.latest_seq();
                let min_available = wm.range.min_available_seq();
                // Detect ALL gap cases:
                // 1. Live watermark trimmed past `prev_last_seq + 1`
                // 2. Bucket emptied after expiry while `latest_seq > prev_last_seq`
                // 3. Same `boot_epoch` rollback (`latest_seq < prev_last_seq`)
                let seq_gap = match wm.range {
                    DropBucketRange::Retained { min_available, .. }
                        if prev_last_seq.saturating_add(1) < min_available.get() =>
                    {
                        true
                    }
                    DropBucketRange::Empty { latest_seq } if latest_seq > prev_last_seq => true,
                    _ => !boot_changed && latest_seq < prev_last_seq,
                };

                if boot_changed || seq_gap {
                    let observed_seq = min_available.map_or(latest_seq, NonZeroU64::get);
                    let expected_seq =
                        NonZeroU64::new(prev_last_seq.saturating_add(1)).unwrap_or(NonZeroU64::MAX);
                    gap_events.push(crate::facade::FabricEvent::DropGapDetected {
                        custodian,
                        bucket: wm.bucket,
                        prev_boot_epoch,
                        new_boot_epoch: custodian_boot_epoch,
                        expected_seq,
                        observed_seq,
                    });
                    if let Some(&dom) = st.bucket_domain_map.get(&wm.bucket) {
                        gap_domains.insert(dom);
                    }
                }

                let next_last_seq = if boot_changed {
                    0
                } else if let DropBucketRange::Retained { min_available, .. } = wm.range
                    && prev_last_seq.saturating_add(1) < min_available.get()
                {
                    min_available.get().saturating_sub(1)
                } else if matches!(wm.range, DropBucketRange::Empty { .. })
                    && latest_seq > prev_last_seq
                {
                    latest_seq
                } else if !boot_changed && latest_seq < prev_last_seq {
                    min_available.map_or(0, |m| m.get().saturating_sub(1))
                } else {
                    prev_last_seq
                };
                let next_cursor = DropCursorState::Anchored {
                    custodian_boot_epoch,
                    last_seq: next_last_seq,
                };
                if next_cursor != prev {
                    staged_cursors.push(((custodian, wm.bucket), next_cursor));
                    cursor_ops.push(FabricKvOp::Put {
                        bucket: FabricBucket::DropCursors as u8,
                        key: drop_cursor_kv_key(custodian, wm.bucket),
                        value: Bytes::from(next_cursor.to_canonical_bytes()),
                    });
                }
            }
        }

        // Persist-Before-Commit: atomically commit cursor updates AND durable gap-sync domains
        // to FabricKv FIRST so any partition/reboot during fallback Sync never loses gap recovery!
        for &domain in &gap_domains {
            cursor_ops.push(FabricKvOp::Put {
                bucket: FabricBucket::DropGapSync as u8,
                key: domain.as_bytes().to_vec(),
                value: Bytes::from_static(&[1]),
            });
        }
        if !cursor_ops.is_empty() {
            self.node.fabric_kv().commit(cursor_ops).await?;
            if let Ok(mut st) = self.drop.lock() {
                for (k, v) in staged_cursors {
                    st.cursors.insert(k, v);
                }
                for &domain in &gap_domains {
                    st.pending_gap_sync_domains.insert(domain);
                }
            }
        }

        for ev in gap_events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self.events_tx.send(ev);
        }
        // Fallback Sync on boot_epoch change or seq gap! Clear durable marker ONLY on actual success.
        if !gap_domains.is_empty() {
            let peers = self.known_peers_snapshot();
            for domain in gap_domains {
                let mut synced_any = false;
                for &peer in &peers {
                    if self.sync_with_peer(peer, domain).await.is_ok() {
                        synced_any = true;
                    }
                }
                if synced_any {
                    self.clear_drop_gap_sync_domain(domain).await?;
                }
            }
        }
        Ok(())
    }

    async fn apply_user_drop_envelope(
        &self,
        user_env: &DropUserEnvelopeV1,
    ) -> Result<UserPayloadApplyOutcome, crate::engine::FabricError> {
        // Authenticate `uploader` is an active device in `Kernel.users` AND active member of `parent_domain`!
        if !self.node.is_device_active(user_env.uploader)?
            || self
                .node
                .effective_role(user_env.parent_domain, user_env.uploader.user)?
                .is_none()
        {
            return Ok(UserPayloadApplyOutcome::Rejected);
        }
        let local_dev = self.node.local_device()?;
        let Ok(payload) = user_env.open_for_device(&local_dev) else {
            return Ok(UserPayloadApplyOutcome::Rejected);
        };

        match &payload {
            UserDropPayloadV1::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls,
                phase_secrets,
                ..
            } => {
                // Strict structural & parent-domain binding BEFORE applying anything!
                if *parent_domain != user_env.parent_domain || domain_controls.is_empty() {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                if domain_controls.iter().any(|dc| dc.domain != *child_domain) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                let first_is_matching_child_genesis = matches!(
                    &domain_controls[0].op,
                    DomainControlOp::Genesis { spec, .. }
                        if spec.domain == *child_domain
                            && spec.parent_domain() == Some(user_env.parent_domain)
                );
                if !first_is_matching_child_genesis {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                // Atomic pure dry-run BEFORE committing any state!
                // Verifies the entire control chain AND confirms `uploader` is genuinely a
                // Manager/Owner of `child_domain` with ZERO partial mutation on unauthorized invites.
                let preview_role = match self.node.preview_domain_controls_effective_role(
                    *child_domain,
                    domain_controls,
                    user_env.uploader.user,
                ) {
                    Ok(role) => role,
                    Err(err) => match classify_domain_control_node_error(err)? {
                        DomainControlDropRejection::PendingDependency => {
                            return Ok(UserPayloadApplyOutcome::PendingDependency);
                        }
                        DomainControlDropRejection::Rejected => {
                            return Ok(UserPayloadApplyOutcome::Rejected);
                        }
                    },
                };
                if !preview_role.is_some_and(Role::is_manager_or_owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                let mut made_progress = false;
                for dc in domain_controls {
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            made_progress = true;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "watch channel may have no subscribers"
                            )]
                            let _ = self.events_tx.send(
                                crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: *child_domain,
                                    head,
                                },
                            );
                        }
                        Err(err) => match classify_domain_control_node_error(err)? {
                            DomainControlDropRejection::PendingDependency => {
                                return Ok(UserPayloadApplyOutcome::PendingDependency);
                            }
                            DomainControlDropRejection::Rejected => {
                                return Ok(UserPayloadApplyOutcome::Rejected);
                            }
                        },
                    }
                }

                // Re-verify post-commit effective role as defense-in-depth before registering secrets.
                let uploader_child_role = self
                    .node
                    .effective_role(*child_domain, user_env.uploader.user)?;
                if !uploader_child_role.is_some_and(Role::is_manager_or_owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                // Collect valid control IDs actually present on `child_domain`; NEVER register
                // secrets for unknown phases or overwrite existing `(child_domain, cid)` secrets!
                let valid_cids: BTreeSet<DomainControlId> = self
                    .node
                    .domain_control_records(*child_domain)?
                    .into_iter()
                    .map(|dc| dc.control_id())
                    .collect();
                for (&cid, sec) in phase_secrets {
                    if !valid_cids.contains(&cid) {
                        continue;
                    }
                    if self.node.domain_phase_secret(*child_domain, cid)?.is_some() {
                        // Write-once immutability: never overwrite an already-registered PhaseSecret!
                        continue;
                    }
                    if let Err(err) = self
                        .node
                        .register_phase_secret(*child_domain, cid, sec.clone())
                        .await
                    {
                        classify_phase_secret_node_error(err)?;
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }
                let benign_drain = !domain_controls.iter().any(|dc| {
                    matches!(
                        dc.op,
                        DomainControlOp::RemoveMember { .. }
                            | DomainControlOp::TransferOwnership { .. }
                            | DomainControlOp::SetMemberRole { .. }
                            | DomainControlOp::SetGroupMember { present: false, .. }
                    )
                });
                self.post_domain_control_refresh(*child_domain, benign_drain)
                    .await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied { made_progress })
            }
            UserDropPayloadV1::GovernanceProposal { .. } => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied {
                    made_progress: false,
                })
            }
            UserDropPayloadV1::PhaseSecretUpdate {
                domain,
                domain_controls,
                phase_secrets,
            } => {
                if domain_controls.iter().any(|dc| dc.domain != *domain) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                // Verify strict parent_domain binding BEFORE applying ANY domain_controls!
                // A `PhaseSecretUpdate` delivered via `user_env.parent_domain` may ONLY target
                // `user_env.parent_domain` itself (root) or a managed child whose `parent_domain == user_env.parent_domain`.
                let existing_dom = self.node.domain_state(*domain)?;
                let genesis_parent_ok = match &existing_dom {
                    Some(dom_state) => match dom_state.genesis().topology {
                        DomainTopology::ManagedChild { parent_domain, .. } => {
                            parent_domain == user_env.parent_domain
                        }
                        DomainTopology::Root => *domain == user_env.parent_domain,
                    },
                    None => match domain_controls.first().map(|dc| &dc.op) {
                        Some(DomainControlOp::Genesis { spec, .. }) => {
                            spec.domain == *domain
                                && match spec.topology {
                                    DomainTopology::ManagedChild { parent_domain, .. } => {
                                        parent_domain == user_env.parent_domain
                                    }
                                    DomainTopology::Root => *domain == user_env.parent_domain,
                                }
                        }
                        _ => return Ok(UserPayloadApplyOutcome::PendingDependency),
                    },
                };
                if !genesis_parent_ok {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }
                // Only the Domain Owner rotates & distributes PhaseSecrets (plus L1 verifies phase_secret_commit).
                if !domain_controls.is_empty() {
                    let preview_role = match self.node.preview_domain_controls_effective_role(
                        *domain,
                        domain_controls,
                        user_env.uploader.user,
                    ) {
                        Ok(role) => role,
                        Err(err) => match classify_domain_control_node_error(err)? {
                            DomainControlDropRejection::PendingDependency => {
                                return Ok(UserPayloadApplyOutcome::PendingDependency);
                            }
                            DomainControlDropRejection::Rejected => {
                                return Ok(UserPayloadApplyOutcome::Rejected);
                            }
                        },
                    };
                    if preview_role != Some(Role::Owner) {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                } else {
                    let role = self.node.effective_role(*domain, user_env.uploader.user)?;
                    if role != Some(Role::Owner) {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }

                let mut made_progress = false;
                for dc in domain_controls {
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            made_progress = true;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "watch channel may have no subscribers"
                            )]
                            let _ = self.events_tx.send(
                                crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: *domain,
                                    head,
                                },
                            );
                        }
                        Err(err) => match classify_domain_control_node_error(err)? {
                            DomainControlDropRejection::PendingDependency => {
                                return Ok(UserPayloadApplyOutcome::PendingDependency);
                            }
                            DomainControlDropRejection::Rejected => {
                                return Ok(UserPayloadApplyOutcome::Rejected);
                            }
                        },
                    }
                }

                // Re-verify post-commit authority & parent binding before registering phase secrets.
                if let Some(dom_state) = self.node.domain_state(*domain)? {
                    let parent_ok = match dom_state.genesis().topology {
                        DomainTopology::ManagedChild { parent_domain, .. } => {
                            parent_domain == user_env.parent_domain
                        }
                        DomainTopology::Root => *domain == user_env.parent_domain,
                    };
                    if !parent_ok {
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                }
                if self.node.effective_role(*domain, user_env.uploader.user)? != Some(Role::Owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

                let valid_cids: BTreeSet<DomainControlId> = self
                    .node
                    .domain_control_records(*domain)?
                    .into_iter()
                    .map(|dc| dc.control_id())
                    .collect();
                for (&cid, sec) in phase_secrets {
                    if !valid_cids.contains(&cid) {
                        continue;
                    }
                    if self.node.domain_phase_secret(*domain, cid)?.is_some() {
                        continue;
                    }
                    if let Err(err) = self
                        .node
                        .register_phase_secret(*domain, cid, sec.clone())
                        .await
                    {
                        classify_phase_secret_node_error(err)?;
                        return Ok(UserPayloadApplyOutcome::Rejected);
                    }
                    made_progress = true;
                }
                let benign_drain = !domain_controls.iter().any(|dc| {
                    matches!(
                        dc.op,
                        DomainControlOp::RemoveMember { .. }
                            | DomainControlOp::TransferOwnership { .. }
                            | DomainControlOp::SetMemberRole { .. }
                            | DomainControlOp::SetGroupMember { present: false, .. }
                    )
                });
                self.post_domain_control_refresh(*domain, benign_drain)
                    .await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self
                    .events_tx
                    .send(crate::facade::FabricEvent::DropUserPayloadReceived {
                        parent_domain: user_env.parent_domain,
                        uploader: user_env.uploader,
                        payload: Box::new(payload),
                    });
                Ok(UserPayloadApplyOutcome::Applied { made_progress })
            }
        }
    }

    pub(super) async fn handle_inbound_drop_item(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        envelope: DropEnvelopeV1,
    ) -> Result<(), crate::engine::FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;

        let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
        let prev_last_seq = prev.last_seq();
        let prev_boot_epoch = prev.boot_epoch();
        if prev_boot_epoch == Some(custodian_boot_epoch) && seq.get() <= prev_last_seq {
            return Ok(());
        }

        // Detect live sequence gap -> emit event & defer fallback Sync until `_recv_gate` is released
        // (avoids reentrant self-deadlock when `sync_with_peer` calls `drain_pending_dependencies`).
        let expected_seq =
            NonZeroU64::new(prev_last_seq.saturating_add(1)).unwrap_or(NonZeroU64::MAX);
        let gap_sync_domain = if seq > expected_seq {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watch channel may have no subscribers"
            )]
            let _ = self
                .events_tx
                .send(crate::facade::FabricEvent::DropGapDetected {
                    custodian,
                    bucket,
                    prev_boot_epoch,
                    new_boot_epoch: custodian_boot_epoch,
                    expected_seq,
                    observed_seq: seq.get(),
                });
            self.drop
                .lock()
                .ok()
                .and_then(|st| st.bucket_domain_map.get(&bucket).copied())
        } else {
            None
        };

        let next_cursor = DropCursorState::Anchored {
            custodian_boot_epoch,
            last_seq: seq.get(),
        };
        let cursor_op = FabricKvOp::Put {
            bucket: FabricBucket::DropCursors as u8,
            key: drop_cursor_kv_key(custodian, bucket),
            value: Bytes::from(next_cursor.to_canonical_bytes()),
        };

        let item_id = envelope.item_id();
        let has_pending_capacity = self
            .drop
            .lock()
            .map(|st| {
                st.pending_deps.contains_key(&item_id)
                    || st.pending_deps.len() < MAX_PENDING_DEP_QUEUE
            })
            .unwrap_or(false);

        let mut made_progress = false;
        match envelope {
            DropEnvelopeV1::DomainRecord(rec) => {
                let dom = rec.context.domain;
                let obj = rec.context.object;
                let mut staged_pending: Option<DropPendingEntry> = None;

                // Single ACID L2 transaction binding Admit | PendingDependency | DeterministicallyRejected
                // with durable cursor advance (ZERO head-of-line blocking!).
                // If PendingDependency queue is FULL, commits NEITHER pending nor cursor -> zero silent loss!
                let outcome = self
                    .node
                    .admit_record_with_outcome_ops(
                        rec.clone(),
                        node_substrate::AdmissionOrigin::Remote,
                        |outcome| match outcome {
                            node_substrate::AcceptOutcome::PendingDependency { .. } => {
                                if has_pending_capacity {
                                    let entry = DropPendingEntry {
                                        item_id,
                                        bucket,
                                        envelope: DropEnvelopeV1::DomainRecord(rec),
                                    };
                                    let encoded = Bytes::from(entry.to_canonical_bytes());
                                    staged_pending = Some(entry);
                                    vec![
                                        cursor_op.clone(),
                                        FabricKvOp::Put {
                                            bucket: FabricBucket::PendingDeps as u8,
                                            key: item_id.as_bytes().to_vec(),
                                            value: encoded,
                                        },
                                    ]
                                } else {
                                    Vec::new()
                                }
                            }
                            node_substrate::AcceptOutcome::Admitted { .. }
                            | node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                            | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                vec![cursor_op.clone()]
                            }
                        },
                    )
                    .await?;

                if matches!(
                    outcome,
                    node_substrate::AcceptOutcome::PendingDependency { .. }
                ) && !has_pending_capacity
                {
                    return Err(crate::engine::FabricError::Transport(
                        "pending dependency queue full".into(),
                    ));
                }

                if let Ok(mut st) = self.drop.lock() {
                    st.cursors.insert((custodian, bucket), next_cursor);
                    if let Some(pending_entry) = staged_pending {
                        st.pending_deps.insert(item_id, pending_entry);
                    }
                }
                if let node_substrate::AcceptOutcome::Admitted { record_id, .. } = outcome {
                    made_progress = true;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "watch channel may have no subscribers"
                    )]
                    let _ = self
                        .events_tx
                        .send(crate::facade::FabricEvent::RecordAccepted {
                            domain: dom,
                            object: obj,
                            record_id,
                        });
                }
            }
            DropEnvelopeV1::DomainControl(dc) => {
                let dom = dc.domain;
                let benign_drain = !matches!(
                    dc.op,
                    DomainControlOp::RemoveMember { .. }
                        | DomainControlOp::TransferOwnership { .. }
                        | DomainControlOp::SetMemberRole { .. }
                        | DomainControlOp::SetGroupMember { present: false, .. }
                );
                match self
                    .node
                    .apply_domain_control_with_fabric_ops(dc.clone(), vec![cursor_op.clone()])
                    .await
                {
                    Ok(head) => {
                        made_progress = true;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                        self.post_domain_control_refresh(dom, benign_drain).await;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "watch channel may have no subscribers"
                        )]
                        let _ =
                            self.events_tx
                                .send(crate::facade::FabricEvent::DomainControlUpdated {
                                    domain: dom,
                                    head,
                                });
                    }
                    Err(err) => match classify_domain_control_node_error(err)? {
                        DomainControlDropRejection::PendingDependency => {
                            if !has_pending_capacity {
                                return Err(crate::engine::FabricError::Transport(
                                    "pending dependency queue full".into(),
                                ));
                            }
                            let pending_entry = DropPendingEntry {
                                item_id,
                                bucket,
                                envelope: DropEnvelopeV1::DomainControl(dc),
                            };
                            let ops = vec![
                                cursor_op,
                                FabricKvOp::Put {
                                    bucket: FabricBucket::PendingDeps as u8,
                                    key: item_id.as_bytes().to_vec(),
                                    value: Bytes::from(pending_entry.to_canonical_bytes()),
                                },
                            ];
                            self.node.fabric_kv().commit(ops).await?;
                            let mut st = self.lock_drop()?;
                            st.cursors.insert((custodian, bucket), next_cursor);
                            st.pending_deps.insert(item_id, pending_entry);
                        }
                        DomainControlDropRejection::Rejected => {
                            // Deterministically invalid control record -> advance cursor without HOL stall.
                            self.node.fabric_kv().commit(vec![cursor_op]).await?;
                            let mut st = self.lock_drop()?;
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    },
                }
            }
            DropEnvelopeV1::UserPayload(user_env) => {
                match self.apply_user_drop_envelope(&user_env).await? {
                    UserPayloadApplyOutcome::Applied {
                        made_progress: prog,
                    } => {
                        made_progress = prog;
                        self.node.fabric_kv().commit(vec![cursor_op]).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    }
                    UserPayloadApplyOutcome::PendingDependency => {
                        if !has_pending_capacity {
                            return Err(crate::engine::FabricError::Transport(
                                "pending dependency queue full".into(),
                            ));
                        }
                        let pending_entry = DropPendingEntry {
                            item_id,
                            bucket,
                            envelope: DropEnvelopeV1::UserPayload(user_env),
                        };
                        let ops = vec![
                            cursor_op,
                            FabricKvOp::Put {
                                bucket: FabricBucket::PendingDeps as u8,
                                key: item_id.as_bytes().to_vec(),
                                value: Bytes::from(pending_entry.to_canonical_bytes()),
                            },
                        ];
                        self.node.fabric_kv().commit(ops).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                            st.pending_deps.insert(item_id, pending_entry);
                        }
                    }
                    UserPayloadApplyOutcome::Rejected => {
                        // Deterministically unauthorized/not-for-this-device -> advance cursor cleanly.
                        self.node.fabric_kv().commit(vec![cursor_op]).await?;
                        if let Ok(mut st) = self.drop.lock() {
                            st.cursors.insert((custodian, bucket), next_cursor);
                        }
                    }
                }
            }
        }

        if made_progress {
            let _ = self.drain_pending_dependencies_unlocked().await?;
        }
        // Release `_recv_gate` BEFORE any network `sync_with_peer` (which calls `drain_pending_dependencies`)
        // to eliminate reentrant self-deadlock and avoid holding the local receive gate across network I/O.
        drop(_recv_gate);

        if let Some(domain) = gap_sync_domain {
            self.node
                .fabric_kv()
                .commit(vec![FabricKvOp::Put {
                    bucket: FabricBucket::DropGapSync as u8,
                    key: domain.as_bytes().to_vec(),
                    value: Bytes::from_static(&[1]),
                }])
                .await?;
            if let Ok(mut st) = self.drop.lock() {
                st.pending_gap_sync_domains.insert(domain);
            }
            let mut synced_any = false;
            for peer in self.known_peers_snapshot() {
                if self.sync_with_peer(peer, domain).await.is_ok() {
                    synced_any = true;
                }
            }
            if synced_any {
                self.clear_drop_gap_sync_domain(domain).await?;
            }
        }
        Ok(())
    }

    /// Re-enters L1 `Kernel::accept_record` / `apply_domain_control` / `apply_user_drop_envelope`
    /// for all durably staged `PendingDependency` items in a fixed-point loop until no more
    /// dependencies unblock (supports reverse chains up to `MAX_PENDING_DEP_QUEUE`).
    pub async fn drain_pending_dependencies(&self) -> Result<usize, crate::engine::FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;
        self.drain_pending_dependencies_unlocked().await
    }

    async fn drain_pending_dependencies_unlocked(
        &self,
    ) -> Result<usize, crate::engine::FabricError> {
        let mut admitted_total: usize = 0;
        for _ in 0..=MAX_PENDING_DEP_QUEUE {
            let entries: Vec<DropPendingEntry> = self.pending_drop_dependencies();
            if entries.is_empty() {
                break;
            }
            let mut progressed = false;
            for entry in entries {
                let del_op = FabricKvOp::Delete {
                    bucket: FabricBucket::PendingDeps as u8,
                    key: entry.item_id.as_bytes().to_vec(),
                };
                match entry.envelope {
                    DropEnvelopeV1::DomainRecord(rec) => {
                        let dom = rec.context.domain;
                        let obj = rec.context.object;
                        let outcome = self
                            .node
                            .admit_record_with_outcome_ops(
                                rec,
                                node_substrate::AdmissionOrigin::Remote,
                                |out| match out {
                                    node_substrate::AcceptOutcome::Admitted { .. }
                                    | node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                                    | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                        vec![del_op.clone()]
                                    }
                                    node_substrate::AcceptOutcome::PendingDependency { .. } => {
                                        Vec::new()
                                    }
                                },
                            )
                            .await?;
                        match outcome {
                            node_substrate::AcceptOutcome::Admitted { record_id, .. } => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                                admitted_total = admitted_total.saturating_add(1);
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(
                                    crate::facade::FabricEvent::RecordAccepted {
                                        domain: dom,
                                        object: obj,
                                        record_id,
                                    },
                                );
                            }
                            node_substrate::AcceptOutcome::DeterministicallyRejected(_)
                            | node_substrate::AcceptOutcome::RoutedToLocalWork(_) => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                            }
                            node_substrate::AcceptOutcome::PendingDependency { .. } => {}
                        }
                    }
                    DropEnvelopeV1::DomainControl(dc) => {
                        let dom = dc.domain;
                        let benign_drain = !matches!(
                            dc.op,
                            DomainControlOp::RemoveMember { .. }
                                | DomainControlOp::TransferOwnership { .. }
                                | DomainControlOp::SetMemberRole { .. }
                                | DomainControlOp::SetGroupMember { present: false, .. }
                        );
                        match self
                            .node
                            .apply_domain_control_with_fabric_ops(dc, vec![del_op.clone()])
                            .await
                        {
                            Ok(head) => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                                admitted_total = admitted_total.saturating_add(1);
                                self.post_domain_control_refresh(dom, benign_drain).await;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "watch channel may have no subscribers"
                                )]
                                let _ = self.events_tx.send(
                                    crate::facade::FabricEvent::DomainControlUpdated {
                                        domain: dom,
                                        head,
                                    },
                                );
                            }
                            Err(err) => match classify_domain_control_node_error(err)? {
                                DomainControlDropRejection::PendingDependency => {}
                                DomainControlDropRejection::Rejected => {
                                    self.node.fabric_kv().commit(vec![del_op]).await?;
                                    self.lock_drop()?.pending_deps.remove(&entry.item_id);
                                    progressed = true;
                                }
                            },
                        }
                    }
                    DropEnvelopeV1::UserPayload(user_env) => {
                        match self.apply_user_drop_envelope(&user_env).await? {
                            UserPayloadApplyOutcome::Applied { made_progress } => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                if made_progress {
                                    progressed = true;
                                    admitted_total = admitted_total.saturating_add(1);
                                }
                            }
                            UserPayloadApplyOutcome::PendingDependency => {}
                            UserPayloadApplyOutcome::Rejected => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                            }
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(admitted_total)
    }

    /// Discovers eligible Drop custodians for `target_domain` from authenticated peers whose
    /// `PeerCaps` have been verified over `PeerLink`.
    ///
    /// For private managed child domains, custodians are discovered among active members of
    /// `parent_domain` with `is_in_audience` distinguishing target-domain members from
    /// blind parent-Space custodians (such as `AlwaysOn` hosting nodes).
    pub fn discover_drop_custodians_for_domain(
        &self,
        parent_domain: AccessDomainId,
        target_domain: AccessDomainId,
        bucket: DropBucketId,
        k: usize,
    ) -> Result<Vec<DropCandidate>, crate::engine::FabricError> {
        let snapshot: Vec<(EndpointId, node_substrate::DeviceRef, crate::wire::PeerCaps)> = self
            .state
            .lock()
            .map(|st| {
                st.peer_caps
                    .iter()
                    .map(|(&ep, &(dev, caps))| (ep, dev, caps))
                    .collect()
            })
            .unwrap_or_default();
        let mut candidates = Vec::new();
        for (endpoint, dev, caps) in snapshot {
            if !self.node.is_device_active(dev)? {
                continue;
            }
            if self.node.effective_role(parent_domain, dev.user)?.is_none() {
                continue;
            }
            let is_in_audience = self.node.effective_role(target_domain, dev.user)?.is_some();
            candidates.push(DropCandidate {
                endpoint,
                storage_class: caps.storage_class,
                is_in_audience,
            });
        }
        Ok(select_drop_custodians(
            bucket,
            self.endpoint_id(),
            &candidates,
            k,
        ))
    }

    /// Runs one portable Drop maintenance pass:
    /// 1. Sweeps expired custodian items and releases expired retention pins.
    /// 2. Refreshes sender offline delivery obligation TTLs.
    /// 3. Drains pending out-of-order Drop dependencies.
    /// 4. Retries durable gap-sync fallback domains against known peers.
    /// 5. Reconciles live `Drop(Subscribe)` push streams across discovered Space custodians
    ///    for both `drop-user` onboarding/grant buckets and active root/child `drop-domain` buckets.
    pub async fn run_drop_maintenance_tick(self: &Arc<Self>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort periodic Drop expiry sweep"
        )]
        let _ = self.sweep_expired_drop_items().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort periodic offline obligation TTL evaluation"
        )]
        let _ = self.refresh_offline_obligations().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort pending Drop dependency drain"
        )]
        let _ = self.drain_pending_dependencies().await;

        let gap_domains = self.pending_drop_gap_sync_domains();
        if !gap_domains.is_empty() {
            let peers = self.known_peers_snapshot();
            for domain in gap_domains {
                let mut synced_any = false;
                for &peer in &peers {
                    if self.sync_with_peer(peer, domain).await.is_ok() {
                        synced_any = true;
                    }
                }
                if synced_any {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort clear of durable Drop gap-sync marker"
                    )]
                    let _ = self.clear_drop_gap_sync_domain(domain).await;
                }
            }
        }

        self.reconcile_drop_subscriptions().await;
    }

    async fn reconcile_drop_subscriptions(self: &Arc<Self>) {
        let Ok(local_dev) = self.node.local_device() else {
            return;
        };
        let local_user = local_dev.user_id();
        let Ok(domains) = self.node.list_domains() else {
            return;
        };

        // Group active domains by their root `parent_domain` so each custodian stream per Space
        // carries the local user's `drop-user` bucket plus every active root & child `drop-domain` bucket.
        let mut buckets_by_parent: BTreeMap<AccessDomainId, BTreeSet<DropBucketId>> =
            BTreeMap::new();
        for domain in domains {
            let Ok(Some(dom_state)) = self.node.domain_state(domain) else {
                continue;
            };
            let Ok(Some(_)) = self.node.effective_role(domain, local_user) else {
                continue;
            };
            let parent_domain = match dom_state.genesis().topology {
                DomainTopology::Root => domain,
                DomainTopology::ManagedChild { parent_domain, .. } => parent_domain,
            };
            let Ok(Some(_)) = self.node.effective_role(parent_domain, local_user) else {
                continue;
            };
            let user_bucket = derive_user_drop_bucket(parent_domain, local_user);
            let domain_bucket = derive_domain_drop_bucket(domain, dom_state.head());
            self.register_drop_bucket_domain(domain_bucket, domain);
            let set = buckets_by_parent.entry(parent_domain).or_default();
            set.insert(user_bucket);
            set.insert(domain_bucket);
        }

        const SUBSCRIBED_CUSTODIANS_PER_SPACE: usize = 2;
        const MAX_BUCKETS_PER_DOMAIN: usize = 256;
        // Group desired subscriptions strictly by custodian `EndpointId`: 1 multiplexed stream per custodian,
        // respecting wire caps (`MAX_DROP_DOMAINS_PER_STREAM` and `MAX_DROP_BUCKETS_PER_STREAM`).
        let mut desired: BTreeMap<EndpointId, BTreeMap<AccessDomainId, Vec<DropBucketId>>> =
            BTreeMap::new();
        for (parent_domain, bucket_set) in buckets_by_parent {
            let user_bucket = derive_user_drop_bucket(parent_domain, local_user);
            let Ok(custodians) = self.discover_drop_custodians_for_domain(
                parent_domain,
                parent_domain,
                user_bucket,
                SUBSCRIBED_CUSTODIANS_PER_SPACE,
            ) else {
                continue;
            };
            let sorted_buckets: Vec<DropBucketId> = bucket_set
                .into_iter()
                .take(MAX_BUCKETS_PER_DOMAIN)
                .collect();
            if sorted_buckets.is_empty() {
                continue;
            }
            for cand in custodians {
                let entry = desired.entry(cand.endpoint).or_default();
                if entry.len() >= crate::wire::MAX_DROP_DOMAINS_PER_STREAM {
                    continue;
                }
                let used_buckets: usize = entry.values().map(Vec::len).sum();
                let remaining =
                    crate::wire::MAX_DROP_BUCKETS_PER_STREAM.saturating_sub(used_buckets);
                if remaining == 0 {
                    continue;
                }
                let capped: Vec<DropBucketId> =
                    sorted_buckets.iter().copied().take(remaining).collect();
                if !capped.is_empty() {
                    entry.insert(parent_domain, capped);
                }
            }
        }

        let to_connect: Vec<(EndpointId, BTreeMap<AccessDomainId, Vec<DropBucketId>>)> = {
            let mut subs = self.drop_subscriptions.lock().await;
            subs.retain(|ep, sub| {
                sub.alive.load(Ordering::Acquire)
                    && desired
                        .get(ep)
                        .is_some_and(|want| *want == sub.domain_buckets)
            });
            desired
                .into_iter()
                .filter(|(ep, _)| !subs.contains_key(ep))
                .collect()
        };

        for (custodian, domain_buckets) in to_connect {
            match self
                .subscribe_drop_multi_tracked(custodian, domain_buckets.clone())
                .await
            {
                Ok((alive, handle)) => {
                    let mut subs = self.drop_subscriptions.lock().await;
                    subs.insert(
                        custodian,
                        ActiveDropSubscription {
                            domain_buckets,
                            alive,
                            _handle: handle,
                        },
                    );
                }
                Err(crate::engine::FabricError::Unauthorized) if domain_buckets.len() > 1 => {
                    // Partial revocation isolation: one revoked/stale domain must NEVER black out
                    // surviving Spaces sharing this custodian. Probe individually to find the
                    // authorized subset, then keep ONE multiplexed stream for the surviving domains.
                    let mut surviving: BTreeMap<AccessDomainId, Vec<DropBucketId>> =
                        BTreeMap::new();
                    let mut single_stream: Option<(Arc<AtomicBool>, AbortOnDropHandle<()>)> = None;
                    for (dom, buckets) in &domain_buckets {
                        let mut one = BTreeMap::new();
                        one.insert(*dom, buckets.clone());
                        if let Ok(sub_res) = self.subscribe_drop_multi_tracked(custodian, one).await
                        {
                            surviving.insert(*dom, buckets.clone());
                            if surviving.len() == 1 {
                                single_stream = Some(sub_res);
                            } else {
                                drop(single_stream.take());
                                drop(sub_res);
                            }
                        }
                    }
                    if surviving.is_empty() {
                        continue;
                    }
                    let final_stream = if surviving.len() == 1 {
                        single_stream
                    } else {
                        self.subscribe_drop_multi_tracked(custodian, surviving)
                            .await
                            .ok()
                    };
                    if let Some((alive, handle)) = final_stream {
                        let mut subs = self.drop_subscriptions.lock().await;
                        subs.insert(
                            custodian,
                            ActiveDropSubscription {
                                domain_buckets,
                                alive,
                                _handle: handle,
                            },
                        );
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Portable periodic background loop executing [`Self::run_drop_maintenance_tick`].
    pub async fn run_drop_maintenance_loop(self: Arc<Self>) {
        loop {
            self.node.env().sleep_ms(DROP_MAINTENANCE_INTERVAL_MS).await;
            self.run_drop_maintenance_tick().await;
        }
    }

    // ==================== Separated `OfflineDeliveryObligation` ====================
}

#[cfg(test)]
mod error_classification_tests {
    use node_substrate::{HalError, KernelError, NodeError};

    use super::{
        DomainControlDropRejection, classify_domain_control_node_error,
        classify_phase_secret_node_error,
    };

    #[test]
    fn drop_error_classifiers_distinguish_kernel_rejections_from_transient_node_errors() {
        for pending in [
            KernelError::UnknownDomain,
            KernelError::InvalidControlChain,
            KernelError::MissingParentControlAnchor,
        ] {
            assert_eq!(
                classify_domain_control_node_error(NodeError::Kernel(pending))
                    .expect("pending dependency"),
                DomainControlDropRejection::PendingDependency
            );
        }

        // Deterministic protocol rejections still advance cursor (anti-poison-pill).
        for rejected in [
            KernelError::Unauthorized,
            KernelError::DeviceRetired,
            KernelError::ClosedPhase,
        ] {
            assert_eq!(
                classify_domain_control_node_error(NodeError::Kernel(rejected))
                    .expect("deterministic reject"),
                DomainControlDropRejection::Rejected
            );
            assert!(
                classify_phase_secret_node_error(NodeError::Kernel(rejected)).is_ok(),
                "deterministic kernel rejection must be classified as Rejected"
            );
        }

        // Transient/fatal node/storage errors MUST propagate without advancing DropCursor.
        for transient in [
            NodeError::Hal(HalError::Busy("locked".into())),
            NodeError::Hal(HalError::DiskFull("full".into())),
            NodeError::Locked,
            NodeError::QuotaExceeded,
            NodeError::IndeterminateCommit("flush failed".into()),
            NodeError::SessionNotFound,
        ] {
            assert!(
                classify_domain_control_node_error(transient.clone()).is_err(),
                "transient error {transient:?} must propagate from domain control intake"
            );
            assert!(
                classify_phase_secret_node_error(transient.clone()).is_err(),
                "transient error {transient:?} must propagate from phase secret registration"
            );
        }
    }
}
