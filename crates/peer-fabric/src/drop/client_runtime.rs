use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::{
    AccessDomainId, AlpnId, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainTopology, Ed25519PublicKey, EndpointId, FabricKvOp, NodeError, RawConnection, Role,
    SignedRecordV1, UserId, WireValue, derive_content_hash,
};

use super::{
    BlindCipherEnvelopeV1, BlindDropPutReq, BlindDropPutResp, BlindDropStreamKind,
    BlindDropSubChallenge, BlindDropSubReq, BlindMailboxKeys, BlindMailboxSubAuth, BlindPayloadV1,
    DEFAULT_BLIND_POW_DIFFICULTY_BITS, DHT_DEFAULT_REPLICATION_K, DROP_MAINTENANCE_INTERVAL_MS,
    DropBucketId, DropBucketRange, DropBucketWatermark, DropCursorState, DropEnvelopeV1,
    DropPendingEntry, DropPutDecision, DropStreamFrame, DropUserEnvelopeV1,
    MAX_CLIENT_BLIND_POW_BITS, MAX_PENDING_DEP_QUEUE, UserDropPayloadV1, blind_op_digest_drop_put,
    blind_op_digest_subscribe, derive_domain_blind_mailbox, derive_user_blind_mailbox,
    drop_cursor_kv_key, solve_first_write_pow, verify_drop_put_ack, verify_first_write_pow,
};
use crate::engine::{ActiveDropSubscription, FabricBucket, PREAMBLE_TIMEOUT_MS};
use crate::wire::{ConnectionPreambleV1, DropTtlMs, SPACEKERNEL_ALPN, StorageClass};

const MAX_POW_CACHE_ENTRIES: usize = 2_048;
const MAX_DEPOSITED_TRACKING_ENTRIES: usize = 8_192;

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
    /// Opens a Space-agnostic `ConnectionPreambleV1::BlindDrop(kind)` stream on Stream #0.
    pub(crate) async fn open_blind_drop_stream(
        &self,
        custodian: EndpointId,
        kind: BlindDropStreamKind,
    ) -> Result<
        (Arc<dyn RawConnection>, Box<dyn node_substrate::ByteStream>),
        crate::engine::FabricError,
    > {
        // Structural fail-closed boundary: in dedicated-only mode, reject all DHT probes and any
        // outbound blind stream targeting an endpoint outside `client_routing.dedicated_nodes`.
        {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            if st.client_routing.dedicated_only {
                let is_dedicated_target = st
                    .client_routing
                    .dedicated_nodes
                    .iter()
                    .any(|node| node.endpoint == custodian);
                if matches!(
                    kind,
                    BlindDropStreamKind::DhtPing | BlindDropStreamKind::DhtFindNode
                ) || !is_dedicated_target
                {
                    return Err(crate::engine::FabricError::Unauthorized);
                }
            }
        }
        let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN)
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?;
        let conn = self
            .node
            .raw_net()
            .connect(custodian, alpn)
            .await
            .map_err(|e| crate::engine::FabricError::Transport(e.to_string()))?;
        let stream = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(e.to_string()));
            }
        };
        let preamble = ConnectionPreambleV1::BlindDrop(kind);
        if let Err(e) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(preamble.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(e);
        }
        Ok((conn, stream))
    }

    async fn cached_or_solve_pow_async(
        &self,
        mailbox_id: DropBucketId,
        write_vk: Ed25519PublicKey,
        min_bits: u8,
    ) -> u64 {
        if min_bits == 0 {
            return 0;
        }
        if let Ok(st) = self.drop.lock()
            && let Some(&cached) = st.pow_nonce_cache.get(&(mailbox_id, write_vk))
            && verify_first_write_pow(mailbox_id, write_vk, cached, min_bits)
        {
            return cached;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let solved = if min_bits >= 16 {
            match tokio::task::spawn_blocking(move || {
                solve_first_write_pow(mailbox_id, write_vk, min_bits)
            })
            .await
            {
                Ok(nonce) => nonce,
                Err(_) => return 0,
            }
        } else {
            solve_first_write_pow(mailbox_id, write_vk, min_bits)
        };
        #[cfg(target_arch = "wasm32")]
        let solved = solve_first_write_pow(mailbox_id, write_vk, min_bits);
        if let Ok(mut st) = self.drop.lock() {
            if st.pow_nonce_cache.len() >= MAX_POW_CACHE_ENTRIES {
                st.pow_nonce_cache.clear();
            }
            st.pow_nonce_cache.insert((mailbox_id, write_vk), solved);
        }
        solved
    }

    /// Sends one already-sealed [`BlindCipherEnvelopeV1`] over `ConnectionPreambleV1::BlindDrop(Put)`
    /// and verifies the custodian's signed [`DurableAckV1`].
    pub async fn drop_put_raw_blind(
        &self,
        custodian: EndpointId,
        envelope: BlindCipherEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<(DropPutDecision, Option<u8>), crate::engine::FabricError> {
        let bucket = envelope.mailbox_id;
        let envelope_bytes = envelope.to_canonical_bytes();
        let envelope_digest = derive_content_hash(&envelope_bytes);

        let known_peer_meta = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.peer_caps.get(&custodian).copied());
        if let Some((_, caps)) = known_peer_meta
            && caps.storage_class == StorageClass::Ephemeral
        {
            return Ok((DropPutDecision::Rejected, None));
        }

        let op_digest = blind_op_digest_drop_put(envelope_digest);
        let (credential, _) =
            self.build_blind_admission_credential(custodian, *bucket.as_bytes(), op_digest);

        let (conn, stream) = self
            .open_blind_drop_stream(custodian, BlindDropStreamKind::Put)
            .await?;
        let req = BlindDropPutReq {
            envelope: Box::new(envelope),
            ttl_ms,
            credential,
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "blind drop put stream closed before reply".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        conn.close().await;

        let resp = BlindDropPutResp::from_canonical_bytes(&resp_bytes)
            .map_err(node_substrate::KernelError::from)?;
        match resp {
            BlindDropPutResp::Ok {
                ack,
                seq,
                custodian_boot_epoch,
            } => {
                let expected_signer = known_peer_meta.map(|(dev, _)| dev);
                let Some(verified_ack) =
                    verify_drop_put_ack(*ack, expected_signer, bucket, envelope_digest)
                else {
                    return Ok((DropPutDecision::Rejected, None));
                };
                Ok((
                    DropPutDecision::Accepted {
                        ack: Box::new(verified_ack),
                        seq,
                        custodian_boot_epoch,
                    },
                    None,
                ))
            }
            BlindDropPutResp::Draining => Ok((DropPutDecision::Draining, None)),
            BlindDropPutResp::QuotaExceeded => Ok((DropPutDecision::QuotaExceeded, None)),
            BlindDropPutResp::PowRequired {
                min_difficulty_bits,
            } => Ok((DropPutDecision::Rejected, Some(min_difficulty_bits))),
            BlindDropPutResp::Unauthorized => Ok((DropPutDecision::Unauthorized, None)),
            BlindDropPutResp::Rejected => Ok((DropPutDecision::Rejected, None)),
        }
    }

    /// Seals `payload` into a self-certifying [`BlindCipherEnvelopeV1`] using `keys`, automatically
    /// solving/caching first-write PoW when unauthenticated, and uploads via
    /// `ConnectionPreambleV1::BlindDrop(Put)`.
    pub async fn drop_put_blind(
        &self,
        custodian: EndpointId,
        keys: &BlindMailboxKeys,
        payload: BlindPayloadV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let initial_pow = if self.has_privileged_credential_for(custodian) {
            0
        } else {
            self.cached_or_solve_pow_async(
                keys.mailbox_id,
                keys.write_vk,
                DEFAULT_BLIND_POW_DIFFICULTY_BITS,
            )
            .await
        };
        let envelope = BlindCipherEnvelopeV1::seal(keys, &payload, initial_pow)
            .map_err(node_substrate::KernelError::from)?;
        let (decision, pow_required) = self.drop_put_raw_blind(custodian, envelope, ttl_ms).await?;
        if let Some(min_bits) = pow_required
            && min_bits <= MAX_CLIENT_BLIND_POW_BITS
        {
            let stronger_pow = self
                .cached_or_solve_pow_async(keys.mailbox_id, keys.write_vk, min_bits)
                .await;
            let retry_env = BlindCipherEnvelopeV1::seal(keys, &payload, stronger_pow)
                .map_err(node_substrate::KernelError::from)?;
            let (retry_decision, _) = self
                .drop_put_raw_blind(custodian, retry_env, ttl_ms)
                .await?;
            return Ok(retry_decision);
        }
        Ok(decision)
    }

    /// Client `Drop(Put)` for a Space [`DropEnvelopeV1`] over unified self-certifying `BlindDrop`.
    pub async fn drop_put(
        &self,
        custodian: EndpointId,
        keys: &BlindMailboxKeys,
        envelope: DropEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        self.drop_put_blind(
            custodian,
            keys,
            BlindPayloadV1::DropEnvelope(Box::new(envelope)),
            ttl_ms,
        )
        .await
    }

    /// Seals and sends a sharded RFC 9180 HPKE `drop-user` payload to `recipient` using
    /// `parent_domain`'s current phase secret.
    pub async fn send_user_drop_hpke(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        recipient: UserId,
        payload: &UserDropPayloadV1,
        ttl_ms: DropTtlMs,
    ) -> Result<DropPutDecision, crate::engine::FabricError> {
        let dom = self
            .node
            .domain_state(parent_domain)?
            .ok_or(node_substrate::KernelError::UnknownDomain)?;
        let parent_secret = self
            .node
            .domain_phase_secret(parent_domain, dom.head())?
            .ok_or(node_substrate::KernelError::MissingPhaseSecret)?;
        self.send_user_drop_hpke_with_secret(
            custodian,
            parent_domain,
            &parent_secret,
            recipient,
            payload,
            ttl_ms,
        )
        .await
    }

    /// Seals and sends a sharded RFC 9180 HPKE `drop-user` payload using an explicit
    /// `parent_phase_secret` (used during root-Space phase rotation so offline members still
    /// subscribed to the previous phase's user inbox receive the rotated secret and migrate).
    pub async fn send_user_drop_hpke_with_secret(
        &self,
        custodian: EndpointId,
        parent_domain: AccessDomainId,
        parent_phase_secret: &node_substrate::PhaseSecret,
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
        let mailbox_keys = derive_user_blind_mailbox(parent_domain, parent_phase_secret, recipient);
        self.drop_put(
            custodian,
            &mailbox_keys,
            DropEnvelopeV1::UserPayload(user_env),
            ttl_ms,
        )
        .await
    }

    /// Opens a long-lived challenge-authenticated `BlindDrop::Subscribe` push stream on `custodian`
    /// covering one or more self-certifying mailboxes.
    pub async fn subscribe_blind_drop(
        self: &Arc<Self>,
        custodian: EndpointId,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<AbortOnDropHandle<()>, crate::engine::FabricError> {
        let (_, handle) = self
            .subscribe_blind_drop_tracked(custodian, mailboxes)
            .await?;
        Ok(handle)
    }

    /// Alias for [`Self::subscribe_blind_drop`].
    pub async fn subscribe_drop(
        self: &Arc<Self>,
        custodian: EndpointId,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<AbortOnDropHandle<()>, crate::engine::FabricError> {
        self.subscribe_blind_drop(custodian, mailboxes).await
    }

    async fn subscribe_blind_drop_tracked(
        self: &Arc<Self>,
        custodian: EndpointId,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<(Arc<AtomicBool>, AbortOnDropHandle<()>), crate::engine::FabricError> {
        if mailboxes.is_empty() {
            return Err(crate::engine::FabricError::Unauthorized);
        }
        let mut mailbox_map: BTreeMap<DropBucketId, BlindMailboxKeys> = BTreeMap::new();
        for keys in mailboxes {
            if keys.read_sk.is_none() {
                return Err(crate::engine::FabricError::Unauthorized);
            }
            mailbox_map.insert(keys.mailbox_id, keys);
        }
        let subscribed_set: BTreeSet<DropBucketId> = mailbox_map.keys().copied().collect();

        let (conn, stream) = self
            .open_blind_drop_stream(custodian, BlindDropStreamKind::Subscribe)
            .await?;

        // 1. Read custodian 32B anti-replay challenge nonce.
        let challenge_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "blind drop subscribe closed before challenge".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        // Custodian may immediately reply `DropStreamFrame::Unauthorized` if Off/locked.
        if let Ok(DropStreamFrame::Unauthorized) =
            DropStreamFrame::from_canonical_bytes(&challenge_bytes)
        {
            stream.close().await;
            conn.close().await;
            return Err(crate::engine::FabricError::Unauthorized);
        }
        let challenge = match BlindDropSubChallenge::from_canonical_bytes(&challenge_bytes) {
            Ok(c) => c,
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(node_substrate::KernelError::from(err).into());
            }
        };

        // 2. Sign read proofs for every mailbox against `challenge.nonce`.
        let signed_subscriptions: Option<Vec<BlindMailboxSubAuth>> = {
            let st = self
                .drop
                .lock()
                .map_err(|_| crate::engine::FabricError::Transport("drop lock poisoned".into()))?;
            let mut list = Vec::with_capacity(mailbox_map.len());
            let mut ok = true;
            for (&bucket, keys) in &mailbox_map {
                let cursor = st
                    .cursors
                    .get(&(custodian, bucket))
                    .copied()
                    .unwrap_or_default();
                if let Some(auth) = BlindMailboxSubAuth::sign(keys, challenge.nonce, cursor) {
                    list.push(auth);
                } else {
                    ok = false;
                    break;
                }
            }
            ok.then_some(list)
        };
        let Some(subscriptions) = signed_subscriptions else {
            stream.close().await;
            conn.close().await;
            return Err(crate::engine::FabricError::Unauthorized);
        };
        let op_digest = blind_op_digest_subscribe(&subscriptions);
        let (credential, _) =
            self.build_blind_admission_credential(custodian, challenge.nonce, op_digest);
        let req = BlindDropSubReq {
            subscriptions,
            credential,
        };
        if let Err(err) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }

        // 3. Synchronously await initial Hello so boot_epoch / gap detection completes immediately!
        let hello_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "drop subscribe closed before hello".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        let hello = match DropStreamFrame::from_canonical_bytes(&hello_bytes) {
            Ok(h) => h,
            Err(err) => {
                stream.close().await;
                conn.close().await;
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
                    conn.close().await;
                    return Err(err);
                }
                custodian_boot_epoch
            }
            DropStreamFrame::Unauthorized => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Unauthorized);
            }
            DropStreamFrame::Item { .. } => {
                stream.close().await;
                conn.close().await;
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
                let Some(keys) = mailbox_map.get(&bucket) else {
                    break;
                };
                if Box::pin(fabric.handle_inbound_blind_envelope(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    keys,
                    *envelope,
                ))
                .await
                .is_err()
                {
                    break;
                }
            }
            stream.close().await;
            conn.close().await;
            alive_task.store(false, Ordering::Release);
        }));
        Ok((alive, handle))
    }

    async fn handle_inbound_blind_envelope(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        keys: &BlindMailboxKeys,
        envelope: BlindCipherEnvelopeV1,
    ) -> Result<(), crate::engine::FabricError> {
        let payload = match envelope.open(keys) {
            Ok(p) => p,
            Err(_) => {
                // Deterministically corrupted/mismatched outer AEAD frame -> advance cursor without HOL stall.
                let _recv_gate = self.drop_recv_gate.lock().await;
                let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
                if prev.boot_epoch() == Some(custodian_boot_epoch) && seq.get() <= prev.last_seq() {
                    return Ok(());
                }
                let next_cursor = DropCursorState::Anchored {
                    custodian_boot_epoch,
                    last_seq: seq.get(),
                };
                self.node
                    .fabric_kv()
                    .commit(vec![FabricKvOp::Put {
                        bucket: FabricBucket::DropCursors as u8,
                        key: drop_cursor_kv_key(custodian, bucket),
                        value: Bytes::from(next_cursor.to_canonical_bytes()),
                    }])
                    .await?;
                if let Ok(mut st) = self.drop.lock() {
                    st.cursors.insert((custodian, bucket), next_cursor);
                }
                return Ok(());
            }
        };

        match payload {
            BlindPayloadV1::DropEnvelope(drop_env) => {
                self.handle_inbound_drop_item(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    *drop_env,
                )
                .await
            }
            BlindPayloadV1::InviteClaim(claim) => {
                Box::pin(self.handle_inbound_offline_invite_claim(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    *claim,
                ))
                .await
            }
            BlindPayloadV1::InviteAdmission(admission) => {
                self.handle_inbound_offline_invite_admission(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    *admission,
                )
                .await
            }
        }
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

                let uploader_child_role = self
                    .node
                    .effective_role(*child_domain, user_env.uploader.user)?;
                if !uploader_child_role.is_some_and(Role::is_manager_or_owner) {
                    return Ok(UserPayloadApplyOutcome::Rejected);
                }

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
        let mut trigger_sub_reconcile = false;
        match envelope {
            DropEnvelopeV1::DomainRecord(rec) => {
                let dom = rec.context.domain;
                let obj = rec.context.object;
                let mut staged_pending: Option<DropPendingEntry> = None;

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
                        trigger_sub_reconcile = true;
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
                        if prog {
                            trigger_sub_reconcile = true;
                        }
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
        drop(_recv_gate);

        if trigger_sub_reconcile && let Some(fabric) = self.weak_self().upgrade() {
            drop(spawn(async move {
                fabric.reconcile_drop_subscriptions().await;
            }));
        }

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
            let pending_recs: Vec<node_substrate::SignedRecordV1> = entries
                .iter()
                .filter_map(|e| match &e.envelope {
                    DropEnvelopeV1::DomainRecord(rec) => Some(rec.clone()),
                    _ => None,
                })
                .collect();
            let mut progressed = if !pending_recs.is_empty() {
                self.node.harvest_sealed_witnesses(&pending_recs).await? > 0
            } else {
                false
            };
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

    /// Best-effort replication of a local committed `SignedRecordV1` to discovered BlindDrop
    /// custodians (`k = 3` via Blind Kademlia DHT; no-op when no DHT contacts or anchors exist).
    pub(crate) async fn replicate_record_to_blind_drop(
        &self,
        domain: AccessDomainId,
        signed: SignedRecordV1,
    ) {
        if !self.has_blind_drop_targets() {
            return;
        }
        let Ok(Some(secret)) = self
            .node
            .domain_phase_secret(domain, signed.context.policy_phase)
        else {
            return;
        };
        let keys = derive_domain_blind_mailbox(domain, &secret);
        let custodians = self
            .discover_blind_drop_custodians_async(keys.mailbox_id, DHT_DEFAULT_REPLICATION_K)
            .await;
        if custodians.is_empty() {
            return;
        }
        let record_id = signed.record_id();
        let mut deposited = false;
        for custodian in custodians {
            if matches!(
                self.drop_put(
                    custodian,
                    &keys,
                    DropEnvelopeV1::DomainRecord(signed.clone()),
                    DropTtlMs::default_ttl(),
                )
                .await,
                Ok(DropPutDecision::Accepted { .. })
            ) {
                deposited = true;
            }
        }
        if deposited && let Ok(mut st) = self.drop.lock() {
            if st.blind_deposited_records.len() >= MAX_DEPOSITED_TRACKING_ENTRIES {
                st.blind_deposited_records.clear();
            }
            st.blind_deposited_records.insert(record_id);
        }
    }

    /// Best-effort replication of a `DomainControlRecordV1` to discovered BlindDrop custodians
    /// (`k = 3` via Blind Kademlia DHT).
    pub(crate) async fn replicate_domain_control_to_blind_drop(
        &self,
        domain: AccessDomainId,
        phase_secret: &node_substrate::PhaseSecret,
        dc: DomainControlRecordV1,
    ) {
        if !self.has_blind_drop_targets() {
            return;
        }
        let keys = derive_domain_blind_mailbox(domain, phase_secret);
        let custodians = self
            .discover_blind_drop_custodians_async(keys.mailbox_id, DHT_DEFAULT_REPLICATION_K)
            .await;
        if custodians.is_empty() {
            return;
        }
        let cid = dc.control_id();
        let mut deposited = false;
        for custodian in custodians {
            if matches!(
                self.drop_put(
                    custodian,
                    &keys,
                    DropEnvelopeV1::DomainControl(dc.clone()),
                    DropTtlMs::default_ttl(),
                )
                .await,
                Ok(DropPutDecision::Accepted { .. })
            ) {
                deposited = true;
            }
        }
        if deposited && let Ok(mut st) = self.drop.lock() {
            if st.blind_deposited_controls.len() >= MAX_DEPOSITED_TRACKING_ENTRIES {
                st.blind_deposited_controls.clear();
            }
            st.blind_deposited_controls.insert(cid);
        }
    }

    async fn reconcile_blind_drop_outbound(&self) {
        if !self.has_blind_drop_targets() {
            return;
        }
        let pending_obs = self.pending_obligations();
        let already_deposited: BTreeSet<node_substrate::RecordId> = self
            .drop
            .lock()
            .map(|st| st.blind_deposited_records.clone())
            .unwrap_or_default();
        for obl in pending_obs {
            if already_deposited.contains(&obl.record_id) {
                continue;
            }
            if let Ok(Some((signed, _, _, _))) =
                self.node.get_record_async(obl.domain, obl.record_id).await
            {
                self.replicate_record_to_blind_drop(obl.domain, signed)
                    .await;
            }
        }
    }

    /// Runs one portable BlindDrop maintenance pass:
    /// 1. Sweeps expired custodian items and releases expired retention pins.
    /// 2. Refreshes sender offline delivery obligation TTLs.
    /// 3. Drains pending out-of-order Drop dependencies.
    /// 4. Retries durable gap-sync fallback domains against known peers.
    /// 5. Replicates unsatisfied local obligations and pending offline invite claims to BlindDrop.
    /// 6. Reconciles live `BlindDrop::Subscribe` push streams across anchors & volunteer peers.
    pub async fn run_drop_maintenance_tick(self: &Arc<Self>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort periodic Drop expiry sweep"
        )]
        let _ = self.sweep_expired_drop_items().await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort periodic BlindChunk expiry sweep"
        )]
        let _ = self.sweep_expired_blind_chunks().await;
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

        self.run_dht_maintenance_tick().await;
        self.reconcile_blind_drop_outbound().await;
        self.retry_pending_offline_invitation_claims().await;
        self.reconcile_drop_subscriptions().await;
    }

    pub(crate) fn reconcile_drop_subscriptions(
        self: &Arc<Self>,
    ) -> crate::facade::FabricFuture<'_, ()> {
        Box::pin(async move {
            let Ok(local_dev) = self.node.local_device() else {
                return;
            };
            let local_user = local_dev.user_id();
            let Ok(domains) = self.node.list_domains() else {
                return;
            };

            const SUBSCRIBED_CUSTODIANS_PER_MAILBOX: usize = DHT_DEFAULT_REPLICATION_K;
            let live_subs: BTreeMap<EndpointId, bool> = {
                let subs = self.drop_subscriptions.lock().await;
                subs.iter()
                    .map(|(&ep, sub)| (ep, sub.alive.load(Ordering::Acquire)))
                    .collect()
            };

            let mut desired: BTreeMap<EndpointId, BTreeMap<DropBucketId, BlindMailboxKeys>> =
                BTreeMap::new();

            let mut add_mailbox_to_custodians =
                |keys: BlindMailboxKeys, targets: Vec<EndpointId>| {
                    for ep in targets {
                        if ep == self.endpoint_id() {
                            continue;
                        }
                        let entry = desired.entry(ep).or_default();
                        if entry.len() < crate::wire::MAX_DROP_BUCKETS_PER_STREAM {
                            entry.entry(keys.mailbox_id).or_insert_with(|| keys.clone());
                        }
                    }
                };

            // 1. Active domain sync & user inbox mailboxes.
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
                if let Ok(Some(dom_secret)) =
                    self.node.domain_phase_secret(domain, dom_state.head())
                {
                    let dom_keys = derive_domain_blind_mailbox(domain, &dom_secret);
                    self.register_drop_bucket_domain(dom_keys.mailbox_id, domain);
                    let custodians = self
                        .discover_blind_drop_custodians_for_subscription(
                            dom_keys.mailbox_id,
                            SUBSCRIBED_CUSTODIANS_PER_MAILBOX,
                            &live_subs,
                        )
                        .await;
                    add_mailbox_to_custodians(dom_keys, custodians);
                }
                if let Ok(Some(parent_state)) = self.node.domain_state(parent_domain)
                    && let Ok(Some(parent_secret)) = self
                        .node
                        .domain_phase_secret(parent_domain, parent_state.head())
                {
                    let user_keys =
                        derive_user_blind_mailbox(parent_domain, &parent_secret, local_user);
                    let custodians = self
                        .discover_blind_drop_custodians_for_subscription(
                            user_keys.mailbox_id,
                            SUBSCRIBED_CUSTODIANS_PER_MAILBOX,
                            &live_subs,
                        )
                        .await;
                    add_mailbox_to_custodians(user_keys, custodians);
                }
            }

            // 2. Issued invitation claim mailboxes (inviter listens for offline invite claims).
            let dedicated_only = self.is_dedicated_only();
            for (claim_keys, anchor_eps) in self.active_issued_invitation_claim_mailboxes() {
                let mut targets = if dedicated_only {
                    self.dedicated_blind_endpoints_snapshot()
                } else {
                    anchor_eps
                };
                if targets.is_empty() && !dedicated_only {
                    targets = self
                        .discover_blind_drop_custodians_for_subscription(
                            claim_keys.mailbox_id,
                            SUBSCRIBED_CUSTODIANS_PER_MAILBOX,
                            &live_subs,
                        )
                        .await;
                }
                add_mailbox_to_custodians(claim_keys, targets);
            }

            // 3. Pending offline invitation reply mailboxes (invitee listens for inviter's admission).
            for (reply_keys, anchor_eps) in self.active_pending_invitation_reply_mailboxes() {
                let mut targets = if dedicated_only {
                    self.dedicated_blind_endpoints_snapshot()
                } else {
                    let mut list = anchor_eps;
                    for ep in self.dedicated_blind_endpoints_snapshot() {
                        if !list.contains(&ep) {
                            list.push(ep);
                        }
                    }
                    for ep in self.blind_anchors_snapshot() {
                        if !list.contains(&ep) {
                            list.push(ep);
                        }
                    }
                    list
                };
                if targets.is_empty() && !dedicated_only {
                    targets = self
                        .discover_blind_drop_custodians_for_subscription(
                            reply_keys.mailbox_id,
                            SUBSCRIBED_CUSTODIANS_PER_MAILBOX,
                            &live_subs,
                        )
                        .await;
                }
                add_mailbox_to_custodians(reply_keys, targets);
            }

            let to_connect: Vec<(EndpointId, Vec<BlindMailboxKeys>, BTreeSet<DropBucketId>)> = {
                let mut subs = self.drop_subscriptions.lock().await;
                subs.retain(|ep, sub| {
                    sub.alive.load(Ordering::Acquire)
                        && desired.get(ep).is_some_and(|want| {
                            want.len() == sub.buckets.len()
                                && want.keys().all(|k| sub.buckets.contains(k))
                        })
                });
                desired
                    .into_iter()
                    .filter(|(ep, _)| !subs.contains_key(ep))
                    .map(|(ep, map)| {
                        let set: BTreeSet<DropBucketId> = map.keys().copied().collect();
                        let list: Vec<BlindMailboxKeys> = map.into_values().collect();
                        (ep, list, set)
                    })
                    .collect()
            };

            let start_gen = *self.session_shutdown_tx.borrow();
            for (custodian, mailboxes, bucket_set) in to_connect {
                if !self.is_local_device_unlocked_and_active()
                    || *self.session_shutdown_tx.borrow() != start_gen
                {
                    break;
                }
                if let Ok((alive, handle)) = self
                    .subscribe_blind_drop_tracked(custodian, mailboxes)
                    .await
                {
                    let still_allowed = self.is_local_device_unlocked_and_active()
                        && *self.session_shutdown_tx.borrow() == start_gen
                        && (!self.is_dedicated_only()
                            || self
                                .dedicated_blind_endpoints_snapshot()
                                .contains(&custodian));
                    if still_allowed {
                        let mut subs = self.drop_subscriptions.lock().await;
                        subs.insert(
                            custodian,
                            ActiveDropSubscription {
                                buckets: bucket_set,
                                alive,
                                _handle: handle,
                            },
                        );
                    }
                }
            }
        })
    }

    /// Portable periodic background loop executing [`Self::run_drop_maintenance_tick`].
    pub async fn run_drop_maintenance_loop(self: Arc<Self>) {
        loop {
            self.node.env().sleep_ms(DROP_MAINTENANCE_INTERVAL_MS).await;
            self.run_drop_maintenance_tick().await;
        }
    }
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
