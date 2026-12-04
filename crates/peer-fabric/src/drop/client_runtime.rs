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
    BlindDropSubChallenge, BlindDropSubControlFrame, BlindDropSubReq, BlindMailboxKeys,
    BlindMailboxSubAuth, BlindPayloadV1, DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    DHT_DEFAULT_REPLICATION_K, DROP_MAINTENANCE_INTERVAL_MS, DropBucketId, DropBucketRange,
    DropBucketWatermark, DropCursorState, DropEnvelopeV1, DropPendingEntry, DropPutDecision,
    DropStreamFrame, DropSubscribeCursor, DropUserEnvelopeV1, MAX_CLIENT_BLIND_POW_BITS,
    MAX_PENDING_DEP_QUEUE, UserDropPayloadV1, blind_op_digest_drop_put, blind_op_digest_subscribe,
    derive_domain_blind_mailbox, derive_user_blind_mailbox, drop_cursor_kv_key,
    solve_first_write_pow, verify_drop_put_ack, verify_first_write_pow,
};
use crate::engine::{ActiveDropSubscription, FabricBucket, PREAMBLE_TIMEOUT_MS};
use crate::wire::{ConnectionPreambleV1, DropTtlMs, SPACEKERNEL_ALPN, StorageClass};

const MAX_POW_CACHE_ENTRIES: usize = 2_048;
const MAX_DEPOSITED_TRACKING_ENTRIES: usize = 8_192;
const DROP_SUB_CONTROL_CHANNEL_CAPACITY: usize = 32;
const MAX_RECENTLY_REMOVED_BUCKETS: usize = 512;
const COLD_PATROL_ITEM_READ_TIMEOUT_MS: u64 = 2_000;
/// Hard wall/monotonic total time budget for a single one-shot cold-domain BlindDrop pull.
pub const COLD_PATROL_PULL_TOTAL_TIMEOUT_MS: u64 = 10_000;
/// Hard per-pull item ceiling for a single one-shot cold-domain BlindDrop pull.
pub const MAX_COLD_PATROL_ITEMS_PER_PULL: usize = 256;

/// Control command dispatched to a live `BlindDrop::Subscribe` reader task to incrementally
/// add or remove mailbox buckets over the existing stream without reconnecting.
pub(crate) enum BlindDropSubControlCmd {
    AddBuckets {
        mailboxes: Vec<BlindMailboxKeys>,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::engine::FabricError>>,
    },
    RemoveBuckets {
        buckets: Vec<DropBucketId>,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::engine::FabricError>>,
    },
}

#[derive(Debug)]
enum UserPayloadApplyOutcome {
    Applied {
        made_progress: bool,
        target_domain: Option<AccessDomainId>,
    },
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
        let (_, _, handle) = self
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

    /// Performs a short-lived one-shot `BlindDrop::Subscribe` pull on `custodian` for `mailboxes`:
    /// reads `Hello` + backlog items up to each subscribed bucket's watermark within strict total
    /// time and item budgets, immediately closes the stream and connection, NEVER registers in
    /// `drop_subscriptions`, and returns the set of domains that admitted genuinely new records or
    /// controls.
    pub(crate) async fn pull_blind_drop_once(
        &self,
        custodian: EndpointId,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<BTreeSet<AccessDomainId>, crate::engine::FabricError> {
        if mailboxes.is_empty() || !self.is_local_device_unlocked_and_active() {
            return Ok(BTreeSet::new());
        }
        let start_gen = *self.session_shutdown_tx.borrow();
        let env_deadline_ms = self
            .node
            .env()
            .monotonic_ms()
            .saturating_add(COLD_PATROL_PULL_TOTAL_TIMEOUT_MS);
        #[cfg(not(target_arch = "wasm32"))]
        let wall_deadline = tokio::time::Instant::now()
            + std::time::Duration::from_millis(COLD_PATROL_PULL_TOTAL_TIMEOUT_MS);

        let remaining_budget_ms = || -> u64 {
            let env_rem = env_deadline_ms.saturating_sub(self.node.env().monotonic_ms());
            #[cfg(not(target_arch = "wasm32"))]
            {
                let wall_rem = u64::try_from(
                    wall_deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .as_millis(),
                )
                .unwrap_or(u64::MAX);
                env_rem.min(wall_rem)
            }
            #[cfg(target_arch = "wasm32")]
            {
                env_rem
            }
        };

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

        let challenge_timeout = remaining_budget_ms().min(PREAMBLE_TIMEOUT_MS);
        if challenge_timeout == 0 {
            stream.close().await;
            conn.close().await;
            return Ok(BTreeSet::new());
        }
        let challenge_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), challenge_timeout)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "blind drop one-shot closed before challenge".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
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
        let send_timeout = remaining_budget_ms().min(PREAMBLE_TIMEOUT_MS);
        if send_timeout == 0 {
            stream.close().await;
            conn.close().await;
            return Ok(BTreeSet::new());
        }
        if let Err(err) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                send_timeout,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }

        let hello_timeout = remaining_budget_ms().min(PREAMBLE_TIMEOUT_MS);
        if hello_timeout == 0 {
            stream.close().await;
            conn.close().await;
            return Ok(BTreeSet::new());
        }
        let hello_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), hello_timeout)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(crate::engine::FabricError::Transport(
                    "drop one-shot closed before hello".into(),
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
        let (custodian_boot_epoch, watermarks) = match hello {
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
                (custodian_boot_epoch, watermarks)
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

        let mut remaining: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        let mut seen_watermarks: BTreeSet<DropBucketId> = BTreeSet::new();
        for wm in &watermarks {
            if !subscribed_set.contains(&wm.bucket) || !seen_watermarks.insert(wm.bucket) {
                continue;
            }
            if let DropBucketRange::Retained { latest, .. } = wm.range {
                let cursor_seq = self
                    .drop_cursor(custodian, wm.bucket)
                    .map_or(0, DropCursorState::last_seq);
                if latest.get() > cursor_seq {
                    remaining.insert(wm.bucket, latest.get());
                }
            }
        }

        let mut last_seen_seq: BTreeMap<DropBucketId, u64> = BTreeMap::new();
        let mut progressed_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        let mut items_read = 0usize;
        while !remaining.is_empty() && items_read < MAX_COLD_PATROL_ITEMS_PER_PULL {
            if !self.is_local_device_unlocked_and_active()
                || *self.session_shutdown_tx.borrow() != start_gen
            {
                break;
            }
            let budget_ms = remaining_budget_ms();
            if budget_ms == 0 {
                break;
            }
            let frame_timeout_ms = budget_ms.min(COLD_PATROL_ITEM_READ_TIMEOUT_MS);
            let Ok(Some(bytes)) = self
                .recv_frame_timed_ms(stream.as_ref(), frame_timeout_ms)
                .await
            else {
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
            let Some(&target_seq) = remaining.get(&bucket) else {
                break;
            };
            if last_seen_seq
                .get(&bucket)
                .is_some_and(|&prev| seq.get() <= prev)
            {
                break;
            }
            last_seen_seq.insert(bucket, seq.get());
            items_read = items_read.saturating_add(1);
            let Some(keys) = mailbox_map.get(&bucket) else {
                break;
            };
            match Box::pin(self.handle_inbound_blind_envelope_counted(
                custodian,
                custodian_boot_epoch,
                bucket,
                seq,
                keys,
                *envelope,
                false,
            ))
            .await
            {
                Ok(found) => progressed_domains.extend(found),
                Err(_) => break,
            }
            if seq.get() >= target_seq {
                remaining.remove(&bucket);
            }
        }

        stream.close().await;
        conn.close().await;
        Ok(progressed_domains)
    }

    async fn subscribe_blind_drop_tracked(
        self: &Arc<Self>,
        custodian: EndpointId,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<
        (
            Arc<AtomicBool>,
            tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
            AbortOnDropHandle<()>,
        ),
        crate::engine::FabricError,
    > {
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
        let challenge_nonce = challenge.nonce;

        // 2. Sign read proofs for every mailbox against `challenge_nonce`.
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
                if let Some(auth) = BlindMailboxSubAuth::sign(keys, challenge_nonce, cursor) {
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
            self.build_blind_admission_credential(custodian, challenge_nonce, op_digest);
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
        let mut custodian_boot_epoch = match hello {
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
        let (control_tx, mut control_rx) =
            tokio::sync::mpsc::channel(DROP_SUB_CONTROL_CHANNEL_CAPACITY);
        let mut shutdown_rx = self.session_shutdown_tx.subscribe();
        let start_shutdown_gen = *shutdown_rx.borrow();
        let handle = AbortOnDropHandle::new(spawn(async move {
            let mut recently_removed: BTreeSet<DropBucketId> = BTreeSet::new();
            let mut control_open = true;
            let mut recv_fut = stream.recv_frame();
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() != start_shutdown_gen {
                            break;
                        }
                    }
                    maybe_cmd = control_rx.recv(), if control_open => {
                        let Some(cmd) = maybe_cmd else {
                            control_open = false;
                            continue;
                        };
                        let Some(fabric) = fabric_weak.upgrade() else {
                            break;
                        };
                        match cmd {
                            BlindDropSubControlCmd::AddBuckets { mailboxes, reply } => {
                                let mut new_entries = Vec::new();
                                let mut invalid = false;
                                for keys in mailboxes {
                                    if keys.read_sk.is_none() {
                                        invalid = true;
                                        break;
                                    }
                                    if !mailbox_map.contains_key(&keys.mailbox_id) {
                                        new_entries.push(keys);
                                    }
                                }
                                if invalid
                                    || mailbox_map
                                        .len()
                                        .saturating_add(new_entries.len())
                                        > crate::wire::MAX_DROP_BUCKETS_PER_STREAM
                                {
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "caller may have timed out waiting for incremental reply"
                                    )]
                                    let _ = reply.send(Err(crate::engine::FabricError::Unauthorized));
                                    continue;
                                }
                                if new_entries.is_empty() {
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "caller may have timed out waiting for incremental reply"
                                    )]
                                    let _ = reply.send(Ok(()));
                                    continue;
                                }
                                let signed_batch: Result<
                                    (Vec<DropSubscribeCursor>, Vec<BlindMailboxSubAuth>),
                                    crate::engine::FabricError,
                                > = {
                                    let st = fabric.drop.lock().map_err(|_| {
                                        crate::engine::FabricError::Transport(
                                            "drop lock poisoned".into(),
                                        )
                                    });
                                    match st {
                                        Ok(st) => {
                                            let mut subs = Vec::with_capacity(new_entries.len());
                                            let mut auths = Vec::with_capacity(new_entries.len());
                                            let mut ok = true;
                                            for keys in &new_entries {
                                                let cursor = st
                                                    .cursors
                                                    .get(&(custodian, keys.mailbox_id))
                                                    .copied()
                                                    .unwrap_or_default();
                                                if let Some(auth) = BlindMailboxSubAuth::sign(
                                                    keys,
                                                    challenge_nonce,
                                                    cursor,
                                                ) {
                                                    subs.push(DropSubscribeCursor {
                                                        bucket: keys.mailbox_id,
                                                        cursor,
                                                    });
                                                    auths.push(auth);
                                                } else {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                            if ok {
                                                Ok((subs, auths))
                                            } else {
                                                Err(crate::engine::FabricError::Unauthorized)
                                            }
                                        }
                                        Err(e) => Err(e),
                                    }
                                };
                                let (subscriptions, auths) = match signed_batch {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have timed out waiting for incremental reply"
                                        )]
                                        let _ = reply.send(Err(err));
                                        continue;
                                    }
                                };
                                let added_ids: Vec<DropBucketId> =
                                    new_entries.iter().map(|k| k.mailbox_id).collect();
                                for keys in new_entries {
                                    recently_removed.remove(&keys.mailbox_id);
                                    mailbox_map.insert(keys.mailbox_id, keys);
                                }
                                let ctrl_frame = BlindDropSubControlFrame::AddBuckets {
                                    subscriptions,
                                    auths,
                                };
                                match fabric
                                    .send_frame_timed(
                                        stream.as_ref(),
                                        Bytes::from(ctrl_frame.to_canonical_bytes()),
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have timed out waiting for incremental reply"
                                        )]
                                        let _ = reply.send(Ok(()));
                                    }
                                    Err(err) => {
                                        for id in added_ids {
                                            mailbox_map.remove(&id);
                                        }
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have timed out waiting for incremental reply"
                                        )]
                                        let _ = reply.send(Err(err));
                                        break;
                                    }
                                }
                            }
                            BlindDropSubControlCmd::RemoveBuckets { buckets, reply } => {
                                let to_remove: Vec<DropBucketId> = buckets
                                    .into_iter()
                                    .filter(|b| mailbox_map.contains_key(b))
                                    .collect::<BTreeSet<_>>()
                                    .into_iter()
                                    .collect();
                                if to_remove.is_empty() {
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "caller may have timed out waiting for incremental reply"
                                    )]
                                    let _ = reply.send(Ok(()));
                                    continue;
                                }
                                let ctrl_frame = BlindDropSubControlFrame::RemoveBuckets {
                                    buckets: to_remove.clone(),
                                };
                                match fabric
                                    .send_frame_timed(
                                        stream.as_ref(),
                                        Bytes::from(ctrl_frame.to_canonical_bytes()),
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        if recently_removed.len() >= MAX_RECENTLY_REMOVED_BUCKETS {
                                            recently_removed.clear();
                                        }
                                        for id in to_remove {
                                            mailbox_map.remove(&id);
                                            recently_removed.insert(id);
                                        }
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have timed out waiting for incremental reply"
                                        )]
                                        let _ = reply.send(Ok(()));
                                        if mailbox_map.is_empty() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "caller may have timed out waiting for incremental reply"
                                        )]
                                        let _ = reply.send(Err(err));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    recv_res = &mut recv_fut => {
                        let Ok(Some(bytes)) = recv_res else {
                            break;
                        };
                        let Some(fabric) = fabric_weak.upgrade() else {
                            break;
                        };
                        match DropStreamFrame::from_canonical_bytes(&bytes) {
                            Ok(DropStreamFrame::Hello {
                                custodian_boot_epoch: next_epoch,
                                watermarks,
                            }) => {
                                custodian_boot_epoch = next_epoch;
                                let current_set: BTreeSet<DropBucketId> =
                                    mailbox_map.keys().copied().collect();
                                if Box::pin(fabric.process_drop_hello(
                                    custodian,
                                    custodian_boot_epoch,
                                    &watermarks,
                                    &current_set,
                                ))
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(DropStreamFrame::Item {
                                bucket,
                                seq,
                                envelope,
                            }) => {
                                if let Some(keys) = mailbox_map.get(&bucket) {
                                    match Box::pin(fabric.handle_inbound_blind_envelope_counted(
                                        custodian,
                                        custodian_boot_epoch,
                                        bucket,
                                        seq,
                                        keys,
                                        *envelope,
                                        true,
                                    ))
                                    .await
                                    {
                                        Ok(progressed_domains) => {
                                            for dom in progressed_domains {
                                                #[expect(
                                                    clippy::let_underscore_must_use,
                                                    reason = "best-effort domain LRU refresh after admitting live blind drop item"
                                                )]
                                                let _ = fabric
                                                    .record_domain_activity_and_reconcile(
                                                        dom,
                                                        crate::hot_cold::DropReconcileMode::SpawnOnChange,
                                                    )
                                                    .await;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                } else if !recently_removed.contains(&bucket) {
                                    break;
                                }
                            }
                            Ok(DropStreamFrame::Unauthorized) | Err(_) => {
                                break;
                            }
                        }
                        recv_fut = stream.recv_frame();
                    }
                }
            }
            drop(recv_fut);
            stream.close().await;
            conn.close().await;
            alive_task.store(false, Ordering::Release);
        }));
        Ok((alive, control_tx, handle))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries inbound custodian envelope metadata and live vs one-shot reconcile mode"
    )]
    async fn handle_inbound_blind_envelope_counted(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        keys: &BlindMailboxKeys,
        envelope: BlindCipherEnvelopeV1,
        trigger_bg_reconcile: bool,
    ) -> Result<BTreeSet<AccessDomainId>, crate::engine::FabricError> {
        let payload = match envelope.open(keys) {
            Ok(p) => p,
            Err(_) => {
                // Deterministically corrupted/mismatched outer AEAD frame -> advance cursor without HOL stall.
                let _recv_gate = self.drop_recv_gate.lock().await;
                let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
                if prev.boot_epoch() == Some(custodian_boot_epoch) && seq.get() <= prev.last_seq() {
                    return Ok(BTreeSet::new());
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
                return Ok(BTreeSet::new());
            }
        };

        match payload {
            BlindPayloadV1::DropEnvelope(drop_env) => {
                Box::pin(self.handle_inbound_drop_item_counted(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    *drop_env,
                    trigger_bg_reconcile,
                ))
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
                .await?;
                Ok(BTreeSet::new())
            }
            BlindPayloadV1::InviteAdmission(admission) => {
                self.handle_inbound_offline_invite_admission(
                    custodian,
                    custodian_boot_epoch,
                    bucket,
                    seq,
                    *admission,
                )
                .await?;
                Ok(BTreeSet::new())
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
                    let already_has = self
                        .node
                        .domain_state(*child_domain)?
                        .is_some_and(|st| st.has_control(dc.control_id()));
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            if !already_has {
                                made_progress = true;
                            }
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
                self.post_domain_control_refresh(*child_domain, benign_drain)
                    .await;
                let target_dom = *child_domain;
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
                    made_progress,
                    target_domain: Some(target_dom),
                })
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
                    target_domain: None,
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
                    let already_has = self
                        .node
                        .domain_state(*domain)?
                        .is_some_and(|st| st.has_control(dc.control_id()));
                    match self.node.apply_domain_control(dc.clone()).await {
                        Ok(head) => {
                            if !already_has {
                                made_progress = true;
                            }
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
                let target_dom = *domain;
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
                    made_progress,
                    target_domain: Some(target_dom),
                })
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn handle_inbound_drop_item(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        envelope: DropEnvelopeV1,
    ) -> Result<(), crate::engine::FabricError> {
        let _ = Box::pin(self.handle_inbound_drop_item_counted(
            custodian,
            custodian_boot_epoch,
            bucket,
            seq,
            envelope,
            true,
        ))
        .await?;
        Ok(())
    }

    pub(super) async fn handle_inbound_drop_item_counted(
        &self,
        custodian: EndpointId,
        custodian_boot_epoch: NonZeroU64,
        bucket: DropBucketId,
        seq: NonZeroU64,
        envelope: DropEnvelopeV1,
        trigger_bg_reconcile: bool,
    ) -> Result<BTreeSet<AccessDomainId>, crate::engine::FabricError> {
        let _recv_gate = self.drop_recv_gate.lock().await;

        let prev = self.drop_cursor(custodian, bucket).unwrap_or_default();
        let prev_last_seq = prev.last_seq();
        let prev_boot_epoch = prev.boot_epoch();
        if prev_boot_epoch == Some(custodian_boot_epoch) && seq.get() <= prev_last_seq {
            return Ok(BTreeSet::new());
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
        let mut progressed_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
        match envelope {
            DropEnvelopeV1::DomainRecord(rec) => {
                let dom = rec.context.domain;
                let obj = rec.context.object;
                let already_known = self.node.has_record_async(dom, rec.record_id()).await?;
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
                if let node_substrate::AcceptOutcome::Admitted {
                    record_id,
                    is_genesis_idempotent_replay,
                    ..
                } = outcome
                {
                    if !already_known && !is_genesis_idempotent_replay {
                        made_progress = true;
                        progressed_domains.insert(dom);
                    }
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
                let already_known = self
                    .node
                    .domain_state(dom)?
                    .is_some_and(|st| st.has_control(dc.control_id()));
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
                        if !already_known {
                            made_progress = true;
                            progressed_domains.insert(dom);
                            trigger_sub_reconcile = true;
                        }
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
                        target_domain,
                    } => {
                        made_progress = prog;
                        if prog {
                            trigger_sub_reconcile = true;
                            if let Some(td) = target_domain {
                                progressed_domains.insert(td);
                            }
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
            let (_, drained_domains) = self.drain_pending_dependencies_unlocked().await?;
            progressed_domains.extend(drained_domains);
        }
        drop(_recv_gate);

        if trigger_bg_reconcile
            && trigger_sub_reconcile
            && let Some(fabric) = self.weak_self().upgrade()
        {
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
                if let Ok(did_progress) = self.sync_with_peer_counted(peer, domain).await {
                    synced_any = true;
                    if did_progress {
                        progressed_domains.insert(domain);
                    }
                }
            }
            if synced_any {
                self.clear_drop_gap_sync_domain(domain).await?;
            }
        }
        Ok(progressed_domains)
    }

    /// Re-enters causal record / control / user-drop admission for all durably staged
    /// `PendingDependency` items in a fixed-point loop until no more dependencies unblock
    /// (supports reverse chains up to `MAX_PENDING_DEP_QUEUE`).
    pub async fn drain_pending_dependencies(&self) -> Result<usize, crate::engine::FabricError> {
        let (admitted_total, progressed_domains) = {
            let _recv_gate = self.drop_recv_gate.lock().await;
            self.drain_pending_dependencies_unlocked().await?
        };
        for dom in progressed_domains {
            let drop_mode = if self.has_blind_drop_targets() {
                crate::hot_cold::DropReconcileMode::SpawnOnChange
            } else {
                crate::hot_cold::DropReconcileMode::None
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort domain LRU refresh after draining pending Drop dependencies"
            )]
            let _ = self
                .record_domain_activity_and_reconcile(dom, drop_mode)
                .await;
        }
        Ok(admitted_total)
    }

    async fn drain_pending_dependencies_unlocked(
        &self,
    ) -> Result<(usize, BTreeSet<AccessDomainId>), crate::engine::FabricError> {
        let mut admitted_total: usize = 0;
        let mut progressed_domains: BTreeSet<AccessDomainId> = BTreeSet::new();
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
                        let already_known =
                            self.node.has_record_async(dom, rec.record_id()).await?;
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
                            node_substrate::AcceptOutcome::Admitted {
                                record_id,
                                is_genesis_idempotent_replay,
                                ..
                            } => {
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                progressed = true;
                                admitted_total = admitted_total.saturating_add(1);
                                if !already_known && !is_genesis_idempotent_replay {
                                    progressed_domains.insert(dom);
                                }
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
                        let already_known = self
                            .node
                            .domain_state(dom)?
                            .is_some_and(|st| st.has_control(dc.control_id()));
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
                                if !already_known {
                                    progressed_domains.insert(dom);
                                }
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
                            UserPayloadApplyOutcome::Applied {
                                made_progress,
                                target_domain,
                            } => {
                                self.node.fabric_kv().commit(vec![del_op]).await?;
                                if let Ok(mut st) = self.drop.lock() {
                                    st.pending_deps.remove(&entry.item_id);
                                }
                                if made_progress {
                                    progressed = true;
                                    admitted_total = admitted_total.saturating_add(1);
                                    if let Some(td) = target_domain {
                                        progressed_domains.insert(td);
                                    }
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
        Ok((admitted_total, progressed_domains))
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
        if self.is_local_device_unlocked_and_active() {
            let _ = self.run_cold_domain_patrol_tick().await;
        }
    }

    async fn await_drop_sub_control_timeout<T>(
        &self,
        fut: impl std::future::Future<Output = T>,
    ) -> Result<T, crate::engine::FabricError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            tokio::time::timeout(std::time::Duration::from_millis(PREAMBLE_TIMEOUT_MS), fut)
                .await
                .map_err(|_| {
                    crate::engine::FabricError::Transport(
                        "drop subscribe control command timed out".into(),
                    )
                })
        }
        #[cfg(target_arch = "wasm32")]
        {
            let env = self.node.env();
            tokio::select! {
                res = fut => Ok(res),
                () = env.sleep_ms(PREAMBLE_TIMEOUT_MS) => {
                    Err(crate::engine::FabricError::Transport(
                        "drop subscribe control command timed out".into(),
                    ))
                }
            }
        }
    }

    async fn send_drop_sub_add(
        &self,
        control_tx: &tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
        mailboxes: Vec<BlindMailboxKeys>,
    ) -> Result<(), crate::engine::FabricError> {
        if mailboxes.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.await_drop_sub_control_timeout(control_tx.send(BlindDropSubControlCmd::AddBuckets {
            mailboxes,
            reply: reply_tx,
        }))
        .await?
        .map_err(|_| {
            crate::engine::FabricError::Transport("drop subscribe control channel closed".into())
        })?;
        self.await_drop_sub_control_timeout(reply_rx)
            .await?
            .map_err(|_| {
                crate::engine::FabricError::Transport("drop subscribe control reply dropped".into())
            })?
    }

    async fn send_drop_sub_remove(
        &self,
        control_tx: &tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
        buckets: Vec<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        if buckets.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.await_drop_sub_control_timeout(control_tx.send(
            BlindDropSubControlCmd::RemoveBuckets {
                buckets,
                reply: reply_tx,
            },
        ))
        .await?
        .map_err(|_| {
            crate::engine::FabricError::Transport("drop subscribe control channel closed".into())
        })?;
        self.await_drop_sub_control_timeout(reply_rx)
            .await?
            .map_err(|_| {
                crate::engine::FabricError::Transport("drop subscribe control reply dropped".into())
            })?
    }

    async fn apply_incremental_drop_sub_update(
        &self,
        control_tx: &tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
        current_count: usize,
        mut to_add: Vec<BlindMailboxKeys>,
        to_remove: Vec<DropBucketId>,
    ) -> Result<(), crate::engine::FabricError> {
        let cap = crate::wire::MAX_DROP_BUCKETS_PER_STREAM;
        if current_count.saturating_add(to_add.len()) <= cap {
            self.send_drop_sub_add(control_tx, to_add).await?;
            self.send_drop_sub_remove(control_tx, to_remove).await?;
            return Ok(());
        }
        // When near `MAX_DROP_BUCKETS_PER_STREAM`, remove excess old buckets BEFORE adding new
        // ones while keeping at least 1 bucket registered so the custodian never closes an
        // instantaneously-empty stream mid-swap.
        let keep_one_during_swap = to_remove.len() == current_count && !to_add.is_empty();
        if keep_one_during_swap {
            let last_old = to_remove[to_remove.len() - 1];
            if to_remove.len() > 1 {
                self.send_drop_sub_remove(control_tx, to_remove[..to_remove.len() - 1].to_vec())
                    .await?;
            }
            let held_back_new = if to_add.len() == cap {
                to_add.pop()
            } else {
                None
            };
            self.send_drop_sub_add(control_tx, to_add).await?;
            self.send_drop_sub_remove(control_tx, vec![last_old])
                .await?;
            if let Some(final_new) = held_back_new {
                self.send_drop_sub_add(control_tx, vec![final_new]).await?;
            }
        } else {
            self.send_drop_sub_remove(control_tx, to_remove).await?;
            self.send_drop_sub_add(control_tx, to_add).await?;
        }
        Ok(())
    }

    pub(crate) fn reconcile_drop_subscriptions(
        self: &Arc<Self>,
    ) -> crate::facade::FabricFuture<'_, ()> {
        Box::pin(async move {
            let _reconcile_guard = self.drop_reconcile_gate.lock().await;
            let start_gen = *self.session_shutdown_tx.borrow();
            if !self.is_local_device_unlocked_and_active() {
                return;
            }
            let Ok(local_dev) = self.node.local_device() else {
                return;
            };
            let local_user = local_dev.user_id();
            let Ok((hot_domains, _)) = self.compute_hot_cold_sets() else {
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

            // 1. HOT domain sync & user inbox mailboxes only (cold domains keep 0 persistent
            //    BlindDrop subscriptions; Personal domain is always pinned inside `hot_domains`).
            for domain in hot_domains {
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

            if !self.is_local_device_unlocked_and_active()
                || *self.session_shutdown_tx.borrow() != start_gen
            {
                return;
            }
            let dedicated_set: BTreeSet<EndpointId> = if self.is_dedicated_only() {
                self.dedicated_blind_endpoints_snapshot()
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
            let current_dedicated_only = self.is_dedicated_only();

            type IncrementalPlan = (
                EndpointId,
                Arc<AtomicBool>,
                tokio::sync::mpsc::Sender<BlindDropSubControlCmd>,
                usize,
                Vec<BlindMailboxKeys>,
                Vec<DropBucketId>,
                BTreeMap<DropBucketId, BlindMailboxKeys>,
            );
            let mut incremental_updates: Vec<IncrementalPlan> = Vec::new();
            let mut to_connect: Vec<(EndpointId, Vec<BlindMailboxKeys>, BTreeSet<DropBucketId>)> =
                Vec::new();

            {
                let mut subs = self.drop_subscriptions.lock().await;
                subs.retain(|ep, sub| {
                    let allowed = !current_dedicated_only || dedicated_set.contains(ep);
                    allowed
                        && sub.alive.load(Ordering::Acquire)
                        && desired.get(ep).is_some_and(|want| !want.is_empty())
                });
                for (ep, want_map) in desired {
                    if want_map.is_empty()
                        || (current_dedicated_only && !dedicated_set.contains(&ep))
                    {
                        continue;
                    }
                    if let Some(existing) = subs.get(&ep) {
                        let to_add: Vec<BlindMailboxKeys> = want_map
                            .iter()
                            .filter(|(id, _)| !existing.buckets.contains(*id))
                            .map(|(_, keys)| keys.clone())
                            .collect();
                        let to_remove: Vec<DropBucketId> = existing
                            .buckets
                            .iter()
                            .copied()
                            .filter(|id| !want_map.contains_key(id))
                            .collect();
                        if !to_add.is_empty() || !to_remove.is_empty() {
                            incremental_updates.push((
                                ep,
                                Arc::clone(&existing.alive),
                                existing.control_tx.clone(),
                                existing.buckets.len(),
                                to_add,
                                to_remove,
                                want_map,
                            ));
                        }
                    } else {
                        let set: BTreeSet<DropBucketId> = want_map.keys().copied().collect();
                        let list: Vec<BlindMailboxKeys> = want_map.into_values().collect();
                        to_connect.push((ep, list, set));
                    }
                }
            }

            // Apply incremental AddBuckets/RemoveBuckets over existing live streams (ZERO reconnect).
            for (custodian, expected_alive, control_tx, cur_len, to_add, to_remove, want_map) in
                incremental_updates
            {
                if !self.is_local_device_unlocked_and_active()
                    || *self.session_shutdown_tx.borrow() != start_gen
                {
                    break;
                }
                let still_allowed = !self.is_dedicated_only()
                    || self
                        .dedicated_blind_endpoints_snapshot()
                        .contains(&custodian);
                if !still_allowed {
                    let mut subs = self.drop_subscriptions.lock().await;
                    subs.remove(&custodian);
                    continue;
                }
                if self
                    .apply_incremental_drop_sub_update(&control_tx, cur_len, to_add, to_remove)
                    .await
                    .is_ok()
                {
                    let still_ok = self.is_local_device_unlocked_and_active()
                        && *self.session_shutdown_tx.borrow() == start_gen
                        && (!self.is_dedicated_only()
                            || self
                                .dedicated_blind_endpoints_snapshot()
                                .contains(&custodian));
                    let mut subs = self.drop_subscriptions.lock().await;
                    if !still_ok {
                        subs.remove(&custodian);
                    } else if let Some(sub) = subs.get_mut(&custodian)
                        && Arc::ptr_eq(&sub.alive, &expected_alive)
                    {
                        sub.buckets = want_map.keys().copied().collect();
                    }
                } else {
                    {
                        let mut subs = self.drop_subscriptions.lock().await;
                        if subs
                            .get(&custodian)
                            .is_some_and(|s| Arc::ptr_eq(&s.alive, &expected_alive))
                        {
                            subs.remove(&custodian);
                        }
                    }
                    let set: BTreeSet<DropBucketId> = want_map.keys().copied().collect();
                    let list: Vec<BlindMailboxKeys> = want_map.into_values().collect();
                    to_connect.push((custodian, list, set));
                }
            }

            for (custodian, mailboxes, bucket_set) in to_connect {
                if !self.is_local_device_unlocked_and_active()
                    || *self.session_shutdown_tx.borrow() != start_gen
                {
                    break;
                }
                if let Ok((alive, control_tx, handle)) = self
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
                                control_tx,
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
