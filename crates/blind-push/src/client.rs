//! Cross-platform Push Client ECS component (`PushClientComponent`, compiles on desktop, mobile,
//! and `wasm32`).
//!
//! Security and routing invariants:
//! - Single active Push Agent model: an explicitly configured `custom_agent` takes precedence over
//!   public directory agents and NEVER silently falls back to public directory agents on failure.
//! - When `fabric.blind_client_routing_policy().dedicated_only == true` and no `custom_agent` is
//!   configured, fails closed (`PushClientError::DedicatedOnlyBlocked`) and NEVER contacts public
//!   directory Push Agents.
//! - Excludes muted `AccessDomainId`s, excludes `is_personal == true` domains when registering
//!   against any third-party/public Push Agent unless `allow_personal_on_third_party == true`, and
//!   NEVER leaks private `dedicated_nodes` `EndpointId`s in `custodian_hints` to third-party agents.
//! - Preserves `activity_tick` descending order from `FabricNode::list_active_domain_notify_watches`
//!   and truncates cleanly to the active agent's mailbox quota.
//! - Verifies the server's advertised VAPID public key via `QueryCaps` before registering with an
//!   unverified agent/key, re-checks `vapid_public_key` on `Registered`, and sends a best-effort
//!   `Unregister` if a server returns a mismatched key during `Register`.
//! - Serializes `sync_registration()` and `unregister()` transitions through an async gate and
//!   enforces `EnvPort::sleep_ms` timeouts on every stream send/recv across all platforms.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::{AccessDomainId, EndpointId, EnvPort, NodeError, WireValue};
use peer_fabric::{
    BlindAccessTokenPair, BlindAdmissionCredentialV1, DHT_DEFAULT_REPLICATION_K, DropBucketId,
    DropSubDeliveryMode, FabricError, FabricNode, MAX_CLIENT_BLIND_POW_BITS,
};

use crate::store::{
    StoredPushClientState, ensure_push_storage_version, load_push_client_state,
    save_push_client_state,
};
use crate::wire::{
    BlindPushChallengeV1, BlindPushRpcReq, BlindPushRpcResp, MAX_BLIND_PUSH_RPC_FRAME_BYTES,
    MAX_PUSH_CUSTODIAN_HINTS, MAX_PUSH_INLINE_ENVELOPE_BYTES, MAX_PUSH_WATCHES_PER_REG,
    PrivatePushAgentInvite, PublicPushAgentRecord, PushAgentMode, PushDeliveryTargetV1,
    PushMailboxWatchV1, PushRejectReason, blind_push_service_channel_name, push_register_op_digest,
    push_unregister_op_digest, solve_push_pow,
};

/// Default per-frame stream I/O timeout for Push Client RPCs (`15s` via `EnvPort::sleep_ms`).
pub const DEFAULT_PUSH_CLIENT_RPC_TIMEOUT_MS: u64 = 15_000;

/// Lightweight cross-target (`Send + Sync`, zero-`tokio`) async mutex serializing client RPC
/// state transitions across desktop, mobile, and `wasm32`.
#[derive(Default)]
struct AsyncGate {
    state: Mutex<AsyncGateState>,
}

#[derive(Default)]
struct AsyncGateState {
    locked: bool,
    waiters: Vec<Waker>,
}

struct AsyncGateGuard<'a> {
    gate: &'a AsyncGate,
}

impl Drop for AsyncGateGuard<'_> {
    fn drop(&mut self) {
        let waiters = if let Ok(mut st) = self.gate.state.lock() {
            st.locked = false;
            std::mem::take(&mut st.waiters)
        } else {
            Vec::new()
        };
        for w in waiters {
            w.wake();
        }
    }
}

impl AsyncGate {
    fn lock(&self) -> impl Future<Output = AsyncGateGuard<'_>> {
        std::future::poll_fn(|cx: &mut Context<'_>| {
            let Ok(mut st) = self.state.lock() else {
                return Poll::Ready(AsyncGateGuard { gate: self });
            };
            if !st.locked {
                st.locked = true;
                return Poll::Ready(AsyncGateGuard { gate: self });
            }
            if !st.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                st.waiters.push(cx.waker().clone());
            }
            Poll::Pending
        })
    }
}

/// Runs `fut` bounded by `env.sleep_ms(timeout_ms)` on all targets (deterministic under
/// `DeterministicEnv` and runtime-agnostic on `wasm32`, Android, iOS, and desktop).
async fn with_env_timeout<T, F>(fut: F, env: &dyn EnvPort, timeout_ms: u64) -> Option<T>
where
    F: Future<Output = T>,
{
    let mut fut = pin!(fut);
    let mut timer = env.sleep_ms(timeout_ms);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(val) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(val));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// Configuration for [`PushClientComponent`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PushClientConfig {
    pub enabled: bool,
    pub preview_enabled: bool,
    /// When `false` (default), domains with `is_personal == true` are never registered with a
    /// third-party or public Push Agent.
    pub allow_personal_on_third_party: bool,
    pub muted_domains: BTreeSet<AccessDomainId>,
    /// Explicitly configured custom/private Push Agent (takes strict precedence; never silently
    /// falls back to `public_directory_agents` on error).
    pub custom_agent: Option<PrivatePushAgentInvite>,
    /// Token-free public Push Agents discovered from the directory snapshot.
    pub public_directory_agents: Vec<PublicPushAgentRecord>,
    /// Web Push / UnifiedPush subscription target to register.
    pub delivery_target: Option<PushDeliveryTargetV1>,
    /// Client-side mailbox cap override (clamped to server capability and protocol cap).
    pub max_mailboxes: Option<u16>,
}

/// Capabilities returned by `PushClientComponent::query_caps`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PushAgentCapabilities {
    pub mode: PushAgentMode,
    pub vapid_public_key: [u8; 65],
    pub max_mailboxes_per_client: u16,
    pub allows_preview: bool,
}

/// Observable status of [`PushClientComponent`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PushClientStatus {
    #[default]
    Disabled,
    Unconfigured,
    BlockedByDedicatedOnly,
    Registered {
        agent_endpoint: EndpointId,
        vapid_public_key: [u8; 65],
        lease_expires_at_wall_ms: u64,
        accepted_mailbox_count: usize,
        truncated_count: u32,
        revision: u64,
    },
    Unregistered {
        agent_endpoint: EndpointId,
        revision: u64,
    },
    Rejected {
        agent_endpoint: EndpointId,
        reason: PushRejectReason,
    },
    VapidMismatch {
        agent_endpoint: EndpointId,
    },
    Failed {
        agent_endpoint: EndpointId,
        message: String,
    },
}

/// Errors raised by [`PushClientComponent`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushClientError {
    Disabled,
    MissingDeliveryTarget,
    NoPushAgentAvailable,
    DedicatedOnlyBlocked,
    VapidKeyMismatch,
    ExcessivePowRequired(u8),
    Timeout,
    Rejected(PushRejectReason),
    Node(NodeError),
    Fabric(FabricError),
    Protocol(String),
}

impl From<NodeError> for PushClientError {
    fn from(value: NodeError) -> Self {
        Self::Node(value)
    }
}

impl From<FabricError> for PushClientError {
    fn from(value: FabricError) -> Self {
        Self::Fabric(value)
    }
}

impl fmt::Display for PushClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PushClientError {}

#[derive(Clone)]
struct SelectedPushAgent {
    record: PublicPushAgentRecord,
    token: Option<BlindAccessTokenPair>,
    is_custom: bool,
}

/// Collected notification watches and custodian hints prepared for one registration sync.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollectedPushWatches {
    pub watches: Vec<PushMailboxWatchV1>,
    pub custodian_hints: Vec<EndpointId>,
    pub included_domains: Vec<AccessDomainId>,
    pub excluded_personal_count: usize,
    pub excluded_muted_count: usize,
}

/// Cross-platform Push Client component coordinating single-agent registration over `"blind-push/v1"`.
pub struct PushClientComponent {
    fabric: Arc<FabricNode>,
    inner: Mutex<PushClientInner>,
    rpc_gate: AsyncGate,
    rpc_timeout_ms: u64,
}

struct PushClientInner {
    config: PushClientConfig,
    status: PushClientStatus,
}

impl PushClientComponent {
    pub fn new(fabric: Arc<FabricNode>, config: PushClientConfig) -> Self {
        Self::with_rpc_timeout_ms(fabric, config, DEFAULT_PUSH_CLIENT_RPC_TIMEOUT_MS)
    }

    pub fn with_rpc_timeout_ms(
        fabric: Arc<FabricNode>,
        config: PushClientConfig,
        rpc_timeout_ms: u64,
    ) -> Self {
        let initial_status = if config.enabled {
            PushClientStatus::Unconfigured
        } else {
            PushClientStatus::Disabled
        };
        Self {
            fabric,
            inner: Mutex::new(PushClientInner {
                config,
                status: initial_status,
            }),
            rpc_gate: AsyncGate::default(),
            rpc_timeout_ms: rpc_timeout_ms.max(1),
        }
    }

    pub fn config(&self) -> PushClientConfig {
        self.inner
            .lock()
            .map(|g| g.config.clone())
            .unwrap_or_default()
    }

    pub fn set_config(&self, config: PushClientConfig) {
        if let Ok(mut g) = self.inner.lock() {
            if !config.enabled {
                g.status = PushClientStatus::Disabled;
            }
            g.config = config;
        }
    }

    pub fn status(&self) -> PushClientStatus {
        self.inner
            .lock()
            .map(|g| g.status.clone())
            .unwrap_or_default()
    }

    fn set_status(&self, status: PushClientStatus) {
        if let Ok(mut g) = self.inner.lock() {
            g.status = status;
        }
    }

    /// Selects the single active Push Agent according to strict precedence and `dedicated_only`
    /// fail-closed policy.
    fn select_active_agent(
        &self,
        config: &PushClientConfig,
    ) -> Result<SelectedPushAgent, PushClientError> {
        if let Some(custom) = &config.custom_agent {
            return Ok(SelectedPushAgent {
                record: custom.agent.clone(),
                token: custom.token.clone(),
                is_custom: true,
            });
        }
        let routing = self.fabric.blind_client_routing_policy();
        if routing.dedicated_only {
            self.set_status(PushClientStatus::BlockedByDedicatedOnly);
            return Err(PushClientError::DedicatedOnlyBlocked);
        }
        let Some(public_agent) = config.public_directory_agents.first() else {
            self.set_status(PushClientStatus::Unconfigured);
            return Err(PushClientError::NoPushAgentAvailable);
        };
        Ok(SelectedPushAgent {
            record: public_agent.clone(),
            token: None,
            is_custom: false,
        })
    }

    fn is_third_party_agent(&self, selected: &SelectedPushAgent) -> bool {
        if !selected.is_custom {
            return true;
        }
        let target_ep = selected.record.endpoint();
        if target_ep == self.fabric.endpoint_id() {
            return false;
        }
        // Probe credential selection without an explicit token: if `FabricNode` recognizes
        // `target_ep` as a verified same-account device, it selects `AccountDevice`.
        let (cred, _) = self
            .fabric
            .build_blind_admission_credential_for_target(target_ep, [0u8; 32], [0u8; 32], None);
        !matches!(cred, BlindAdmissionCredentialV1::AccountDevice(_))
    }

    /// Collects and filters active domain notification watches in `activity_tick` descending order.
    ///
    /// Privacy invariant: when `is_third_party_agent == true`, private `routing.dedicated_nodes`
    /// `EndpointId`s are NEVER placed in `custodian_hints` (even if returned by local cache
    /// discovery), protecting private custodian topology and letting the third-party agent use
    /// public DHT discovery cleanly.
    pub fn collect_watches(
        &self,
        config: &PushClientConfig,
        is_third_party_agent: bool,
        max_mailboxes: usize,
    ) -> Result<CollectedPushWatches, PushClientError> {
        let entries = self.fabric.list_active_domain_notify_watches()?;
        let effective_cap = max_mailboxes.min(MAX_PUSH_WATCHES_PER_REG);
        let routing = self.fabric.blind_client_routing_policy();
        let private_dedicated_set: BTreeSet<EndpointId> =
            routing.dedicated_nodes.iter().map(|n| n.endpoint).collect();

        let mut watches = Vec::new();
        let mut seen_buckets = BTreeSet::new();
        let mut included_domains = Vec::new();
        let mut excluded_personal_count = 0usize;
        let mut excluded_muted_count = 0usize;

        for entry in entries {
            if config.muted_domains.contains(&entry.domain)
                || config.muted_domains.contains(&entry.parent_domain)
            {
                excluded_muted_count = excluded_muted_count.saturating_add(1);
                continue;
            }
            if is_third_party_agent && entry.is_personal && !config.allow_personal_on_third_party {
                excluded_personal_count = excluded_personal_count.saturating_add(1);
                continue;
            }
            if watches.len() >= effective_cap {
                break;
            }
            let notify_id = entry.notify_watch.mailbox_id();
            if seen_buckets.insert(notify_id) {
                let delivery_mode = if config.preview_enabled {
                    DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES)
                } else {
                    DropSubDeliveryMode::NotifyOnly
                };
                watches.push(PushMailboxWatchV1 {
                    watch: entry.notify_watch,
                    delivery_mode,
                });
                included_domains.push(entry.domain);
            }
            if watches.len() < effective_cap
                && let Some(user_inbox) = entry.user_inbox_watch
            {
                let inbox_id = user_inbox.mailbox_id();
                if seen_buckets.insert(inbox_id) {
                    watches.push(PushMailboxWatchV1 {
                        watch: user_inbox,
                        delivery_mode: DropSubDeliveryMode::NotifyOnly,
                    });
                }
            }
        }

        let mut hint_set = BTreeSet::new();
        let mut custodian_hints = Vec::new();
        if !is_third_party_agent {
            for node in &routing.dedicated_nodes {
                if custodian_hints.len() >= MAX_PUSH_CUSTODIAN_HINTS {
                    break;
                }
                if hint_set.insert(node.endpoint) {
                    custodian_hints.push(node.endpoint);
                }
            }
        }
        if !routing.dedicated_only {
            for w in &watches {
                if custodian_hints.len() >= MAX_PUSH_CUSTODIAN_HINTS {
                    break;
                }
                for ep in self.fabric.discover_blind_drop_custodians_cached(
                    w.watch.mailbox_id(),
                    DHT_DEFAULT_REPLICATION_K,
                ) {
                    if custodian_hints.len() >= MAX_PUSH_CUSTODIAN_HINTS {
                        break;
                    }
                    if is_third_party_agent && private_dedicated_set.contains(&ep) {
                        continue;
                    }
                    if hint_set.insert(ep) {
                        custodian_hints.push(ep);
                    }
                }
            }
        }

        Ok(CollectedPushWatches {
            watches,
            custodian_hints,
            included_domains,
            excluded_personal_count,
            excluded_muted_count,
        })
    }

    async fn load_or_init_client_state(&self) -> Result<StoredPushClientState, PushClientError> {
        let local = self.fabric.local_node();
        let _ = ensure_push_storage_version(local).await?;
        if let Some(existing) = load_push_client_state(local).await? {
            return Ok(existing);
        }
        let mut client_reg_id = [0u8; 16];
        local.env().fill_random(&mut client_reg_id);
        let fresh = StoredPushClientState {
            client_reg_id,
            revision: 0,
            last_agent_endpoint: None,
            last_vapid_public_key: None,
            last_lease_expires_at_wall_ms: 0,
        };
        save_push_client_state(local, &fresh).await?;
        Ok(fresh)
    }

    async fn send_frame_timed(
        &self,
        stream: &dyn node_substrate::ByteStream,
        frame: Bytes,
    ) -> Result<(), PushClientError> {
        let env = self.fabric.local_node().env();
        match with_env_timeout(stream.send_frame(frame), env.as_ref(), self.rpc_timeout_ms).await {
            Some(Ok(())) => Ok(()),
            Some(Err(err)) => Err(PushClientError::Protocol(err.to_string())),
            None => Err(PushClientError::Timeout),
        }
    }

    async fn recv_frame_timed(
        &self,
        stream: &dyn node_substrate::ByteStream,
    ) -> Result<Option<Bytes>, PushClientError> {
        let env = self.fabric.local_node().env();
        match with_env_timeout(
            stream.recv_frame_bounded(MAX_BLIND_PUSH_RPC_FRAME_BYTES),
            env.as_ref(),
            self.rpc_timeout_ms,
        )
        .await
        {
            Some(Ok(frame)) => Ok(frame),
            Some(Err(err)) => Err(PushClientError::Protocol(err.to_string())),
            None => Err(PushClientError::Timeout),
        }
    }

    async fn open_service_stream_timed(
        &self,
        endpoint: EndpointId,
        channel: &peer_fabric::ServiceChannelName,
    ) -> Result<
        (
            Arc<dyn node_substrate::RawConnection>,
            Box<dyn node_substrate::ByteStream>,
        ),
        PushClientError,
    > {
        let env = self.fabric.local_node().env();
        match with_env_timeout(
            self.fabric.open_service_stream(endpoint, channel),
            env.as_ref(),
            self.rpc_timeout_ms,
        )
        .await
        {
            Some(Ok(pair)) => Ok(pair),
            Some(Err(err)) => Err(PushClientError::Fabric(err)),
            None => Err(PushClientError::Timeout),
        }
    }

    /// Queries capabilities from the currently selected Push Agent and verifies its advertised
    /// VAPID public key matches the expected record.
    pub async fn query_caps(&self) -> Result<PushAgentCapabilities, PushClientError> {
        let config = self.config();
        let selected = self.select_active_agent(&config)?;
        self.query_caps_for_agent(&selected.record).await
    }

    pub async fn query_caps_for_agent(
        &self,
        agent: &PublicPushAgentRecord,
    ) -> Result<PushAgentCapabilities, PushClientError> {
        let endpoint = agent.endpoint();
        if !agent.addrs().is_empty() {
            self.fabric
                .local_node()
                .raw_net()
                .add_peer_addrs(endpoint, agent.addrs().to_vec());
        }
        let channel = blind_push_service_channel_name()
            .map_err(|e| PushClientError::Protocol(e.to_string()))?;
        let (conn, stream) = self.open_service_stream_timed(endpoint, &channel).await?;
        let res = async {
            let challenge_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| {
                    PushClientError::Protocol("push agent closed before challenge".into())
                })?;
            if let Ok(BlindPushRpcResp::Rejected { reason }) =
                BlindPushRpcResp::from_canonical_bytes(&challenge_raw)
            {
                return Err(PushClientError::Rejected(reason));
            }
            let _challenge = BlindPushChallengeV1::from_canonical_bytes(&challenge_raw)
                .map_err(|e| PushClientError::Protocol(format!("invalid challenge: {e:?}")))?;

            self.send_frame_timed(
                stream.as_ref(),
                Bytes::from(BlindPushRpcReq::QueryCaps.to_canonical_bytes()),
            )
            .await?;
            let resp_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| PushClientError::Protocol("push agent closed before Caps".into()))?;
            let resp = BlindPushRpcResp::from_canonical_bytes(&resp_raw)
                .map_err(|e| PushClientError::Protocol(format!("invalid Caps response: {e:?}")))?;
            match resp {
                BlindPushRpcResp::Caps {
                    mode,
                    vapid_public_key,
                    max_mailboxes_per_client,
                    allows_preview,
                } => {
                    if &vapid_public_key != agent.vapid_public_key() {
                        self.set_status(PushClientStatus::VapidMismatch {
                            agent_endpoint: endpoint,
                        });
                        return Err(PushClientError::VapidKeyMismatch);
                    }
                    Ok(PushAgentCapabilities {
                        mode,
                        vapid_public_key,
                        max_mailboxes_per_client,
                        allows_preview,
                    })
                }
                BlindPushRpcResp::Rejected { reason } => Err(PushClientError::Rejected(reason)),
                _ => Err(PushClientError::Protocol(
                    "unexpected response variant for QueryCaps".into(),
                )),
            }
        }
        .await;
        stream.close().await;
        conn.close().await;
        res
    }

    async fn send_unregister_rpc(
        &self,
        agent_endpoint: EndpointId,
        token: Option<&BlindAccessTokenPair>,
        client_reg_id: [u8; 16],
        revision: u64,
    ) -> Result<BlindPushRpcResp, PushClientError> {
        let channel = blind_push_service_channel_name()
            .map_err(|e| PushClientError::Protocol(e.to_string()))?;
        let (conn, stream) = self
            .open_service_stream_timed(agent_endpoint, &channel)
            .await?;

        let rpc_res = async {
            let challenge_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| {
                    PushClientError::Protocol("push agent closed before challenge".into())
                })?;
            if let Ok(resp @ BlindPushRpcResp::Rejected { .. }) =
                BlindPushRpcResp::from_canonical_bytes(&challenge_raw)
            {
                return Ok(resp);
            }
            let challenge = BlindPushChallengeV1::from_canonical_bytes(&challenge_raw)
                .map_err(|e| PushClientError::Protocol(format!("invalid challenge: {e:?}")))?;

            let op_digest = push_unregister_op_digest(client_reg_id, revision);
            let (credential, _) = self.fabric.build_blind_admission_credential_for_target(
                agent_endpoint,
                challenge.nonce,
                op_digest,
                token,
            );
            let req = BlindPushRpcReq::Unregister {
                client_reg_id,
                revision,
                credential,
            };
            self.send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
                .await?;

            let resp_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| {
                    PushClientError::Protocol("push agent closed before Unregister response".into())
                })?;
            BlindPushRpcResp::from_canonical_bytes(&resp_raw).map_err(|e| {
                PushClientError::Protocol(format!("invalid Unregister response: {e:?}"))
            })
        }
        .await;

        stream.close().await;
        conn.close().await;
        rpc_res
    }

    /// Synchronizes this client's watch set and delivery subscription with the single active Push
    /// Agent over a 1-RTT challenge + PoW `Register` RPC (serialized via `rpc_gate`).
    pub async fn sync_registration(&self) -> Result<PushClientStatus, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        let config = self.config();
        if !config.enabled {
            self.set_status(PushClientStatus::Disabled);
            return Err(PushClientError::Disabled);
        }
        let target = config
            .delivery_target
            .clone()
            .ok_or(PushClientError::MissingDeliveryTarget)?;
        target
            .validate()
            .map_err(|e| PushClientError::Protocol(format!("invalid delivery target: {e:?}")))?;

        let selected = self.select_active_agent(&config)?;
        let agent_endpoint = selected.record.endpoint();
        let expected_vapid = *selected.record.vapid_public_key();
        if !selected.record.addrs().is_empty() {
            self.fabric
                .local_node()
                .raw_net()
                .add_peer_addrs(agent_endpoint, selected.record.addrs().to_vec());
        }

        let mut persisted = self.load_or_init_client_state().await?;

        // Verify the agent's advertised VAPID public key via `QueryCaps` before uploading
        // watches whenever contacting a new agent endpoint or a changed expected VAPID key.
        let mut server_max_mailboxes: Option<u16> = None;
        if persisted.last_agent_endpoint != Some(agent_endpoint)
            || persisted.last_vapid_public_key != Some(expected_vapid)
        {
            match self.query_caps_for_agent(&selected.record).await {
                Ok(caps) => {
                    server_max_mailboxes = Some(caps.max_mailboxes_per_client);
                }
                Err(err) => {
                    if !matches!(
                        err,
                        PushClientError::VapidKeyMismatch | PushClientError::Rejected(_)
                    ) {
                        self.set_status(PushClientStatus::Failed {
                            agent_endpoint,
                            message: err.to_string(),
                        });
                    } else if let PushClientError::Rejected(reason) = err {
                        self.set_status(PushClientStatus::Rejected {
                            agent_endpoint,
                            reason,
                        });
                    }
                    return Err(err);
                }
            }
        }

        let is_third_party = self.is_third_party_agent(&selected);
        let max_mb = match (config.max_mailboxes, server_max_mailboxes) {
            (Some(a), Some(b)) => usize::from(a.min(b)),
            (Some(a), None) => usize::from(a),
            (None, Some(b)) => usize::from(b),
            (None, None) => MAX_PUSH_WATCHES_PER_REG,
        };
        let collected = self.collect_watches(&config, is_third_party, max_mb)?;

        let next_revision = persisted.revision.saturating_add(1).max(1);
        persisted.revision = next_revision;
        save_push_client_state(self.fabric.local_node(), &persisted).await?;

        let channel = blind_push_service_channel_name()
            .map_err(|e| PushClientError::Protocol(e.to_string()))?;
        let (conn, stream) = match self
            .open_service_stream_timed(agent_endpoint, &channel)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                self.set_status(PushClientStatus::Failed {
                    agent_endpoint,
                    message: err.to_string(),
                });
                return Err(err);
            }
        };

        let mut mismatch_cleanup_needed = false;
        let rpc_res = async {
            let challenge_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| {
                    PushClientError::Protocol("push agent closed before challenge".into())
                })?;
            if let Ok(BlindPushRpcResp::Rejected { reason }) =
                BlindPushRpcResp::from_canonical_bytes(&challenge_raw)
            {
                self.set_status(PushClientStatus::Rejected {
                    agent_endpoint,
                    reason,
                });
                return Err(PushClientError::Rejected(reason));
            }
            let challenge = BlindPushChallengeV1::from_canonical_bytes(&challenge_raw)
                .map_err(|e| PushClientError::Protocol(format!("invalid challenge: {e:?}")))?;
            if challenge.required_pow_bits > MAX_CLIENT_BLIND_POW_BITS {
                return Err(PushClientError::ExcessivePowRequired(
                    challenge.required_pow_bits,
                ));
            }

            let op_digest = push_register_op_digest(
                persisted.client_reg_id,
                next_revision,
                &target,
                config.preview_enabled,
                &collected.watches,
                &collected.custodian_hints,
            );
            let (credential, _) = self.fabric.build_blind_admission_credential_for_target(
                agent_endpoint,
                challenge.nonce,
                op_digest,
                selected.token.as_ref(),
            );
            let pow_nonce = solve_push_pow(
                agent_endpoint,
                self.fabric.endpoint_id(),
                challenge.nonce,
                next_revision,
                op_digest,
                challenge.required_pow_bits,
            );

            let req = BlindPushRpcReq::Register {
                client_reg_id: persisted.client_reg_id,
                revision: next_revision,
                target,
                preview_enabled: config.preview_enabled,
                watches: collected.watches,
                custodian_hints: collected.custodian_hints,
                credential,
                pow_nonce,
            };
            self.send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
                .await?;

            let resp_raw = self
                .recv_frame_timed(stream.as_ref())
                .await?
                .ok_or_else(|| {
                    PushClientError::Protocol("push agent closed before Register response".into())
                })?;
            let resp = BlindPushRpcResp::from_canonical_bytes(&resp_raw).map_err(|e| {
                PushClientError::Protocol(format!("invalid Register response: {e:?}"))
            })?;

            match resp {
                BlindPushRpcResp::Registered {
                    vapid_public_key,
                    lease_expires_at_wall_ms,
                    accepted_mailbox_ids,
                    truncated_count,
                } => {
                    if vapid_public_key != expected_vapid {
                        mismatch_cleanup_needed = true;
                        self.set_status(PushClientStatus::VapidMismatch { agent_endpoint });
                        return Err(PushClientError::VapidKeyMismatch);
                    }
                    persisted.last_agent_endpoint = Some(agent_endpoint);
                    persisted.last_vapid_public_key = Some(vapid_public_key);
                    persisted.last_lease_expires_at_wall_ms = lease_expires_at_wall_ms;
                    save_push_client_state(self.fabric.local_node(), &persisted).await?;

                    let accepted_ids: Vec<DropBucketId> = accepted_mailbox_ids;
                    let status = PushClientStatus::Registered {
                        agent_endpoint,
                        vapid_public_key,
                        lease_expires_at_wall_ms,
                        accepted_mailbox_count: accepted_ids.len(),
                        truncated_count,
                        revision: next_revision,
                    };
                    self.set_status(status.clone());
                    Ok(status)
                }
                BlindPushRpcResp::Rejected { reason } => {
                    self.set_status(PushClientStatus::Rejected {
                        agent_endpoint,
                        reason,
                    });
                    Err(PushClientError::Rejected(reason))
                }
                _ => Err(PushClientError::Protocol(
                    "unexpected response variant for Register".into(),
                )),
            }
        }
        .await;

        stream.close().await;
        conn.close().await;

        // If the server returned a mismatched VAPID key on Register, send a best-effort Unregister
        // so the rejected server does not retain an orphaned registration, and clear the cached
        // VAPID key so subsequent retries re-verify via QueryCaps before registering.
        if mismatch_cleanup_needed {
            let cleanup_rev = persisted.revision.saturating_add(1).max(1);
            persisted.revision = cleanup_rev;
            persisted.last_vapid_public_key = None;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort revision persist and orphan cleanup after VAPID key mismatch"
            )]
            let _ = save_push_client_state(self.fabric.local_node(), &persisted).await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort Unregister to avoid leaving an orphaned registration after VAPID mismatch"
            )]
            let _ = self
                .send_unregister_rpc(
                    agent_endpoint,
                    selected.token.as_ref(),
                    persisted.client_reg_id,
                    cleanup_rev,
                )
                .await;
        }

        if let Err(ref err) = rpc_res
            && !matches!(
                err,
                PushClientError::Rejected(_) | PushClientError::VapidKeyMismatch
            )
        {
            self.set_status(PushClientStatus::Failed {
                agent_endpoint,
                message: err.to_string(),
            });
        }
        rpc_res
    }

    /// Sends a 1-RTT authenticated `Unregister` RPC to the active Push Agent and advances the
    /// persisted monotonic `revision` (serialized via `rpc_gate`).
    pub async fn unregister(&self) -> Result<PushClientStatus, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        let config = self.config();
        let selected = self.select_active_agent(&config)?;
        let agent_endpoint = selected.record.endpoint();
        if !selected.record.addrs().is_empty() {
            self.fabric
                .local_node()
                .raw_net()
                .add_peer_addrs(agent_endpoint, selected.record.addrs().to_vec());
        }

        let mut persisted = self.load_or_init_client_state().await?;
        let next_revision = persisted.revision.saturating_add(1).max(1);
        persisted.revision = next_revision;
        save_push_client_state(self.fabric.local_node(), &persisted).await?;

        let resp = self
            .send_unregister_rpc(
                agent_endpoint,
                selected.token.as_ref(),
                persisted.client_reg_id,
                next_revision,
            )
            .await?;

        match resp {
            BlindPushRpcResp::Unregistered => {
                let status = PushClientStatus::Unregistered {
                    agent_endpoint,
                    revision: next_revision,
                };
                self.set_status(status.clone());
                Ok(status)
            }
            BlindPushRpcResp::Rejected { reason } => {
                self.set_status(PushClientStatus::Rejected {
                    agent_endpoint,
                    reason,
                });
                Err(PushClientError::Rejected(reason))
            }
            _ => Err(PushClientError::Protocol(
                "unexpected response variant for Unregister".into(),
            )),
        }
    }
}
