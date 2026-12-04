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

/// Snapshot of the single Push Agent endpoint this client currently holds an active registration on,
/// preserving its reachability addresses and admission token so `Unregister` can still reach the
/// previous agent after configuration switches, disable, or `dedicated_only` activation.
#[derive(Clone)]
pub struct ActivePushRegistration {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub token: Option<BlindAccessTokenPair>,
    pub is_custom: bool,
}

impl fmt::Debug for ActivePushRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivePushRegistration")
            .field("endpoint", &self.endpoint)
            .field("addrs", &self.addrs)
            .field("has_token", &self.token.is_some())
            .field("is_custom", &self.is_custom)
            .finish()
    }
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
    active_registration: Option<ActivePushRegistration>,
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
                active_registration: None,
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

    pub fn active_registration(&self) -> Option<ActivePushRegistration> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.active_registration.clone())
    }

    fn set_active_registration(&self, reg: Option<ActivePushRegistration>) {
        if let Ok(mut g) = self.inner.lock() {
            g.active_registration = reg;
        }
    }

    fn clear_active_registration_if(&self, agent_endpoint: EndpointId) {
        if let Ok(mut g) = self.inner.lock()
            && g.active_registration
                .as_ref()
                .is_some_and(|r| r.endpoint == agent_endpoint)
        {
            g.active_registration = None;
        }
    }

    pub fn set_config(&self, config: PushClientConfig) {
        self.update_config(|current| *current = config);
    }

    /// Atomically mutates [`PushClientConfig`] under the component lock so concurrent callers
    /// (preference updates, device subscription changes, directory refreshes) never overwrite each
    /// other's changes with stale read-modify-write snapshots.
    pub fn update_config(&self, f: impl FnOnce(&mut PushClientConfig)) {
        if let Ok(mut g) = self.inner.lock() {
            f(&mut g.config);
            if !g.config.enabled {
                g.status = PushClientStatus::Disabled;
            } else if g.config.delivery_target.is_none()
                && matches!(g.status, PushClientStatus::Registered { .. })
            {
                g.status = PushClientStatus::Unconfigured;
            }
        }
    }

    /// Atomically updates discovered token-free public directory Push Agents without disturbing
    /// custom agent configuration, muted domains, or delivery subscription state.
    pub fn set_directory_agents(&self, agents: Vec<PublicPushAgentRecord>) {
        if let Ok(mut g) = self.inner.lock() {
            g.config.public_directory_agents = agents;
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

    /// Executes an authenticated `Unregister` RPC against an explicit Push Agent endpoint while
    /// already holding `self.rpc_gate`, independent of `select_active_agent()`.
    fn resolve_known_agent_creds(
        config: &PushClientConfig,
        agent_endpoint: EndpointId,
    ) -> (Vec<String>, Option<BlindAccessTokenPair>) {
        if let Some(ref custom) = config.custom_agent
            && custom.agent.endpoint() == agent_endpoint
        {
            return (custom.agent.addrs().to_vec(), custom.token.clone());
        }
        if let Some(dir) = config
            .public_directory_agents
            .iter()
            .find(|a| a.endpoint() == agent_endpoint)
        {
            return (dir.addrs().to_vec(), None);
        }
        (Vec::new(), None)
    }

    async fn clear_persisted_last_agent_locked(&self, agent_endpoint: EndpointId) {
        if let Ok(mut persisted) = self.load_or_init_client_state().await
            && persisted.last_agent_endpoint == Some(agent_endpoint)
        {
            persisted.last_agent_endpoint = None;
            persisted.last_vapid_public_key = None;
            persisted.last_lease_expires_at_wall_ms = 0;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort clearing of persisted last agent after unregister cleanup"
            )]
            let _ = save_push_client_state(self.fabric.local_node(), &persisted).await;
        }
    }

    async fn unregister_target_locked(
        &self,
        agent_endpoint: EndpointId,
        addrs: &[String],
        token: Option<&BlindAccessTokenPair>,
        update_status: bool,
    ) -> Result<PushClientStatus, PushClientError> {
        if !addrs.is_empty() {
            self.fabric
                .local_node()
                .raw_net()
                .add_peer_addrs(agent_endpoint, addrs.to_vec());
        }

        let mut persisted = self.load_or_init_client_state().await?;
        let next_revision = persisted.revision.saturating_add(1).max(1);
        persisted.revision = next_revision;
        save_push_client_state(self.fabric.local_node(), &persisted).await?;

        let resp = self
            .send_unregister_rpc(
                agent_endpoint,
                token,
                persisted.client_reg_id,
                next_revision,
            )
            .await?;

        match resp {
            BlindPushRpcResp::Unregistered => {
                self.clear_active_registration_if(agent_endpoint);
                if persisted.last_agent_endpoint == Some(agent_endpoint) {
                    persisted.last_agent_endpoint = None;
                    persisted.last_vapid_public_key = None;
                    persisted.last_lease_expires_at_wall_ms = 0;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort clearing of persisted last agent after Unregistered ack"
                    )]
                    let _ = save_push_client_state(self.fabric.local_node(), &persisted).await;
                }
                let status = if !self.config().enabled {
                    PushClientStatus::Disabled
                } else {
                    PushClientStatus::Unregistered {
                        agent_endpoint,
                        revision: next_revision,
                    }
                };
                if update_status {
                    self.set_status(status.clone());
                }
                Ok(status)
            }
            BlindPushRpcResp::Rejected { reason } => {
                if update_status {
                    if !self.config().enabled {
                        self.set_status(PushClientStatus::Disabled);
                    } else {
                        self.set_status(PushClientStatus::Rejected {
                            agent_endpoint,
                            reason,
                        });
                    }
                }
                Err(PushClientError::Rejected(reason))
            }
            _ => Err(PushClientError::Protocol(
                "unexpected response variant for Unregister".into(),
            )),
        }
    }

    async fn unregister_previous_best_effort_locked(&self, prev: &ActivePushRegistration) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort unregister on agent transition/disable must not block switching or disabling"
        )]
        let _ = self
            .unregister_target_locked(prev.endpoint, &prev.addrs, prev.token.as_ref(), false)
            .await;
        // Always forget the old active registration (both RAM and persisted endpoint) after
        // attempting transition/disable cleanup so an unreachable or rejecting legacy agent never
        // stalls subsequent syncs.
        self.clear_active_registration_if(prev.endpoint);
        self.clear_persisted_last_agent_locked(prev.endpoint).await;
    }

    async fn cleanup_prior_registration_locked(
        &self,
        config: &PushClientConfig,
        prev_reg: Option<&ActivePushRegistration>,
        keep_endpoint: Option<EndpointId>,
    ) {
        if let Some(prev) = prev_reg {
            if Some(prev.endpoint) != keep_endpoint {
                self.unregister_previous_best_effort_locked(prev).await;
            }
            return;
        }
        if let Ok(persisted) = self.load_or_init_client_state().await
            && let Some(old_ep) = persisted.last_agent_endpoint
            && Some(old_ep) != keep_endpoint
        {
            let (addrs, token) = Self::resolve_known_agent_creds(config, old_ep);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of prior persisted agent after restart, switch, or disable"
            )]
            let _ = self
                .unregister_target_locked(old_ep, &addrs, token.as_ref(), false)
                .await;
            self.clear_active_registration_if(old_ep);
            self.clear_persisted_last_agent_locked(old_ep).await;
        }
    }

    /// Sends a 1-RTT authenticated `Unregister` RPC directly to an explicit Push Agent endpoint
    /// without consulting `select_active_agent()` (serialized via `rpc_gate`).
    pub async fn unregister_from_agent(
        &self,
        agent_endpoint: EndpointId,
        addrs: &[String],
        token: Option<&BlindAccessTokenPair>,
    ) -> Result<PushClientStatus, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        self.unregister_target_locked(agent_endpoint, addrs, token, true)
            .await
    }

    /// Best-effort unregisters the currently active tracked Push Agent (if any) without relying on
    /// `select_active_agent()`, preserving `Disabled` status when push is disabled.
    pub async fn unregister_active_if_registered(
        &self,
    ) -> Result<Option<PushClientStatus>, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        if let Some(prev) = self.active_registration() {
            let res = self
                .unregister_target_locked(prev.endpoint, &prev.addrs, prev.token.as_ref(), true)
                .await;
            self.clear_active_registration_if(prev.endpoint);
            self.clear_persisted_last_agent_locked(prev.endpoint).await;
            return res.map(Some);
        }
        // Fallback across cold restarts where `active_registration` in RAM is empty yet sealed
        // client state still records a previously registered agent endpoint.
        let persisted = self.load_or_init_client_state().await?;
        let Some(last_ep) = persisted.last_agent_endpoint else {
            if !self.config().enabled {
                self.set_status(PushClientStatus::Disabled);
            }
            return Ok(None);
        };
        let cfg = self.config();
        let (addrs, token) = Self::resolve_known_agent_creds(&cfg, last_ep);
        let res = self
            .unregister_target_locked(last_ep, &addrs, token.as_ref(), true)
            .await;
        self.clear_active_registration_if(last_ep);
        self.clear_persisted_last_agent_locked(last_ep).await;
        res.map(Some)
    }

    /// Synchronizes this client's watch set and delivery subscription with the single active Push
    /// Agent over a 1-RTT challenge + PoW `Register` RPC (serialized via `rpc_gate`).
    ///
    /// Serves as the single `rpc_gate`-serialized reconciliation entrypoint: reads live
    /// [`PushClientConfig`] inside the gate and automatically sends a best-effort `Unregister`
    /// RPC to any previously registered Push Agent (in RAM or persisted across cold restarts) when
    /// push is disabled, the delivery target is cleared, the active agent endpoint changes, or
    /// `dedicated_only` / missing agent prevents registration.
    pub async fn sync_registration(&self) -> Result<PushClientStatus, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        let config = self.config();
        let prev_reg = self.active_registration();
        if !config.enabled {
            self.cleanup_prior_registration_locked(&config, prev_reg.as_ref(), None)
                .await;
            self.set_status(PushClientStatus::Disabled);
            return Err(PushClientError::Disabled);
        }
        let Some(target) = config.delivery_target.clone() else {
            self.cleanup_prior_registration_locked(&config, prev_reg.as_ref(), None)
                .await;
            if matches!(self.status(), PushClientStatus::Registered { .. }) {
                self.set_status(PushClientStatus::Unconfigured);
            }
            return Err(PushClientError::MissingDeliveryTarget);
        };
        target
            .validate()
            .map_err(|e| PushClientError::Protocol(format!("invalid delivery target: {e:?}")))?;

        let selected = match self.select_active_agent(&config) {
            Ok(sel) => sel,
            Err(err) => {
                let fail_closed_status = self.status();
                self.cleanup_prior_registration_locked(&config, prev_reg.as_ref(), None)
                    .await;
                self.set_status(fail_closed_status);
                return Err(err);
            }
        };
        let agent_endpoint = selected.record.endpoint();
        self.cleanup_prior_registration_locked(&config, prev_reg.as_ref(), Some(agent_endpoint))
            .await;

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
                    self.set_active_registration(Some(ActivePushRegistration {
                        endpoint: agent_endpoint,
                        addrs: selected.record.addrs().to_vec(),
                        token: selected.token.clone(),
                        is_custom: selected.is_custom,
                    }));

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

    /// Sends a 1-RTT authenticated `Unregister` RPC to the currently active Push Agent and
    /// advances the persisted monotonic `revision` (serialized via `rpc_gate`).
    pub async fn unregister(&self) -> Result<PushClientStatus, PushClientError> {
        let _gate = self.rpc_gate.lock().await;
        if let Some(prev) = self.active_registration() {
            return self
                .unregister_target_locked(prev.endpoint, &prev.addrs, prev.token.as_ref(), true)
                .await;
        }
        let config = self.config();
        let selected = self.select_active_agent(&config)?;
        self.unregister_target_locked(
            selected.record.endpoint(),
            selected.record.addrs(),
            selected.token.as_ref(),
            true,
        )
        .await
    }
}
