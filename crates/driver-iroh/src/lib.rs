#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral `iroh` + `iroh-gossip` network driver implementing ONLY `node_substrate::hal::RawNetPort`.
//!
//! Strictly domain-agnostic: zero identity handshakes, zero `PeerCaps`, zero `AccessDomain`,
//! zero hardcoded L3 ALPNs, and zero business or replication protocol knowledge.

#[cfg(not(target_arch = "wasm32"))]
pub mod lan_discovery;
mod relay_config;
pub mod volunteer_directory;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::StreamExt;
use iroh::RelayMode;
pub use iroh::RelayUrl;
use iroh::address_lookup::memory::MemoryLookup;
#[cfg(target_os = "android")]
pub use iroh::dns::install_android_jni_context;
use iroh::endpoint::{Connection, ReadExactError, RecvStream, SendStream, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayConfig, SecretKey, Watcher};
use iroh_gossip::{Event as GossipEvent, Gossip, GossipReceiver, GossipSender, JoinOptions};
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::hal::{
    AlpnId, ByteStream, EndpointId, HalError, HalFuture, MeshEvent, RawConnection, RawNetPort,
    TopicId,
};
pub use relay_config::{
    CustomRelayPolicy, ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT, ENV_CUSTOM_IROH_RELAY_URLS,
    RelayPolicy, parse_single_relay_url,
};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
pub use volunteer_directory::{
    DirectoryPushAgentEntry, DirectorySnapshot, ENV_VOLUNTEER_DIRECTORY_URL,
    MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS, MAX_DIRECTORY_SNAPSHOT_RELAYS,
    MAX_VOLUNTEER_SNAPSHOT_BYTES, MAX_VOLUNTEER_SNAPSHOT_CARDS, VOLUNTEER_SNAPSHOT_SCHEMA_VERSION,
    default_volunteer_directory_url_from_env, fetch_directory_snapshot,
    parse_directory_snapshot_json, parse_volunteer_snapshot_json, validate_volunteer_directory_url,
};
#[cfg(not(target_arch = "wasm32"))]
pub use volunteer_directory::{
    fetch_volunteer_cards_cbor, post_volunteer_heartbeat_cbor, read_cached_directory_snapshot,
    write_cached_directory_snapshot,
};
use zeroize::Zeroizing;

/// Explicit `iroh-gossip` configured max message size (64 KiB).
pub const GOSSIP_CONFIG_MAX_MESSAGE_SIZE: usize = 64 * 1024;
/// Conservative envelope/hyparview/AEAD overhead deducted when reporting `max_mesh_frame_bytes`.
pub const GOSSIP_ENVELOPE_OVERHEAD_BYTES: usize = 16 * 1024;
/// Maximum concurrent gossip peer streams accepted by `iroh-gossip`.
pub const GOSSIP_MAX_PEER_STREAMS: u32 = 1024;
/// Hard byte cap per framed message on raw QUIC bidirectional streams (8 MiB).
pub const MAX_STREAM_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Hard upper bound on concurrent inbound non-gossip peer connection tasks.
const MAX_CONCURRENT_INBOUND_CONNS: usize = 256;
/// Separate hard upper bound on concurrent inbound `iroh-gossip` connection tasks.
const MAX_CONCURRENT_GOSSIP_INBOUND_CONNS: usize = 256;
/// Hard upper bound on concurrent inbound connections from a single `EndpointId`.
const MAX_INBOUND_CONNS_PER_PEER: usize = 8;
/// Hard upper bound on concurrent in-flight QUIC handshakes.
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
/// Maximum duration allowed for an inbound QUIC handshake before aborting.
const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum duration allowed for an outbound QUIC connect or bidirectional stream open.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(not(target_arch = "wasm32"))]
/// Maximum duration allowed for DNS SSRF validation of an untrusted peer relay URL hint.
const DNS_SSRF_CHECK_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(not(target_arch = "wasm32"))]
/// Bounded concurrency for background DNS SSRF checks on untrusted peer relay URL hints.
const MAX_CONCURRENT_DNS_CHECKS: usize = 16;
/// Maximum concurrent inbound bidirectional streams accepted on a single QUIC connection.
const MAX_CONCURRENT_STREAMS_PER_CONN: usize = 128;
/// Bounded channel capacity for accepted inbound connections.
const CHANNEL_CAPACITY: usize = 512;
/// Bounded shared channel capacity for mesh events across all joined topics.
const MESH_CHANNEL_CAPACITY: usize = 2048;
/// Per-topic queued `MeshEvent::Message` budget in the shared mesh channel so one high-volume
/// Space cannot monopolize the queue and starve hundreds of other online Spaces.
const MAX_QUEUED_EVENTS_PER_TOPIC: usize = 64;
/// Hard upper bound on peer address entries retained inside in-memory address lookup.
const MAX_MEMORY_LOOKUP_PEERS: usize = 4_096;
/// Maximum duration to wait on `watch_addr()` for a replacement home relay before retiring.
const RELAY_VERIFY_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Zeroized-on-drop, redacted-in-Debug 32-byte iroh endpoint secret key seed.
#[derive(Clone)]
pub struct EndpointSecretSeed(Zeroizing<[u8; 32]>);

impl EndpointSecretSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EndpointSecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Native transport binding mode for [`IrohDriverConfig`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IrohTransportMode {
    /// Relay-assisted + direct IP transport (default production mode).
    RelayEnabled {
        bind_addr: Option<SocketAddr>,
        relay_policy: RelayPolicy,
    },
    /// Direct IP / loopback only with relays disabled (deterministic local/LAN tests).
    DirectOnly { bind_addr: Option<SocketAddr> },
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for IrohTransportMode {
    fn default() -> Self {
        Self::RelayEnabled {
            bind_addr: None,
            relay_policy: RelayPolicy::RuntimeEnv,
        }
    }
}

/// Configuration for binding [`IrohNetDriver`].
#[derive(Clone, Debug, Default)]
pub struct IrohDriverConfig {
    /// Deduplicated non-gossip ALPN protocols accepted by this endpoint (supplied by composition root).
    /// `iroh_gossip::ALPN` is always registered automatically.
    pub alpns: BTreeSet<AlpnId>,
    /// Optional explicit 32-byte endpoint secret key seed (zeroized on drop, redacted in Debug).
    pub secret_key_bytes: Option<EndpointSecretSeed>,
    /// Native transport relay & socket binding mode.
    #[cfg(not(target_arch = "wasm32"))]
    pub transport_mode: IrohTransportMode,
    /// Native IPv4 LAN multicast discovery toggle (disabled by default in `DirectOnly` tests).
    #[cfg(not(target_arch = "wasm32"))]
    pub enable_lan_discovery: bool,
    /// Web/WASM relay selection policy (browsers always require relay transport).
    #[cfg(target_arch = "wasm32")]
    pub relay_policy: RelayPolicy,
}

/// Summary returned by [`IrohNetDriver::reconcile_relays`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayReconcileReport {
    pub added: Vec<RelayUrl>,
    pub removed: Vec<RelayUrl>,
    pub retained_fallback: Vec<RelayUrl>,
    pub active: Vec<RelayUrl>,
}

impl IrohDriverConfig {
    /// Ensures every protocol ALPN in `required` is validated and present in `self.alpns`.
    pub fn ensure_alpns(&mut self, required: &[&[u8]]) -> Result<(), HalError> {
        for alpn in required {
            self.alpns.insert(AlpnId::try_from_bytes(alpn)?);
        }
        Ok(())
    }

    /// Builds a platform-ready config with required ALPNs, optional bind address, and endpoint seed.
    pub fn for_platform(
        required_alpns: &[&[u8]],
        bind_addr: Option<&str>,
        no_relay: bool,
        secret_key_bytes: Zeroizing<[u8; 32]>,
    ) -> Result<Self, HalError> {
        let policy = RelayPolicy::from_runtime_env()?;
        Self::for_platform_with_policy(
            required_alpns,
            bind_addr,
            no_relay,
            policy,
            true,
            secret_key_bytes,
        )
    }

    /// Builds a platform-ready config with an explicit [`RelayPolicy`] and LAN discovery setting.
    pub fn for_platform_with_policy(
        required_alpns: &[&[u8]],
        bind_addr: Option<&str>,
        no_relay: bool,
        relay_policy: RelayPolicy,
        enable_lan_discovery: bool,
        secret_key_bytes: Zeroizing<[u8; 32]>,
    ) -> Result<Self, HalError> {
        let mut cfg = Self {
            alpns: BTreeSet::new(),
            secret_key_bytes: Some(EndpointSecretSeed::from_zeroizing(secret_key_bytes)),
            #[cfg(not(target_arch = "wasm32"))]
            transport_mode: IrohTransportMode::default(),
            #[cfg(not(target_arch = "wasm32"))]
            enable_lan_discovery,
            #[cfg(target_arch = "wasm32")]
            relay_policy: RelayPolicy::RuntimeEnv,
        };
        cfg.ensure_alpns(required_alpns)?;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let parsed_addr = match bind_addr {
                Some(raw) => Some(
                    raw.parse()
                        .map_err(|e| HalError::Net(format!("invalid bind_addr: {e}")))?,
                ),
                None => None,
            };
            cfg.transport_mode = if no_relay || matches!(relay_policy, RelayPolicy::Disabled) {
                IrohTransportMode::DirectOnly {
                    bind_addr: parsed_addr,
                }
            } else {
                IrohTransportMode::RelayEnabled {
                    bind_addr: parsed_addr,
                    relay_policy,
                }
            };
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (bind_addr, enable_lan_discovery);
            if no_relay || matches!(relay_policy, RelayPolicy::Disabled) {
                return Err(HalError::Net(
                    "Web runtime requires at least one enabled relay".into(),
                ));
            }
            cfg.relay_policy = relay_policy;
        }
        Ok(cfg)
    }
}

/// Envelope pairing a `MeshEvent` with an optional per-topic queued-event counter that
/// decrements automatically when dequeued or dropped.
struct QueuedMeshEvent {
    event: Option<MeshEvent>,
    topic_queued: Option<Arc<AtomicUsize>>,
}

impl QueuedMeshEvent {
    fn new_counted(event: MeshEvent, topic_queued: &Arc<AtomicUsize>) -> Self {
        topic_queued.fetch_add(1, Ordering::Relaxed);
        Self {
            event: Some(event),
            topic_queued: Some(Arc::clone(topic_queued)),
        }
    }

    fn new_uncounted(event: MeshEvent) -> Self {
        Self {
            event: Some(event),
            topic_queued: None,
        }
    }

    fn into_event(mut self) -> Option<MeshEvent> {
        self.event.take()
    }
}

impl Drop for QueuedMeshEvent {
    fn drop(&mut self) {
        if let Some(counter) = self.topic_queued.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct ActiveTopic {
    sender: GossipSender,
    _forwarder: AbortOnDropHandle<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InboundPool {
    Gossip,
    Stream,
}

struct RunningDriverState {
    topics: BTreeMap<TopicId, ActiveTopic>,
    outbound_conns: BTreeMap<EndpointId, Vec<Connection>>,
    inbound_conns: BTreeMap<EndpointId, Vec<Connection>>,
    gossip_inbound_conns: BTreeMap<EndpointId, Vec<Connection>>,
    mesh_tx: mpsc::Sender<QueuedMeshEvent>,
}

impl RunningDriverState {
    fn inbound_pool_mut(
        &mut self,
        pool: InboundPool,
    ) -> &mut BTreeMap<EndpointId, Vec<Connection>> {
        match pool {
            InboundPool::Gossip => &mut self.gossip_inbound_conns,
            InboundPool::Stream => &mut self.inbound_conns,
        }
    }
}

/// Phase-carrying driver lifecycle state: when `Closed`, `mesh_tx` and all active connection/topic
/// maps are structurally absent (preventing closed-driver leaks or stale `mesh_tx` handles).
enum DriverState {
    Running(RunningDriverState),
    Closed,
}

#[derive(Default)]
struct MemoryLookupLru {
    tick: u64,
    by_peer: BTreeMap<iroh::EndpointId, u64>,
    by_tick: BTreeMap<(u64, iroh::EndpointId), ()>,
}

/// Bounded O(log N) LRU wrapper around `iroh::address_lookup::memory::MemoryLookup` preventing
/// unbounded memory growth from peer address hints and LAN beacons.
#[derive(Clone)]
pub(crate) struct BoundedMemoryLookup {
    inner: MemoryLookup,
    lru: Arc<Mutex<MemoryLookupLru>>,
    max_entries: usize,
}

impl BoundedMemoryLookup {
    fn new(max_entries: usize) -> Self {
        Self {
            inner: MemoryLookup::new(),
            lru: Arc::new(Mutex::new(MemoryLookupLru::default())),
            max_entries: max_entries.max(1),
        }
    }

    fn inner_lookup(&self) -> MemoryLookup {
        self.inner.clone()
    }

    pub(crate) fn add_endpoint_info(&self, addr: EndpointAddr) {
        let peer_id = addr.id;
        let mut evicted: Vec<iroh::EndpointId> = Vec::new();
        if let Ok(mut guard) = self.lru.lock() {
            if let Some(old_tick) = guard.by_peer.remove(&peer_id) {
                guard.by_tick.remove(&(old_tick, peer_id));
            }
            while guard.by_peer.len() >= self.max_entries {
                let Some((&(oldest_tick, oldest_peer), ())) = guard.by_tick.iter().next() else {
                    break;
                };
                guard.by_tick.remove(&(oldest_tick, oldest_peer));
                guard.by_peer.remove(&oldest_peer);
                evicted.push(oldest_peer);
            }
            guard.tick = guard.tick.saturating_add(1);
            let tick = guard.tick;
            guard.by_peer.insert(peer_id, tick);
            guard.by_tick.insert((tick, peer_id), ());
        }
        for old_peer in evicted {
            let _ = self.inner.remove_endpoint_info(old_peer);
        }
        self.inner.add_endpoint_info(addr);
    }
}

/// Real `iroh` + `iroh-gossip` peripheral driver implementing [`RawNetPort`].
pub struct IrohNetDriver {
    endpoint: Endpoint,
    local_id: EndpointId,
    relay_enabled: bool,
    official_infrastructure_enabled: bool,
    active_relays: AsyncMutex<BTreeSet<RelayUrl>>,
    memory_lookup: BoundedMemoryLookup,
    gossip: Gossip,
    state: Arc<Mutex<DriverState>>,
    topic_gate: AsyncMutex<()>,
    mesh_rx: AsyncMutex<mpsc::Receiver<QueuedMeshEvent>>,
    inbound_rx: AsyncMutex<mpsc::Receiver<Arc<dyn RawConnection>>>,
    #[cfg(not(target_arch = "wasm32"))]
    dns_check_sem: Arc<Semaphore>,
    #[cfg(not(target_arch = "wasm32"))]
    _lan_discovery_task: Option<AbortOnDropHandle<()>>,
    _accept_task: AbortOnDropHandle<()>,
    _addr_watch_task: AbortOnDropHandle<()>,
}

impl IrohNetDriver {
    /// Binds a real `iroh::Endpoint` + `iroh_gossip::Gossip` driver and starts its background accept loop.
    pub async fn bind(mut config: IrohDriverConfig) -> Result<Arc<Self>, HalError> {
        let mut alpn_bytes: Vec<Vec<u8>> = std::mem::take(&mut config.alpns)
            .into_iter()
            .map(AlpnId::into_bytes)
            .collect();
        if !alpn_bytes.iter().any(|a| a.as_slice() == iroh_gossip::ALPN) {
            alpn_bytes.push(iroh_gossip::ALPN.to_vec());
        }

        #[cfg(not(target_arch = "wasm32"))]
        let (builder, relay_enabled, official_infrastructure_enabled, initial_relays) = {
            let (mut b, relay_enabled, official_infra, initial_relays) = match config.transport_mode
            {
                IrohTransportMode::DirectOnly { bind_addr } => {
                    let bind =
                        bind_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                    (
                        Endpoint::builder(presets::Minimal)
                            .relay_mode(RelayMode::Disabled)
                            .clear_ip_transports()
                            .bind_addr(bind)
                            .map_err(|e| HalError::Net(format!("iroh bind_addr: {e}")))?,
                        false,
                        false,
                        Vec::new(),
                    )
                }
                IrohTransportMode::RelayEnabled {
                    bind_addr,
                    ref relay_policy,
                } => {
                    let include_official = relay_policy.include_default_infrastructure()?;
                    let initial_relays = relay_policy.resolved_relay_urls()?;
                    // When official infrastructure is disabled, use `presets::Minimal` so
                    // iroh does not publish to or resolve via `n0.computer` / `iroh.link`.
                    let mut b = if include_official {
                        Endpoint::builder(presets::N0)
                    } else {
                        Endpoint::builder(presets::Minimal)
                    };
                    let mut relay_enabled = true;
                    if let Some(relay_mode) = relay_policy.resolve_iroh_relay_mode()? {
                        relay_enabled = !matches!(relay_mode, RelayMode::Disabled);
                        b = b.relay_mode(relay_mode);
                    }
                    if let Some(bind) = bind_addr {
                        b = b
                            .clear_ip_transports()
                            .bind_addr(bind)
                            .map_err(|e| HalError::Net(format!("iroh bind_addr: {e}")))?;
                    }
                    (b, relay_enabled, include_official, initial_relays)
                }
            };
            if let Some(ref secret) = config.secret_key_bytes {
                b = b.secret_key(SecretKey::from_bytes(secret.expose_secret()));
            }
            (
                b.alpns(alpn_bytes),
                relay_enabled,
                official_infra,
                initial_relays,
            )
        };

        #[cfg(target_arch = "wasm32")]
        let (builder, relay_enabled, official_infrastructure_enabled, initial_relays) = {
            let include_official = config.relay_policy.include_default_infrastructure()?;
            let initial_relays = config.relay_policy.resolved_relay_urls()?;
            let mut b = if include_official {
                Endpoint::builder(presets::N0)
            } else {
                Endpoint::builder(presets::Minimal)
            };
            let mut relay_enabled = true;
            if let Some(relay_mode) = config.relay_policy.resolve_iroh_relay_mode()? {
                relay_enabled = !matches!(relay_mode, RelayMode::Disabled);
                b = b.relay_mode(relay_mode);
            }
            if let Some(ref secret) = config.secret_key_bytes {
                b = b.secret_key(SecretKey::from_bytes(secret.expose_secret()));
            }
            (
                b.alpns(alpn_bytes),
                relay_enabled,
                include_official,
                initial_relays,
            )
        };

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| HalError::Net(format!("iroh endpoint bind: {e}")))?;

        let memory_lookup = BoundedMemoryLookup::new(MAX_MEMORY_LOOKUP_PEERS);
        if let Ok(lookup) = endpoint.address_lookup().as_ref() {
            lookup.add(memory_lookup.inner_lookup());
        }

        let gossip = Gossip::builder()
            .max_message_size(GOSSIP_CONFIG_MAX_MESSAGE_SIZE)
            .max_peer_streams(GOSSIP_MAX_PEER_STREAMS)
            .spawn(endpoint.clone());

        let local_id = EndpointId::from_bytes(*endpoint.id().as_bytes());
        let (mesh_tx, mesh_rx) = mpsc::channel(MESH_CHANNEL_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let state = Arc::new(Mutex::new(DriverState::Running(RunningDriverState {
            topics: BTreeMap::new(),
            outbound_conns: BTreeMap::new(),
            inbound_conns: BTreeMap::new(),
            gossip_inbound_conns: BTreeMap::new(),
            mesh_tx,
        })));

        let accept_ep = endpoint.clone();
        let accept_gossip = gossip.clone();
        let accept_state = Arc::clone(&state);
        let accept_task = AbortOnDropHandle::new(spawn(async move {
            run_accept_loop(accept_ep, accept_gossip, accept_state, inbound_tx).await;
        }));

        let watch_ep = endpoint.clone();
        let watch_state = Arc::clone(&state);
        let addr_watch_task = AbortOnDropHandle::new(spawn(async move {
            run_addr_watch_loop(watch_ep, watch_state).await;
        }));

        #[cfg(not(target_arch = "wasm32"))]
        let lan_discovery_task = if config.enable_lan_discovery {
            config.secret_key_bytes.as_ref().map(|seed| {
                lan_discovery::spawn_lan_discovery(
                    endpoint.clone(),
                    *seed.expose_secret(),
                    local_id,
                    memory_lookup.clone(),
                )
            })
        } else {
            None
        };

        Ok(Arc::new(Self {
            endpoint,
            local_id,
            relay_enabled,
            official_infrastructure_enabled,
            active_relays: AsyncMutex::new(initial_relays.into_iter().collect()),
            memory_lookup,
            gossip,
            state,
            topic_gate: AsyncMutex::new(()),
            mesh_rx: AsyncMutex::new(mesh_rx),
            inbound_rx: AsyncMutex::new(inbound_rx),
            #[cfg(not(target_arch = "wasm32"))]
            dns_check_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_CHECKS)),
            #[cfg(not(target_arch = "wasm32"))]
            _lan_discovery_task: lan_discovery_task,
            _accept_task: accept_task,
            _addr_watch_task: addr_watch_task,
        }))
    }

    /// Returns whether official infrastructure (`presets::N0`) was enabled when this endpoint bound.
    pub fn official_infrastructure_enabled(&self) -> bool {
        self.official_infrastructure_enabled
    }

    /// Hot-reconciles active relays on a running endpoint using add-then-verify-then-remove:
    /// inserts newly desired relays first, waits via event-driven `watch_addr()` for reachability
    /// before retiring the currently active home relay, and retains the active home relay as
    /// fallback if no replacement relay connects. Passing an empty `desired` slice explicitly
    /// clears all active relays (supporting direct-only / relay-disabled transitions).
    pub async fn reconcile_relays(
        &self,
        desired: &[RelayUrl],
    ) -> Result<RelayReconcileReport, HalError> {
        let desired_set: BTreeSet<RelayUrl> = desired.iter().cloned().collect();
        if !self.relay_enabled {
            if desired_set.is_empty() {
                return Ok(RelayReconcileReport {
                    added: Vec::new(),
                    removed: Vec::new(),
                    retained_fallback: Vec::new(),
                    active: Vec::new(),
                });
            }
            return Err(HalError::Net(
                "cannot reconcile relays while relay transport is disabled".into(),
            ));
        }

        let mut active = self.active_relays.lock().await;
        let mut added = Vec::new();
        for url in &desired_set {
            if !active.contains(url) {
                let cfg = Arc::new(RelayConfig::from(url.clone()));
                let _ = self.endpoint.insert_relay(url.clone(), cfg).await;
                active.insert(url.clone());
                added.push(url.clone());
            }
        }

        let to_remove: Vec<RelayUrl> = active
            .iter()
            .filter(|u| !desired_set.contains(*u))
            .cloned()
            .collect();

        let current_home: BTreeSet<RelayUrl> = self.endpoint.addr().relay_urls().cloned().collect();
        let home_is_retiring = !desired_set.is_empty()
            && !current_home.is_empty()
            && current_home.iter().all(|u| !desired_set.contains(u));

        let can_drop_home = if home_is_retiring {
            let mut watcher = self.endpoint.watch_addr();
            if watcher.get().relay_urls().any(|u| desired_set.contains(u)) {
                true
            } else {
                let mut addr_stream = watcher.stream();
                let verify_fut = async {
                    while let Some(addr) = addr_stream.next().await {
                        if addr.relay_urls().any(|u| desired_set.contains(u)) {
                            return true;
                        }
                    }
                    false
                };
                tokio::select! {
                    reached = verify_fut => reached,
                    () = n0_future::time::sleep(RELAY_VERIFY_TIMEOUT) => false,
                }
            }
        } else {
            true
        };

        let mut removed = Vec::new();
        let mut retained_fallback = Vec::new();
        for url in to_remove {
            if !can_drop_home && current_home.contains(&url) {
                retained_fallback.push(url);
                continue;
            }
            let _ = self.endpoint.remove_relay(&url).await;
            active.remove(&url);
            removed.push(url);
        }

        if (!added.is_empty() || !removed.is_empty())
            && let Ok(guard) = self.state.lock()
            && let DriverState::Running(ref running) = *guard
        {
            drop(
                running
                    .mesh_tx
                    .try_send(QueuedMeshEvent::new_uncounted(MeshEvent::NetworkChanged)),
            );
        }

        Ok(RelayReconcileReport {
            added,
            removed,
            retained_fallback,
            active: active.iter().cloned().collect(),
        })
    }

    /// Returns this endpoint's live dialable [`EndpointAddr`] (direct IPs + relay info).
    pub fn local_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Registers a remote peer's [`EndpointAddr`] in local `MemoryLookup` so `connect`
    /// and `join_topic` can dial it directly without external relay/DNS lookup.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        self.memory_lookup.add_endpoint_info(addr);
    }

    /// Closes all topics (terminating `next_mesh_event()` cleanly with `None`), cached peer
    /// connections, `iroh-gossip`, and the underlying `iroh::Endpoint`.
    pub async fn close(&self) {
        let taken = {
            let Ok(mut guard) = self.state.lock() else {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort gossip shutdown when driver state mutex is poisoned"
                )]
                let _ = self.gossip.shutdown().await;
                self.endpoint.close().await;
                return;
            };
            std::mem::replace(&mut *guard, DriverState::Closed)
        };
        if let DriverState::Running(running) = taken {
            // Dropping `running.mesh_tx` plus `running.topics` causes `next_mesh_event()` to yield `None`.
            drop(running.mesh_tx);
            drop(running.topics);
            for list in running.outbound_conns.into_values() {
                for conn in list {
                    conn.close(VarInt::from_u32(0), b"driver-shutdown");
                }
            }
            for list in running.inbound_conns.into_values() {
                for conn in list {
                    conn.close(VarInt::from_u32(0), b"driver-shutdown");
                }
            }
            for list in running.gossip_inbound_conns.into_values() {
                for conn in list {
                    conn.close(VarInt::from_u32(0), b"driver-shutdown");
                }
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "gossip shutdown is best-effort during endpoint teardown"
        )]
        let _ = self.gossip.shutdown().await;
        self.endpoint.close().await;
    }

    async fn dial_connection(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> Result<Arc<dyn RawConnection>, HalError> {
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
            if !matches!(&*guard, DriverState::Running(_)) {
                return Err(HalError::Closed);
            }
        }

        let remote_key = PublicKey::from_bytes(peer.as_bytes())
            .map_err(|e| HalError::Net(format!("invalid peer endpoint id: {e}")))?;
        let conn = tokio::select! {
            res = self.endpoint.connect(remote_key, alpn.as_bytes()) => {
                res.map_err(|e| HalError::Net(format!("iroh connect: {e}")))?
            }
            () = n0_future::time::sleep(OUTBOUND_CONNECT_TIMEOUT) => {
                return Err(HalError::Net("iroh connect timed out".into()));
            }
        };

        let stable_id = conn.stable_id();
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
            let DriverState::Running(running) = &mut *guard else {
                conn.close(VarInt::from_u32(0), b"driver-closed");
                return Err(HalError::Closed);
            };
            let list = running.outbound_conns.entry(peer).or_default();
            list.retain(|c| c.close_reason().is_none());
            list.push(conn.clone());
        }
        let guard = OutboundConnGuard {
            state: Arc::clone(&self.state),
            peer,
            stable_id,
        };
        Ok(Arc::new(IrohRawConnection {
            conn,
            peer,
            alpn,
            stream_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS_PER_CONN)),
            _outbound_guard: Some(guard),
            _inbound_guard: None,
            _inbound_slot_permit: None,
        }))
    }
}

impl RawNetPort for IrohNetDriver {
    fn local_endpoint_id(&self) -> EndpointId {
        self.local_id
    }

    fn max_mesh_frame_bytes(&self) -> usize {
        GOSSIP_CONFIG_MAX_MESSAGE_SIZE.saturating_sub(GOSSIP_ENVELOPE_OVERHEAD_BYTES)
    }

    fn local_addrs(&self) -> Vec<String> {
        let addr = self.endpoint.addr();
        let mut out = Vec::new();
        for ip in addr.ip_addrs() {
            out.push(ip.to_string());
        }
        for relay in addr.relay_urls() {
            out.push(relay.to_string());
        }
        out
    }

    fn local_relay_urls(&self) -> Vec<String> {
        self.endpoint
            .addr()
            .relay_urls()
            .map(ToString::to_string)
            .collect()
    }

    fn wait_local_addrs_ready(&self, timeout: Duration) -> HalFuture<'_, ()> {
        Box::pin(async move {
            if !self.relay_enabled || self.endpoint.addr().relay_urls().next().is_some() {
                return;
            }
            tokio::select! {
                () = self.endpoint.online() => {}
                () = n0_future::time::sleep(timeout) => {}
            }
        })
    }

    fn add_peer_addrs(&self, peer: EndpointId, addrs: Vec<String>) {
        const MAX_ADDRS_PER_PEER_HINT: usize = 16;
        let Ok(pk) = PublicKey::from_bytes(peer.as_bytes()) else {
            return;
        };
        let mut ep_addr = EndpointAddr::new(pk);
        let mut added = 0usize;
        #[cfg(not(target_arch = "wasm32"))]
        let mut hostname_relays: Vec<iroh::RelayUrl> = Vec::new();
        for raw in addrs {
            if added >= MAX_ADDRS_PER_PEER_HINT {
                break;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                continue;
            }
            if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
                if sock.port() == 0 || is_forbidden_peer_socket_ip(sock.ip()) {
                    continue;
                }
                ep_addr = ep_addr.with_ip_addr(sock);
                added += 1;
            } else if is_safe_peer_relay_url(trimmed)
                && let Ok(url) = trimmed.parse::<iroh::RelayUrl>()
            {
                let host_is_ip = url.host_str().is_some_and(|h| {
                    h.trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok()
                });
                if host_is_ip {
                    ep_addr = ep_addr.with_relay_url(url);
                    added += 1;
                } else {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        hostname_relays.push(url);
                        added += 1;
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        ep_addr = ep_addr.with_relay_url(url);
                        added += 1;
                    }
                }
            }
        }
        if !ep_addr.addrs.is_empty() {
            self.memory_lookup.add_endpoint_info(ep_addr);
        }
        #[cfg(not(target_arch = "wasm32"))]
        if !hostname_relays.is_empty()
            && let Ok(permit) = Arc::clone(&self.dns_check_sem).try_acquire_owned()
        {
            let lookup = self.memory_lookup.clone();
            let _task = spawn(async move {
                let _permit = permit;
                let mut verified_addr = EndpointAddr::new(pk);
                let mut any_verified = false;
                for url in hostname_relays {
                    let Some(host) = url.host_str().map(ToOwned::to_owned) else {
                        continue;
                    };
                    let port = url.port().unwrap_or(443);
                    let lookup_res = tokio::select! {
                        res = tokio::net::lookup_host((host.as_str(), port)) => Some(res),
                        () = n0_future::time::sleep(DNS_SSRF_CHECK_TIMEOUT) => None,
                    };
                    if let Some(Ok(addrs_iter)) = lookup_res {
                        let ips: Vec<std::net::IpAddr> = addrs_iter.map(|s| s.ip()).collect();
                        if verify_resolved_relay_ips(&ips) {
                            verified_addr = verified_addr.with_relay_url(url);
                            any_verified = true;
                        }
                    }
                }
                if any_verified {
                    lookup.add_endpoint_info(verified_addr);
                }
            });
        }
    }

    fn join_topic(
        &self,
        topic: TopicId,
        bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            // Serialize join/leave transitions to prevent concurrent double-subscription races.
            let _gate = self.topic_gate.lock().await;
            let peers: Vec<iroh::EndpointId> = bootstrap_peers
                .into_iter()
                .filter(|p| *p != self.local_id)
                .filter_map(|p| PublicKey::from_bytes(p.as_bytes()).ok())
                .collect();

            let (existing_sender, mesh_tx) = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
                let DriverState::Running(running) = &*guard else {
                    return Err(HalError::Closed);
                };
                (
                    running.topics.get(&topic).map(|t| t.sender.clone()),
                    running.mesh_tx.clone(),
                )
            };

            if let Some(sender) = existing_sender {
                if !peers.is_empty() {
                    sender
                        .join_peers(peers)
                        .await
                        .map_err(|e| HalError::Net(format!("gossip join_peers: {e}")))?;
                }
                return Ok(());
            }

            let gossip_topic = iroh_gossip::TopicId::from_bytes(*topic.as_bytes());
            let opts = JoinOptions::with_bootstrap(peers);
            let handle = self
                .gossip
                .subscribe_with_opts(gossip_topic, opts)
                .await
                .map_err(|e| HalError::Net(format!("gossip subscribe: {e}")))?;
            let (sender, receiver) = handle.split();
            let forwarder = spawn_topic_forwarder(topic, receiver, mesh_tx);

            let mut guard = self
                .state
                .lock()
                .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
            let DriverState::Running(running) = &mut *guard else {
                return Err(HalError::Closed);
            };
            running.topics.insert(
                topic,
                ActiveTopic {
                    sender,
                    _forwarder: forwarder,
                },
            );
            Ok(())
        })
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _gate = self.topic_gate.lock().await;
            let removed = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
                match &mut *guard {
                    DriverState::Running(running) => running.topics.remove(&topic),
                    DriverState::Closed => None,
                }
            };
            drop(removed);
            Ok(())
        })
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if frame.len() > self.max_mesh_frame_bytes() {
                return Err(HalError::Net(format!(
                    "mesh frame {} exceeds max_mesh_frame_bytes {}",
                    frame.len(),
                    self.max_mesh_frame_bytes()
                )));
            }
            let sender = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
                let DriverState::Running(running) = &*guard else {
                    return Err(HalError::Closed);
                };
                running
                    .topics
                    .get(&topic)
                    .map(|t| t.sender.clone())
                    .ok_or_else(|| HalError::Net("topic not joined".into()))?
            };
            sender
                .broadcast(frame)
                .await
                .map_err(|e| HalError::Net(format!("gossip broadcast: {e}")))?;
            Ok(())
        })
    }

    fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>> {
        Box::pin(async move {
            let mut rx = self.mesh_rx.lock().await;
            rx.recv().await.and_then(QueuedMeshEvent::into_event)
        })
    }

    fn connect(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>> {
        Box::pin(async move { self.dial_connection(peer, alpn).await })
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        Box::pin(async move {
            let mut rx = self.inbound_rx.lock().await;
            rx.recv().await
        })
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        Box::pin(async move {
            let to_close = {
                let Ok(mut guard) = self.state.lock() else {
                    return;
                };
                let DriverState::Running(running) = &mut *guard else {
                    return;
                };
                let mut list = Vec::new();
                if let Some(out_list) = running.outbound_conns.remove(&peer) {
                    list.extend(out_list);
                }
                if let Some(in_list) = running.inbound_conns.remove(&peer) {
                    list.extend(in_list);
                }
                if let Some(g_list) = running.gossip_inbound_conns.remove(&peer) {
                    list.extend(g_list);
                }
                list
            };
            for conn in to_close {
                conn.close(VarInt::from_u32(0), b"peer-disconnected");
            }
        })
    }
}

fn spawn_topic_forwarder(
    topic: TopicId,
    mut receiver: GossipReceiver,
    tx: mpsc::Sender<QueuedMeshEvent>,
) -> AbortOnDropHandle<()> {
    let topic_queued = Arc::new(AtomicUsize::new(0));
    AbortOnDropHandle::new(spawn(async move {
        let mut lagged_pending = false;
        while let Some(item) = receiver.next().await {
            let (event, is_message) = match item {
                Ok(GossipEvent::Received(msg)) => (
                    MeshEvent::Message {
                        topic,
                        from: EndpointId::from_bytes(*msg.delivered_from.as_bytes()),
                        frame: msg.content,
                    },
                    true,
                ),
                Ok(GossipEvent::NeighborUp(peer)) => (
                    MeshEvent::NeighborUp {
                        topic,
                        peer: EndpointId::from_bytes(*peer.as_bytes()),
                    },
                    false,
                ),
                Ok(GossipEvent::NeighborDown(peer)) => (
                    MeshEvent::NeighborDown {
                        topic,
                        peer: EndpointId::from_bytes(*peer.as_bytes()),
                    },
                    false,
                ),
                Ok(GossipEvent::Lagged) => (MeshEvent::Lagged { topic }, false),
                Ok(_) => continue,
                Err(_) => break,
            };
            if is_message {
                if topic_queued.load(Ordering::Relaxed) >= MAX_QUEUED_EVENTS_PER_TOPIC {
                    lagged_pending = true;
                    continue;
                }
                if lagged_pending {
                    match tx.try_send(QueuedMeshEvent::new_uncounted(MeshEvent::Lagged { topic })) {
                        Ok(()) => lagged_pending = false,
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                match tx.try_send(QueuedMeshEvent::new_counted(event, &topic_queued)) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        lagged_pending = true;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            } else if tx
                .send(QueuedMeshEvent::new_uncounted(event))
                .await
                .is_err()
            {
                break;
            }
        }
    }))
}

struct OutboundConnGuard {
    state: Arc<Mutex<DriverState>>,
    peer: EndpointId,
    stable_id: usize,
}

impl Drop for OutboundConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock()
            && let DriverState::Running(running) = &mut *guard
            && let Some(list) = running.outbound_conns.get_mut(&self.peer)
        {
            list.retain(|c| c.stable_id() != self.stable_id && c.close_reason().is_none());
            if list.is_empty() {
                running.outbound_conns.remove(&self.peer);
            }
        }
    }
}

struct IrohRawConnection {
    conn: Connection,
    peer: EndpointId,
    alpn: AlpnId,
    stream_sem: Arc<Semaphore>,
    _outbound_guard: Option<OutboundConnGuard>,
    _inbound_guard: Option<InboundConnGuard>,
    _inbound_slot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl RawConnection for IrohRawConnection {
    fn peer(&self) -> EndpointId {
        self.peer
    }

    fn alpn(&self) -> &AlpnId {
        &self.alpn
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        Box::pin(async move {
            let (send, recv) = tokio::select! {
                res = self.conn.open_bi() => {
                    res.map_err(|e| HalError::Net(format!("iroh open_bi: {e}")))?
                }
                () = n0_future::time::sleep(OUTBOUND_CONNECT_TIMEOUT) => {
                    return Err(HalError::Net("iroh open_bi timed out".into()));
                }
            };
            Ok(Box::new(IrohByteStream::new(send, recv)) as Box<dyn ByteStream>)
        })
    }

    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>> {
        Box::pin(async move {
            while let Ok((mut send, mut recv)) = self.conn.accept_bi().await {
                let Ok(stream_permit) = Arc::clone(&self.stream_sem).try_acquire_owned() else {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reset when per-connection stream cap is saturated"
                    )]
                    let _ = send.reset(VarInt::from_u32(0));
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort stop when per-connection stream cap is saturated"
                    )]
                    let _ = recv.stop(VarInt::from_u32(0));
                    continue;
                };
                return Some(
                    Box::new(IrohByteStream::with_permit(send, recv, stream_permit))
                        as Box<dyn ByteStream>,
                );
            }
            None
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            self.conn.close(VarInt::from_u32(0), b"connection-closed");
        })
    }

    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    fn remote_ip(&self) -> Option<std::net::IpAddr> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let paths = self.conn.paths();
            let mut fallback = None;
            for path in paths.iter() {
                if let iroh::TransportAddr::Ip(sock) = path.remote_addr() {
                    if path.is_selected() {
                        return Some(sock.ip());
                    }
                    if fallback.is_none() {
                        fallback = Some(sock.ip());
                    }
                }
            }
            fallback
        }
        #[cfg(target_arch = "wasm32")]
        {
            None
        }
    }
}

struct InboundConnGuard {
    state: Arc<Mutex<DriverState>>,
    peer: EndpointId,
    stable_id: usize,
    pool: InboundPool,
}

impl Drop for InboundConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock()
            && let DriverState::Running(running) = &mut *guard
        {
            let map = running.inbound_pool_mut(self.pool);
            if let Some(list) = map.get_mut(&self.peer) {
                list.retain(|c| c.stable_id() != self.stable_id && c.close_reason().is_none());
                if list.is_empty() {
                    map.remove(&self.peer);
                }
            }
        }
    }
}

fn addr_snapshot(addr: &EndpointAddr) -> (BTreeSet<SocketAddr>, BTreeSet<String>) {
    let ips = addr.ip_addrs().copied().collect();
    let relays = addr.relay_urls().map(ToString::to_string).collect();
    (ips, relays)
}

async fn run_addr_watch_loop(endpoint: Endpoint, state: Arc<Mutex<DriverState>>) {
    let mut watcher = endpoint.watch_addr();
    let mut last_snapshot = addr_snapshot(&watcher.get());
    let mut stream = watcher.stream();
    while let Some(addr) = stream.next().await {
        let next_snapshot = addr_snapshot(&addr);
        if next_snapshot == last_snapshot {
            continue;
        }
        last_snapshot = next_snapshot;
        let Ok(guard) = state.lock() else {
            break;
        };
        match *guard {
            DriverState::Running(ref running) => {
                drop(
                    running
                        .mesh_tx
                        .try_send(QueuedMeshEvent::new_uncounted(MeshEvent::NetworkChanged)),
                );
            }
            DriverState::Closed => break,
        }
    }
}

async fn run_accept_loop(
    endpoint: Endpoint,
    gossip: Gossip,
    state: Arc<Mutex<DriverState>>,
    inbound_tx: mpsc::Sender<Arc<dyn RawConnection>>,
) {
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let stream_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_CONNS));
    let gossip_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_GOSSIP_INBOUND_CONNS));
    let mut active_conns: futures_util::stream::FuturesUnordered<AbortOnDropHandle<()>> =
        futures_util::stream::FuturesUnordered::new();
    loop {
        tokio::select! {
            Some(_) = active_conns.next(), if !active_conns.is_empty() => {}
            permit_res = Arc::clone(&handshake_sem).acquire_owned() => {
                let Ok(hs_permit) = permit_res else {
                    break;
                };
                let maybe_incoming = tokio::select! {
                    Some(_) = active_conns.next(), if !active_conns.is_empty() => {
                        drop(hs_permit);
                        continue;
                    }
                    inc = endpoint.accept() => inc,
                };
                let Some(incoming) = maybe_incoming else {
                    break;
                };
                let gossip = gossip.clone();
                let state = Arc::clone(&state);
                let inbound_tx = inbound_tx.clone();
                let stream_sem = Arc::clone(&stream_sem);
                let gossip_sem = Arc::clone(&gossip_sem);
                active_conns.push(AbortOnDropHandle::new(spawn(async move {
                    let conn_res = tokio::select! {
                        res = incoming => Some(res),
                        () = n0_future::time::sleep(INBOUND_HANDSHAKE_TIMEOUT) => None,
                    };
                    drop(hs_permit);
                    let Some(Ok(conn)) = conn_res else {
                        return;
                    };
                    let alpn_bytes = conn.alpn().to_vec();
                    let pool = if alpn_bytes.as_slice() == iroh_gossip::ALPN {
                        InboundPool::Gossip
                    } else {
                        InboundPool::Stream
                    };
                    let slot_permit = match pool {
                        InboundPool::Gossip => gossip_sem.try_acquire_owned().ok(),
                        InboundPool::Stream => stream_sem.try_acquire_owned().ok(),
                    };
                    let Some(slot_permit) = slot_permit else {
                        conn.close(VarInt::from_u32(0), b"inbound-capacity");
                        return;
                    };
                    let peer = EndpointId::from_bytes(*conn.remote_id().as_bytes());
                    let stable_id = conn.stable_id();
                    {
                        let Ok(mut guard) = state.lock() else {
                            conn.close(VarInt::from_u32(0), b"driver-poisoned");
                            return;
                        };
                        let DriverState::Running(running) = &mut *guard else {
                            conn.close(VarInt::from_u32(0), b"driver-closed");
                            return;
                        };
                        let list = running.inbound_pool_mut(pool).entry(peer).or_default();
                        list.retain(|c| c.close_reason().is_none());
                        if list.len() >= MAX_INBOUND_CONNS_PER_PEER {
                            conn.close(VarInt::from_u32(0), b"per-peer-limit");
                            return;
                        }
                        list.push(conn.clone());
                    }
                    let conn_guard = InboundConnGuard {
                        state: Arc::clone(&state),
                        peer,
                        stable_id,
                        pool,
                    };

                    if pool == InboundPool::Gossip {
                        let _slot_permit = slot_permit;
                        let _conn_guard = conn_guard;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "per-connection gossip handler failure closes only that peer connection"
                        )]
                        let _ = gossip.handle_connection(conn).await;
                        return;
                    }
                    let Ok(alpn_id) = AlpnId::try_from_bytes(&alpn_bytes) else {
                        conn.close(VarInt::from_u32(0), b"invalid-alpn");
                        return;
                    };
                    let raw_conn: Arc<dyn RawConnection> = Arc::new(IrohRawConnection {
                        conn: conn.clone(),
                        peer,
                        alpn: alpn_id,
                        stream_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS_PER_CONN)),
                        _outbound_guard: None,
                        _inbound_guard: Some(conn_guard),
                        _inbound_slot_permit: Some(slot_permit),
                    });
                    if inbound_tx.send(raw_conn).await.is_err() {
                        conn.close(VarInt::from_u32(0), b"driver-closed");
                    }
                })));
            }
        }
    }
}

/// Rejects link-local, unspecified, multicast, and broadcast IPs in untrusted peer socket hints
/// while preserving loopback/LAN direct addresses for local P2P hole-punching and tests.
fn is_forbidden_peer_socket_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || o[0] == 0
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6.to_ipv4_mapped().is_some_and(|v4| is_forbidden_peer_socket_ip(std::net::IpAddr::V4(v4)))
        }
    }
}

/// Validates DNS-resolved IPs for an untrusted peer relay hint: must resolve to at least one
/// address and EVERY resolved address must be a globally routable public IP (prevents SSRF
/// via dual-record or private-IP DNS hints).
#[cfg(not(target_arch = "wasm32"))]
fn verify_resolved_relay_ips(ips: &[std::net::IpAddr]) -> bool {
    !ips.is_empty()
        && ips
            .iter()
            .all(|&ip| !node_substrate::hal::is_non_public_ip(ip))
}

/// Validates untrusted peer relay URL hints strictly against SSRF:
/// requires `https://`, forbids userinfo/query/fragment, and rejects loopback/private/link-local
/// IPs and local/internal/metadata DNS suffixes.
fn is_safe_peer_relay_url(raw: &str) -> bool {
    if raw.contains('?') || raw.contains('#') {
        return false;
    }
    let Ok(url) = raw.parse::<iroh::RelayUrl>() else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower == "metadata.google.internal"
    {
        return false;
    }
    let stripped = lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
        return !node_substrate::hal::is_non_public_ip(ip);
    }
    true
}

/// Phase-carrying send-half state: transitions to `Poisoned` and resets the stream on any partial
/// write error so subsequent `send_frame` calls can never corrupt framing mid-stream.
enum SendHalfState {
    Open(SendStream),
    Finished,
    Poisoned,
}

/// Phase-carrying receive-half state: transitions to `Closed` on `close()`, EOF, or protocol error
/// so post-close reads never pull stale bytes from a stopped stream.
enum RecvHalfState {
    Open(RecvStream),
    Closed,
}

/// Framed length-delimited QUIC bidirectional stream implementing [`ByteStream`].
struct IrohByteStream {
    send: AsyncMutex<SendHalfState>,
    recv: AsyncMutex<RecvHalfState>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for IrohByteStream {
    fn drop(&mut self) {
        if let SendHalfState::Open(stream) = self.send.get_mut() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate QUIC stream reset errors"
            )]
            let _ = stream.reset(VarInt::from_u32(0));
        }
        if let RecvHalfState::Open(stream) = self.recv.get_mut() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate QUIC recv stop errors"
            )]
            let _ = stream.stop(VarInt::from_u32(0));
        }
    }
}

impl IrohByteStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: AsyncMutex::new(SendHalfState::Open(send)),
            recv: AsyncMutex::new(RecvHalfState::Open(recv)),
            _permit: None,
        }
    }

    fn with_permit(
        send: SendStream,
        recv: RecvStream,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            send: AsyncMutex::new(SendHalfState::Open(send)),
            recv: AsyncMutex::new(RecvHalfState::Open(recv)),
            _permit: Some(permit),
        }
    }
    fn recv_frame_with_cap(
        &self,
        cap_bytes: usize,
        corrupt_on_cap: bool,
    ) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let mut guard = self.recv.lock().await;
            let RecvHalfState::Open(stream) = &mut *guard else {
                return Ok(None);
            };
            let mut header = [0u8; 8];
            match stream.read_exact(&mut header).await {
                Ok(()) => {}
                Err(ReadExactError::FinishedEarly(0)) => {
                    *guard = RecvHalfState::Closed;
                    return Ok(None);
                }
                Err(e) => {
                    *guard = RecvHalfState::Closed;
                    return Err(HalError::Net(format!("quic read header: {e}")));
                }
            }
            let declared = u64::from_be_bytes(header);
            let effective_cap = cap_bytes.min(MAX_STREAM_FRAME_BYTES);
            let Some(length) = usize::try_from(declared)
                .ok()
                .filter(|n| *n <= effective_cap)
            else {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "stopping QUIC recv stream on oversize frame cap violation"
                )]
                let _ = stream.stop(VarInt::from_u32(0));
                *guard = RecvHalfState::Closed;
                return Err(if corrupt_on_cap {
                    HalError::Corrupt(format!(
                        "incoming frame length {declared} exceeds limit {effective_cap}"
                    ))
                } else {
                    HalError::Net(format!(
                        "incoming frame length {declared} exceeds cap {effective_cap}"
                    ))
                });
            };
            let mut buf = Vec::new();
            while buf.len() < length {
                let remaining = length.saturating_sub(buf.len());
                let chunk = match stream.read_chunk(remaining).await {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        *guard = RecvHalfState::Closed;
                        return Err(HalError::Net("unexpected EOF mid-frame".into()));
                    }
                    Err(e) => {
                        *guard = RecvHalfState::Closed;
                        return Err(HalError::Net(format!("quic read chunk: {e}")));
                    }
                };
                if let Err(e) = buf.try_reserve(chunk.len()) {
                    *guard = RecvHalfState::Closed;
                    return Err(HalError::Net(format!("frame alloc: {e}")));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(Some(Bytes::from(buf)))
        })
    }
}

impl ByteStream for IrohByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if frame.len() > MAX_STREAM_FRAME_BYTES {
                return Err(HalError::Net(format!(
                    "frame length {} exceeds max {}",
                    frame.len(),
                    MAX_STREAM_FRAME_BYTES
                )));
            }
            let mut guard = self.send.lock().await;
            let SendHalfState::Open(stream) = &mut *guard else {
                return Err(HalError::Closed);
            };
            let len_bytes = (frame.len() as u64).to_be_bytes();
            if let Err(e) = stream.write_all(&len_bytes).await {
                if let SendHalfState::Open(mut bad) =
                    std::mem::replace(&mut *guard, SendHalfState::Poisoned)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "resetting poisoned stream after partial write failure"
                    )]
                    let _ = bad.reset(VarInt::from_u32(0));
                }
                return Err(HalError::Net(format!("quic write len: {e}")));
            }
            if let Err(e) = stream.write_all(&frame).await {
                if let SendHalfState::Open(mut bad) =
                    std::mem::replace(&mut *guard, SendHalfState::Poisoned)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "resetting poisoned stream after partial body write failure"
                    )]
                    let _ = bad.reset(VarInt::from_u32(0));
                }
                return Err(HalError::Net(format!("quic write body: {e}")));
            }
            Ok(())
        })
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.recv_frame_with_cap(MAX_STREAM_FRAME_BYTES, false)
    }

    fn recv_frame_bounded(
        &self,
        max_bytes: usize,
    ) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.recv_frame_with_cap(max_bytes, true)
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            let mut s = self.send.lock().await;
            if let SendHalfState::Open(mut stream) =
                std::mem::replace(&mut *s, SendHalfState::Finished)
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "stream may already be reset or closed by remote peer"
                )]
                let _ = stream.finish();
            }
            drop(s);
            let mut r = self.recv.lock().await;
            // Dropping the taken `RecvStream` after stop() guarantees subsequent `recv_frame()` returns None.
            if let RecvHalfState::Open(mut stream) =
                std::mem::replace(&mut *r, RecvHalfState::Closed)
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "recv half may already be closed"
                )]
                let _ = stream.stop(VarInt::from_u32(0));
            }
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn driver_iroh_enforces_frame_bounds_and_clean_close_terminates_mesh() {
        let test_alpn = AlpnId::try_from_bytes(b"test/driver-iroh/1").expect("alpn");
        let cfg = IrohDriverConfig {
            alpns: BTreeSet::from([test_alpn.clone()]),
            secret_key_bytes: None,
            transport_mode: IrohTransportMode::DirectOnly { bind_addr: None },
            enable_lan_discovery: false,
        };
        let a = IrohNetDriver::bind(cfg.clone()).await.expect("bind a");
        let b = IrohNetDriver::bind(cfg).await.expect("bind b");
        a.add_peer_addr(b.local_addr());
        b.add_peer_addr(a.local_addr());

        // 1. Oversized gossip frame (> max_mesh_frame_bytes) rejected immediately
        let topic = TopicId::from_bytes([0x11; 32]);
        a.join_topic(topic, vec![b.local_endpoint_id()])
            .await
            .expect("join");
        let oversized_mesh = Bytes::from(vec![0u8; a.max_mesh_frame_bytes() + 1]);
        assert!(
            a.broadcast(topic, oversized_mesh).await.is_err(),
            "Gossip frame exceeding max_mesh_frame_bytes must be rejected"
        );

        // 2. Oversized stream frame (> MAX_STREAM_FRAME_BYTES) rejected before wire send,
        //    plus symmetric bidirectional open_bi / accept_bi over ONE connection!
        let client_conn = a
            .connect(b.local_endpoint_id(), test_alpn)
            .await
            .expect("connect");
        let server_conn = tokio::time::timeout(Duration::from_secs(3), b.accept_connection())
            .await
            .expect("accept_connection timeout")
            .expect("server_conn");
        assert_eq!(
            client_conn.remote_ip(),
            Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "Direct IP QUIC connection must expose observed remote IP"
        );
        assert_eq!(
            server_conn.remote_ip(),
            Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "Accepted direct IP QUIC connection must expose observed remote IP"
        );
        let client_stream = client_conn.open_bi().await.expect("open_bi");
        let oversized_stream = Bytes::from(vec![0u8; MAX_STREAM_FRAME_BYTES + 1]);
        assert!(
            client_stream.send_frame(oversized_stream).await.is_err(),
            "Stream frame exceeding MAX_STREAM_FRAME_BYTES must be rejected"
        );

        // Dropping unfinished stream triggers QUIC reset (server observes error/close, never hangs)
        client_stream
            .send_frame(Bytes::from_static(b"hello-raw"))
            .await
            .expect("send valid");
        let server_stream = tokio::time::timeout(Duration::from_secs(3), server_conn.accept_bi())
            .await
            .expect("accept_bi timeout")
            .expect("server_stream");
        assert_eq!(
            server_stream.recv_frame().await.expect("recv"),
            Some(Bytes::from_static(b"hello-raw"))
        );
        // Reverse direction: server opens a bi-stream back to client over the SAME connection!
        let reverse_server = server_conn.open_bi().await.expect("reverse open_bi");
        reverse_server
            .send_frame(Bytes::from_static(b"reverse-ping"))
            .await
            .expect("reverse send");
        let reverse_client = tokio::time::timeout(Duration::from_secs(3), client_conn.accept_bi())
            .await
            .expect("reverse accept_bi timeout")
            .expect("reverse_client");
        assert_eq!(
            reverse_client.recv_frame().await.expect("reverse recv"),
            Some(Bytes::from_static(b"reverse-ping"))
        );
        reverse_server.close().await;
        reverse_client.close().await;

        drop(client_stream); // Drops WITHOUT close() -> QUIC reset!
        let after_reset = tokio::time::timeout(Duration::from_secs(3), server_stream.recv_frame())
            .await
            .expect("reset timeout");
        assert!(
            after_reset.is_err() || matches!(after_reset, Ok(None)),
            "Dropped unfinished stream must reset/close remote receiver"
        );
        client_conn.close().await;
        server_conn.close().await;

        // 3. `close()` MUST cleanly terminate `next_mesh_event()` with `None` (never hang!)
        let b_mesh = Arc::clone(&b);
        let mesh_waiter = tokio::spawn(async move { b_mesh.next_mesh_event().await });
        b.close().await;
        let ended = tokio::time::timeout(Duration::from_secs(3), mesh_waiter)
            .await
            .expect("close must unblock next_mesh_event")
            .expect("join");
        assert!(
            ended.is_none(),
            "next_mesh_event must return None after close()"
        );
        a.close().await;
    }

    #[test]
    fn iroh_driver_config_debug_redacts_secret_key() {
        let cfg = IrohDriverConfig {
            secret_key_bytes: Some(EndpointSecretSeed::from_bytes([0xAB; 32])),
            ..IrohDriverConfig::default()
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("171"));
    }

    #[test]
    fn peer_relay_url_ssrf_guard_blocks_private_metadata_and_mixed_dns_records() {
        for blocked in [
            "http://relay.example.com",
            "https://localhost:8443",
            "https://sub.localhost",
            "https://printer.local",
            "https://metadata.google.internal",
            "https://service.corp.internal",
            "https://router.home.arpa",
            "https://127.0.0.1:8443",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://169.254.169.254",
            "https://100.64.0.1",
            "https://198.18.0.1",
            "https://[::1]:8443",
            "https://[fc00::1]",
            "https://[fe80::1]",
            "https://[::ffff:127.0.0.1]",
            "https://user:pass@relay.example.com",
            "https://relay.example.com/?q=1",
        ] {
            assert!(
                !is_safe_peer_relay_url(blocked),
                "SSRF guard must reject {blocked}"
            );
        }
        assert!(is_safe_peer_relay_url("https://relay.example.com:8443"));
        assert!(is_safe_peer_relay_url("https://1.1.1.1:443"));

        let pub_v4: std::net::IpAddr = "1.1.1.1".parse().expect("ip");
        let priv_v4: std::net::IpAddr = "10.0.0.5".parse().expect("ip");
        let meta_v4: std::net::IpAddr = "169.254.169.254".parse().expect("ip");
        let pub_v6: std::net::IpAddr = "2606:4700:4700::1111".parse().expect("ip");
        let mapped_loopback: std::net::IpAddr = "::ffff:127.0.0.1".parse().expect("ip");

        assert!(!verify_resolved_relay_ips(&[]));
        assert!(verify_resolved_relay_ips(&[pub_v4, pub_v6]));
        assert!(!verify_resolved_relay_ips(&[pub_v4, priv_v4]));
        assert!(!verify_resolved_relay_ips(&[pub_v4, meta_v4]));
        assert!(!verify_resolved_relay_ips(&[mapped_loopback]));
        for special in [
            "0.1.2.3",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "2001::1",
            "2002:7f00:0001::1",
        ] {
            let ip: std::net::IpAddr = special.parse().expect("special ip");
            assert!(
                !verify_resolved_relay_ips(&[ip]),
                "special non-public IP must be blocked: {special}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "live network test: run with CUSTOM_IROH_RELAY_URLS=https://... cargo test -p driver-iroh -- --ignored --nocapture"]
    #[allow(
        clippy::print_stderr,
        reason = "manual ignored live-network smoke test prints observed home relay URLs"
    )]
    async fn live_custom_relay_end_to_end_stream_and_fallback_selection() {
        let policy = RelayPolicy::from_runtime_env().expect("runtime env relay policy");
        let RelayPolicy::Custom(ref custom) = policy else {
            panic!("set {ENV_CUSTOM_IROH_RELAY_URLS} before running this ignored live test");
        };
        let expected_custom = custom.custom_urls()[0].to_string();
        let test_alpn = AlpnId::try_from_bytes(b"test/live-relay-smoke/1").expect("alpn");

        // 1. Verify native iroh latency-based selection with RuntimeEnv (custom + default fallback).
        let probe_cfg = IrohDriverConfig {
            alpns: BTreeSet::from([test_alpn.clone()]),
            secret_key_bytes: None,
            transport_mode: IrohTransportMode::RelayEnabled {
                bind_addr: None,
                relay_policy: RelayPolicy::RuntimeEnv,
            },
            enable_lan_discovery: false,
        };
        let a = IrohNetDriver::bind(probe_cfg.clone())
            .await
            .expect("bind a");
        let b = IrohNetDriver::bind(probe_cfg).await.expect("bind b");

        // Wait up to 10s for both endpoints to establish a home relay.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let (mut a_relays, mut b_relays) = (Vec::new(), Vec::new());
        while tokio::time::Instant::now() < deadline {
            a_relays = a
                .local_addrs()
                .into_iter()
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .collect();
            b_relays = b
                .local_addrs()
                .into_iter()
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .collect();
            if !a_relays.is_empty() && !b_relays.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !a_relays.is_empty() && !b_relays.is_empty(),
            "endpoints must connect to a home relay; a={a_relays:?}, b={b_relays:?}"
        );
        eprintln!(
            "LIVE_HOME_RELAYS: expected_custom={expected_custom} a={a_relays:?} b={b_relays:?}"
        );

        // 2. Force relay-only dialing by providing ONLY the custom relay URL (zero direct IP addrs).
        a.add_peer_addrs(b.local_endpoint_id(), vec![expected_custom.clone()]);
        b.add_peer_addrs(a.local_endpoint_id(), vec![expected_custom]);

        let client_conn = tokio::time::timeout(
            Duration::from_secs(15),
            a.connect(b.local_endpoint_id(), test_alpn),
        )
        .await
        .expect("connect timeout")
        .expect("connect over relay");
        let stream = client_conn.open_bi().await.expect("open_bi");

        stream
            .send_frame(Bytes::from_static(b"ping-over-custom-relay"))
            .await
            .expect("send frame");

        let server_conn = tokio::time::timeout(Duration::from_secs(10), b.accept_connection())
            .await
            .expect("accept_connection timeout")
            .expect("server_conn");
        let server_stream = tokio::time::timeout(Duration::from_secs(10), server_conn.accept_bi())
            .await
            .expect("accept_bi timeout")
            .expect("server_stream");
        let received = tokio::time::timeout(Duration::from_secs(5), server_stream.recv_frame())
            .await
            .expect("recv timeout")
            .expect("recv result");
        assert_eq!(
            received,
            Some(Bytes::from_static(b"ping-over-custom-relay"))
        );

        server_stream
            .send_frame(Bytes::from_static(b"pong-over-custom-relay"))
            .await
            .expect("echo frame");
        let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv_frame())
            .await
            .expect("echo recv timeout")
            .expect("echo recv result");
        assert_eq!(echoed, Some(Bytes::from_static(b"pong-over-custom-relay")));

        stream.close().await;
        server_stream.close().await;
        client_conn.close().await;
        server_conn.close().await;
        a.close().await;
        b.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn custom_only_policy_disables_official_infra_and_reconciles_relays() {
        let initial_url: RelayUrl = "https://relay-old.example.invalid".parse().expect("url");
        let next_url: RelayUrl = "https://relay-new.example.invalid".parse().expect("url");
        let policy = RelayPolicy::Custom(
            CustomRelayPolicy::new(vec![initial_url.clone()], false).expect("policy"),
        );
        let cfg = IrohDriverConfig {
            alpns: BTreeSet::from([AlpnId::try_from_bytes(b"test/reconcile/1").expect("alpn")]),
            secret_key_bytes: None,
            transport_mode: IrohTransportMode::RelayEnabled {
                bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                relay_policy: policy,
            },
            enable_lan_discovery: false,
        };
        let drv = IrohNetDriver::bind(cfg).await.expect("bind");
        assert!(!drv.official_infrastructure_enabled());

        let report = drv
            .reconcile_relays(std::slice::from_ref(&next_url))
            .await
            .expect("reconcile");
        assert_eq!(report.added, vec![next_url.clone()]);
        assert_eq!(report.removed, vec![initial_url]);
        assert_eq!(report.active, vec![next_url.clone()]);

        let cleared = drv
            .reconcile_relays(&[])
            .await
            .expect("reconcile empty clears relays");
        assert!(cleared.added.is_empty());
        assert_eq!(cleared.removed, vec![next_url]);
        assert!(cleared.retained_fallback.is_empty());
        assert!(cleared.active.is_empty());

        drv.close().await;
    }

    #[test]
    fn bounded_memory_lookup_evicts_least_recently_used_entries() {
        let lookup = BoundedMemoryLookup::new(2);
        let k1 = SecretKey::from_bytes(&[1u8; 32]).public();
        let k2 = SecretKey::from_bytes(&[2u8; 32]).public();
        let k3 = SecretKey::from_bytes(&[3u8; 32]).public();
        lookup.add_endpoint_info(EndpointAddr::new(k1));
        lookup.add_endpoint_info(EndpointAddr::new(k2));
        // Refresh k1 so k2 becomes the least recently used entry.
        lookup.add_endpoint_info(EndpointAddr::new(k1));
        lookup.add_endpoint_info(EndpointAddr::new(k3));
        assert!(lookup.inner_lookup().get_endpoint_info(k1).is_some());
        assert!(lookup.inner_lookup().get_endpoint_info(k2).is_none());
        assert!(lookup.inner_lookup().get_endpoint_info(k3).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn driver_iroh_recv_frame_bounded_rejects_oversize_over_quic() {
        let test_alpn = AlpnId::try_from_bytes(b"test/driver-iroh-bounded/1").expect("alpn");
        let cfg = IrohDriverConfig {
            alpns: BTreeSet::from([test_alpn.clone()]),
            secret_key_bytes: None,
            transport_mode: IrohTransportMode::DirectOnly { bind_addr: None },
            enable_lan_discovery: false,
        };
        let a = IrohNetDriver::bind(cfg.clone()).await.expect("bind a");
        let b = IrohNetDriver::bind(cfg).await.expect("bind b");
        a.add_peer_addr(b.local_addr());
        b.add_peer_addr(a.local_addr());

        let client_conn = a
            .connect(b.local_endpoint_id(), test_alpn)
            .await
            .expect("connect");
        let server_conn = tokio::time::timeout(Duration::from_secs(3), b.accept_connection())
            .await
            .expect("accept_connection timeout")
            .expect("server_conn");

        let client_stream = client_conn.open_bi().await.expect("open_bi");
        client_stream
            .send_frame(Bytes::from(vec![0xAA; 32]))
            .await
            .expect("send small frame");
        client_stream
            .send_frame(Bytes::from(vec![0xBB; 1024]))
            .await
            .expect("send large frame");

        let server_stream = tokio::time::timeout(Duration::from_secs(3), server_conn.accept_bi())
            .await
            .expect("accept_bi timeout")
            .expect("server_stream");

        let small =
            tokio::time::timeout(Duration::from_secs(3), server_stream.recv_frame_bounded(64))
                .await
                .expect("recv small timeout")
                .expect("small frame within limit");
        assert_eq!(small, Some(Bytes::from(vec![0xAA; 32])));

        let oversize =
            tokio::time::timeout(Duration::from_secs(3), server_stream.recv_frame_bounded(64))
                .await
                .expect("recv oversize timeout");
        assert!(
            matches!(oversize, Err(HalError::Corrupt(_))),
            "recv_frame_bounded must reject oversize QUIC frame with HalError::Corrupt, got {oversize:?}"
        );
        assert_eq!(
            server_stream.recv_frame().await.expect("recv after close"),
            None,
            "recv half must transition to Closed after oversize violation"
        );

        client_stream.close().await;
        server_stream.close().await;
        client_conn.close().await;
        server_conn.close().await;
        a.close().await;
        b.close().await;
    }
}
