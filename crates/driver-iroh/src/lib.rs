#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral `iroh` + `iroh-gossip` network driver implementing ONLY `node_substrate::hal::RawNetPort`
//!.
//!
//! Strictly domain-agnostic: zero identity handshakes, zero `PeerCaps`, zero `AccessDomain`,
//! zero hardcoded L3 ALPNs, and zero business or replication protocol knowledge.

use std::collections::BTreeMap;
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::StreamExt;
#[cfg(not(target_arch = "wasm32"))]
use iroh::RelayMode;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, ReadExactError, RecvStream, SendStream, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey};
use iroh_gossip::{Event as GossipEvent, Gossip, GossipReceiver, GossipSender, JoinOptions};
use n0_future::task::{AbortOnDropHandle, spawn};
use node_substrate::hal::{
    AlpnId, ByteStream, EndpointId, HalError, HalFuture, InboundRawStream, MeshEvent, RawNetPort,
    TopicId,
};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use zeroize::Zeroize;

/// Explicit `iroh-gossip` configured max message size.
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
/// Bounded channel capacity for inbound raw streams and mesh events.
const CHANNEL_CAPACITY: usize = 512;

/// Configuration for binding [`IrohNetDriver`].
#[derive(Clone, Default)]
pub struct IrohDriverConfig {
    /// Non-gossip ALPN protocols accepted by this endpoint (supplied by composition root).
    /// `iroh_gossip::ALPN` is always registered automatically.
    pub alpns: Vec<AlpnId>,
    /// Optional explicit 32-byte endpoint secret key seed (zeroized on drop).
    pub secret_key_bytes: Option<[u8; 32]>,
    /// Native-only loopback mode disabling external relays (for deterministic local/LAN tests).
    #[cfg(not(target_arch = "wasm32"))]
    pub loopback_only: bool,
    /// Optional explicit native bind address.
    #[cfg(not(target_arch = "wasm32"))]
    pub bind_addr: Option<SocketAddr>,
}

impl fmt::Debug for IrohDriverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("IrohDriverConfig");
        s.field("alpns", &self.alpns).field(
            "secret_key_bytes",
            &self.secret_key_bytes.as_ref().map(|_| "<redacted>"),
        );
        #[cfg(not(target_arch = "wasm32"))]
        {
            s.field("loopback_only", &self.loopback_only)
                .field("bind_addr", &self.bind_addr);
        }
        s.finish()
    }
}

impl Drop for IrohDriverConfig {
    fn drop(&mut self) {
        if let Some(ref mut secret) = self.secret_key_bytes {
            secret.zeroize();
        }
    }
}

impl IrohDriverConfig {
    /// Ensures every protocol ALPN in `required` is present in `self.alpns`.
    pub fn ensure_alpns(&mut self, required: &[&[u8]]) {
        for alpn in required {
            if !self.alpns.iter().any(|a| a.0.as_slice() == *alpn) {
                self.alpns.push(AlpnId::from_bytes(alpn));
            }
        }
    }

    /// Builds a platform-ready config with required ALPNs, optional bind address, and endpoint seed.
    pub fn for_platform(
        required_alpns: &[&[u8]],
        bind_addr: Option<&str>,
        no_relay: bool,
        secret_key_bytes: [u8; 32],
    ) -> Result<Self, HalError> {
        let mut cfg = Self::default();
        cfg.secret_key_bytes = Some(secret_key_bytes);
        cfg.ensure_alpns(required_alpns);
        #[cfg(not(target_arch = "wasm32"))]
        {
            cfg.loopback_only = no_relay;
            if let Some(raw) = bind_addr {
                cfg.bind_addr = Some(
                    raw.parse()
                        .map_err(|e| HalError::Net(format!("invalid bind_addr: {e}")))?,
                );
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = bind_addr;
            if no_relay {
                return Err(HalError::Net(
                    "Web runtime requires relay connectivity".into(),
                ));
            }
        }
        Ok(cfg)
    }
}

struct ActiveTopic {
    sender: GossipSender,
    _forwarder: AbortOnDropHandle<()>,
}

struct DriverState {
    topics: BTreeMap<TopicId, ActiveTopic>,
    outbound_conns: BTreeMap<(EndpointId, AlpnId), Connection>,
    inbound_conns: BTreeMap<EndpointId, Vec<Connection>>,
    gossip_inbound_conns: BTreeMap<EndpointId, Vec<Connection>>,
    mesh_tx: Option<mpsc::Sender<MeshEvent>>,
    closed: bool,
}

/// Real `iroh` + `iroh-gossip` peripheral driver implementing [`RawNetPort`].
pub struct IrohNetDriver {
    endpoint: Endpoint,
    local_id: EndpointId,
    memory_lookup: MemoryLookup,
    gossip: Gossip,
    state: Arc<Mutex<DriverState>>,
    topic_gate: AsyncMutex<()>,
    mesh_rx: AsyncMutex<mpsc::Receiver<MeshEvent>>,
    inbound_rx: AsyncMutex<mpsc::Receiver<InboundRawStream>>,
    _accept_task: AbortOnDropHandle<()>,
}

impl IrohNetDriver {
    /// Binds a real `iroh::Endpoint` + `iroh_gossip::Gossip` driver and starts its background accept loop.
    pub async fn bind(mut config: IrohDriverConfig) -> Result<Arc<Self>, HalError> {
        let mut alpn_bytes: Vec<Vec<u8>> = std::mem::take(&mut config.alpns)
            .into_iter()
            .map(|a| a.0)
            .collect();
        if !alpn_bytes.iter().any(|a| a.as_slice() == iroh_gossip::ALPN) {
            alpn_bytes.push(iroh_gossip::ALPN.to_vec());
        }

        #[cfg(not(target_arch = "wasm32"))]
        let builder = {
            let mut b = if config.loopback_only {
                let bind = config
                    .bind_addr
                    .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr(bind)
                    .map_err(|e| HalError::Net(format!("iroh bind_addr: {e}")))?
            } else {
                let mut b = Endpoint::builder(presets::N0);
                if let Some(bind) = config.bind_addr {
                    b = b
                        .clear_ip_transports()
                        .bind_addr(bind)
                        .map_err(|e| HalError::Net(format!("iroh bind_addr: {e}")))?;
                }
                b
            };
            if let Some(ref secret) = config.secret_key_bytes {
                b = b.secret_key(SecretKey::from_bytes(secret));
            }
            b.alpns(alpn_bytes)
        };

        #[cfg(target_arch = "wasm32")]
        let builder = {
            let mut b = Endpoint::builder(presets::N0);
            if let Some(ref secret) = config.secret_key_bytes {
                b = b.secret_key(SecretKey::from_bytes(secret));
            }
            b.alpns(alpn_bytes)
        };

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| HalError::Net(format!("iroh endpoint bind: {e}")))?;

        let memory_lookup = MemoryLookup::new();
        if let Ok(lookup) = endpoint.address_lookup().as_ref() {
            lookup.add(memory_lookup.clone());
        }

        let gossip = Gossip::builder()
            .max_message_size(GOSSIP_CONFIG_MAX_MESSAGE_SIZE)
            .max_peer_streams(GOSSIP_MAX_PEER_STREAMS)
            .spawn(endpoint.clone());

        let local_id = EndpointId::from_bytes(*endpoint.id().as_bytes());
        let (mesh_tx, mesh_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (inbound_tx, inbound_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let state = Arc::new(Mutex::new(DriverState {
            topics: BTreeMap::new(),
            outbound_conns: BTreeMap::new(),
            inbound_conns: BTreeMap::new(),
            gossip_inbound_conns: BTreeMap::new(),
            mesh_tx: Some(mesh_tx),
            closed: false,
        }));

        let accept_ep = endpoint.clone();
        let accept_gossip = gossip.clone();
        let accept_state = Arc::clone(&state);
        let accept_task = AbortOnDropHandle::new(spawn(async move {
            run_accept_loop(accept_ep, accept_gossip, accept_state, inbound_tx).await;
        }));

        Ok(Arc::new(Self {
            endpoint,
            local_id,
            memory_lookup,
            gossip,
            state,
            topic_gate: AsyncMutex::new(()),
            mesh_rx: AsyncMutex::new(mesh_rx),
            inbound_rx: AsyncMutex::new(inbound_rx),
            _accept_task: accept_task,
        }))
    }

    /// Returns this endpoint's live dialable [`EndpointAddr`] (direct IPs + relay info).
    pub fn local_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Registers a remote peer's [`EndpointAddr`] in local `MemoryLookup` so `open_raw_stream`
    /// and `join_topic` can dial it directly without external relay/DNS lookup.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        self.memory_lookup.add_endpoint_info(addr);
    }

    /// Closes all topics (terminating `next_mesh_event()` cleanly with `None`), cached peer
    /// connections, `iroh-gossip`, and the underlying `iroh::Endpoint`.
    pub async fn close(&self) {
        let (conns, topics) = {
            let Ok(mut guard) = self.state.lock() else {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort gossip shutdown when driver state mutex is poisoned"
                )]
                let _ = self.gossip.shutdown().await;
                self.endpoint.close().await;
                return;
            };
            guard.closed = true;
            // Dropping `mesh_tx` plus all topic forwarders causes `next_mesh_event()` to yield `None`.
            guard.mesh_tx = None;
            let mut conns: Vec<Connection> = std::mem::take(&mut guard.outbound_conns)
                .into_values()
                .collect();
            for list in std::mem::take(&mut guard.inbound_conns).into_values() {
                conns.extend(list);
            }
            for list in std::mem::take(&mut guard.gossip_inbound_conns).into_values() {
                conns.extend(list);
            }
            let topics = std::mem::take(&mut guard.topics);
            (conns, topics)
        };
        drop(topics);
        for conn in conns {
            conn.close(VarInt::from_u32(0), b"driver-shutdown");
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "gossip shutdown is best-effort during endpoint teardown"
        )]
        let _ = self.gossip.shutdown().await;
        self.endpoint.close().await;
    }

    async fn get_or_connect(
        &self,
        peer: EndpointId,
        alpn: &AlpnId,
    ) -> Result<Connection, HalError> {
        let cached = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| HalError::Net("driver state lock poisoned".into()))?;
            if guard.closed {
                return Err(HalError::Closed);
            }
            // Opportunistically sweep closed outbound connections to prevent unbounded growth.
            guard
                .outbound_conns
                .retain(|_, c| c.close_reason().is_none());
            guard.outbound_conns.get(&(peer, alpn.clone())).cloned()
        };
        if let Some(conn) = cached {
            return Ok(conn);
        }

        let remote_key = PublicKey::from_bytes(peer.as_bytes())
            .map_err(|e| HalError::Net(format!("invalid peer endpoint id: {e}")))?;
        let conn = self
            .endpoint
            .connect(remote_key, &alpn.0)
            .await
            .map_err(|e| HalError::Net(format!("iroh connect: {e}")))?;

        if let Ok(mut guard) = self.state.lock() {
            if guard.closed {
                conn.close(VarInt::from_u32(0), b"driver-closed");
                return Err(HalError::Closed);
            }
            guard
                .outbound_conns
                .insert((peer, alpn.clone()), conn.clone());
        }
        Ok(conn)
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

    fn add_peer_addrs(&self, peer: EndpointId, addrs: Vec<String>) {
        let Ok(pk) = PublicKey::from_bytes(peer.as_bytes()) else {
            return;
        };
        let mut ep_addr = EndpointAddr::new(pk);
        for raw in addrs {
            let trimmed = raw.trim();
            if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
                ep_addr = ep_addr.with_ip_addr(sock);
            } else if let Ok(url) = trimmed.parse::<iroh::RelayUrl>() {
                ep_addr = ep_addr.with_relay_url(url);
            }
        }
        self.memory_lookup.add_endpoint_info(ep_addr);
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
                if guard.closed {
                    return Err(HalError::Closed);
                }
                let tx = guard.mesh_tx.clone().ok_or(HalError::Closed)?;
                (guard.topics.get(&topic).map(|t| t.sender.clone()), tx)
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
            if guard.closed {
                return Err(HalError::Closed);
            }
            guard.topics.insert(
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
                guard.topics.remove(&topic)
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
                if guard.closed {
                    return Err(HalError::Closed);
                }
                guard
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
            rx.recv().await
        })
    }

    fn open_raw_stream(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        Box::pin(async move {
            let conn = self.get_or_connect(peer, &alpn).await?;
            let failed_id = conn.stable_id();
            match conn.open_bi().await {
                Ok((send, recv)) => {
                    Ok(Box::new(IrohByteStream::new(send, recv)) as Box<dyn ByteStream>)
                }
                Err(_) => {
                    // Evict ONLY if the cached entry is still this exact failed connection (`stable_id`).
                    if let Ok(mut guard) = self.state.lock()
                        && guard
                            .outbound_conns
                            .get(&(peer, alpn.clone()))
                            .is_some_and(|c| c.stable_id() == failed_id)
                    {
                        guard.outbound_conns.remove(&(peer, alpn.clone()));
                    }
                    let fresh = self.get_or_connect(peer, &alpn).await?;
                    let (send, recv) = fresh
                        .open_bi()
                        .await
                        .map_err(|e| HalError::Net(format!("iroh open_bi: {e}")))?;
                    Ok(Box::new(IrohByteStream::new(send, recv)) as Box<dyn ByteStream>)
                }
            }
        })
    }

    fn accept_raw_stream(&self) -> HalFuture<'_, Option<InboundRawStream>> {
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
                let mut list = Vec::new();
                let keys: Vec<(EndpointId, AlpnId)> = guard
                    .outbound_conns
                    .keys()
                    .filter(|(p, _)| *p == peer)
                    .cloned()
                    .collect();
                for k in keys {
                    if let Some(c) = guard.outbound_conns.remove(&k) {
                        list.push(c);
                    }
                }
                if let Some(in_list) = guard.inbound_conns.remove(&peer) {
                    list.extend(in_list);
                }
                if let Some(g_list) = guard.gossip_inbound_conns.remove(&peer) {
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
    tx: mpsc::Sender<MeshEvent>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(spawn(async move {
        while let Some(item) = receiver.next().await {
            let event = match item {
                Ok(GossipEvent::Received(msg)) => MeshEvent::Message {
                    topic,
                    from: EndpointId::from_bytes(*msg.delivered_from.as_bytes()),
                    frame: msg.content,
                },
                Ok(GossipEvent::NeighborUp(peer)) => MeshEvent::NeighborUp {
                    topic,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(GossipEvent::NeighborDown(peer)) => MeshEvent::NeighborDown {
                    topic,
                    peer: EndpointId::from_bytes(*peer.as_bytes()),
                },
                Ok(GossipEvent::Lagged) => MeshEvent::Lagged { topic },
                Ok(_) => continue,
                Err(_) => break,
            };
            if tx.send(event).await.is_err() {
                break;
            }
        }
    }))
}

struct InboundConnGuard {
    state: Arc<Mutex<DriverState>>,
    peer: EndpointId,
    stable_id: usize,
    is_gossip: bool,
}

impl Drop for InboundConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            let map = if self.is_gossip {
                &mut guard.gossip_inbound_conns
            } else {
                &mut guard.inbound_conns
            };
            if let Some(list) = map.get_mut(&self.peer) {
                list.retain(|c| c.stable_id() != self.stable_id && c.close_reason().is_none());
                if list.is_empty() {
                    map.remove(&self.peer);
                }
            }
        }
    }
}

async fn run_accept_loop(
    endpoint: Endpoint,
    gossip: Gossip,
    state: Arc<Mutex<DriverState>>,
    inbound_tx: mpsc::Sender<InboundRawStream>,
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
                    let alpn = conn.alpn().to_vec();
                    let is_gossip = alpn.as_slice() == iroh_gossip::ALPN;
                    let slot_permit = if is_gossip {
                        gossip_sem.try_acquire_owned().ok()
                    } else {
                        stream_sem.try_acquire_owned().ok()
                    };
                    let Some(_slot_permit) = slot_permit else {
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
                        if guard.closed {
                            conn.close(VarInt::from_u32(0), b"driver-closed");
                            return;
                        }
                        let map = if is_gossip {
                            &mut guard.gossip_inbound_conns
                        } else {
                            &mut guard.inbound_conns
                        };
                        let list = map.entry(peer).or_default();
                        list.retain(|c| c.close_reason().is_none());
                        if list.len() >= MAX_INBOUND_CONNS_PER_PEER {
                            conn.close(VarInt::from_u32(0), b"per-peer-limit");
                            return;
                        }
                        list.push(conn.clone());
                    }
                    let _conn_guard = InboundConnGuard {
                        state: Arc::clone(&state),
                        peer,
                        stable_id,
                        is_gossip,
                    };

                    if is_gossip {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "per-connection gossip handler failure closes only that peer connection"
                        )]
                        let _ = gossip.handle_connection(conn).await;
                        return;
                    }
                    let alpn_id = AlpnId(alpn);
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let inbound = InboundRawStream {
                            peer,
                            alpn: alpn_id.clone(),
                            stream: Box::new(IrohByteStream::new(send, recv)),
                        };
                        if inbound_tx.send(inbound).await.is_err() {
                            break;
                        }
                    }
                })));
            }
        }
    }
}

struct SendHalfState {
    stream: SendStream,
    finished: bool,
}

impl Drop for SendHalfState {
    fn drop(&mut self) {
        if !self.finished {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate QUIC stream reset errors"
            )]
            let _ = self.stream.reset(VarInt::from_u32(0));
        }
    }
}

struct RecvHalfState {
    stream: RecvStream,
}

impl Drop for RecvHalfState {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate QUIC recv stop errors"
        )]
        let _ = self.stream.stop(VarInt::from_u32(0));
    }
}

/// Framed length-delimited QUIC bidirectional stream implementing [`ByteStream`].
struct IrohByteStream {
    send: AsyncMutex<SendHalfState>,
    recv: AsyncMutex<RecvHalfState>,
}

impl IrohByteStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: AsyncMutex::new(SendHalfState {
                stream: send,
                finished: false,
            }),
            recv: AsyncMutex::new(RecvHalfState { stream: recv }),
        }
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
            if guard.finished {
                return Err(HalError::Closed);
            }
            let len_bytes = (frame.len() as u64).to_be_bytes();
            guard
                .stream
                .write_all(&len_bytes)
                .await
                .map_err(|e| HalError::Net(format!("quic write len: {e}")))?;
            guard
                .stream
                .write_all(&frame)
                .await
                .map_err(|e| HalError::Net(format!("quic write body: {e}")))?;
            Ok(())
        })
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let mut guard = self.recv.lock().await;
            let mut header = [0u8; 8];
            match guard.stream.read_exact(&mut header).await {
                Ok(()) => {}
                Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
                Err(e) => return Err(HalError::Net(format!("quic read header: {e}"))),
            }
            let declared = u64::from_be_bytes(header);
            let length = usize::try_from(declared)
                .ok()
                .filter(|n| *n <= MAX_STREAM_FRAME_BYTES)
                .ok_or_else(|| {
                    HalError::Net(format!(
                        "incoming frame length {declared} exceeds cap {MAX_STREAM_FRAME_BYTES}"
                    ))
                })?;
            let mut buf = Vec::new();
            while buf.len() < length {
                let remaining = length.saturating_sub(buf.len());
                let Some(chunk) = guard
                    .stream
                    .read_chunk(remaining)
                    .await
                    .map_err(|e| HalError::Net(format!("quic read chunk: {e}")))?
                else {
                    return Err(HalError::Net("unexpected EOF mid-frame".into()));
                };
                buf.try_reserve(chunk.len())
                    .map_err(|e| HalError::Net(format!("frame alloc: {e}")))?;
                buf.extend_from_slice(&chunk);
            }
            Ok(Some(Bytes::from(buf)))
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async move {
            let mut s = self.send.lock().await;
            if !s.finished {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "stream may already be reset or closed by remote peer"
                )]
                let _ = s.stream.finish();
                s.finished = true;
            }
            drop(s);
            let mut r = self.recv.lock().await;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "recv half may already be closed"
            )]
            let _ = r.stream.stop(VarInt::from_u32(0));
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn driver_iroh_enforces_frame_bounds_and_clean_close_terminates_mesh() {
        let test_alpn = AlpnId::from_bytes(b"test/driver-iroh/1");
        let cfg = IrohDriverConfig {
            alpns: vec![test_alpn.clone()],
            secret_key_bytes: None,
            loopback_only: true,
            bind_addr: None,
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

        // 2. Oversized stream frame (> MAX_STREAM_FRAME_BYTES) rejected before wire send
        let client_stream = a
            .open_raw_stream(b.local_endpoint_id(), test_alpn)
            .await
            .expect("open_raw_stream");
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
        let inbound = tokio::time::timeout(Duration::from_secs(3), b.accept_raw_stream())
            .await
            .expect("accept timeout")
            .expect("inbound");
        assert_eq!(
            inbound.stream.recv_frame().await.expect("recv"),
            Some(Bytes::from_static(b"hello-raw"))
        );
        drop(client_stream); // Drops WITHOUT close() -> QUIC reset!
        let after_reset = tokio::time::timeout(Duration::from_secs(3), inbound.stream.recv_frame())
            .await
            .expect("reset timeout");
        assert!(
            after_reset.is_err() || matches!(after_reset, Ok(None)),
            "Dropped unfinished stream must reset/close remote receiver"
        );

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
        let mut cfg = IrohDriverConfig::default();
        cfg.secret_key_bytes = Some([0xAB; 32]);
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("171"));
    }
}
