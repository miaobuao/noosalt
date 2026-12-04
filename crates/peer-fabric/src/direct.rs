//! Generic non-persisted direct bidirectional streams anchored to `(domain, object, channel, mode)`.
//!
//! Streams ride over the shared mutually-authenticated `spacekernel/1` `PeerSession` (symmetric
//! `open_bi`/`accept_bi`, so no reverse dial is needed behind NAT or in browsers) and are wired into
//! `StreamCancellationRegistry` for immediate real-time teardown on domain revocation, device
//! retirement, or local node lock.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use node_substrate::{AccessDomainId, ByteStream, DeviceRef, EndpointId, ObjectId, WireValue};
use tokio::sync::{mpsc, watch};

use crate::engine::{FabricError, FabricNode, StreamCancelGuard};
use crate::wire::{
    DirectStreamAcceptV1, DirectStreamMode, DirectStreamOpenV1, EphemeralChannel,
    MAX_DIRECT_STREAM_FRAME_BYTES, StreamOpenHeaderV1,
};

const DIRECT_LISTENER_QUEUE_CAPACITY: usize = 32;
const MAX_DIRECT_LISTENERS: usize = 256;

/// Filter key for registering an inbound direct stream listener.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DirectStreamFilter {
    pub domain: AccessDomainId,
    /// `Some(oid)` matches streams anchored to that specific object; `None` matches domain-root
    /// streams (`object == None`).
    pub object: Option<ObjectId>,
    pub channel: EphemeralChannel,
}

/// Request specification for opening an outbound direct stream to a peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectStreamSpec {
    pub peer: EndpointId,
    pub domain: AccessDomainId,
    pub object: Option<ObjectId>,
    pub channel: EphemeralChannel,
    pub mode: DirectStreamMode,
}

/// Active bidirectional non-persisted stream handle with frame-size bounds and real-time
/// revocation cancellation.
pub struct DirectStreamHandle {
    peer_endpoint: EndpointId,
    peer_device: DeviceRef,
    domain: AccessDomainId,
    object: Option<ObjectId>,
    channel: EphemeralChannel,
    mode: DirectStreamMode,
    stream: Box<dyn ByteStream>,
    cancel_rx: watch::Receiver<bool>,
    _cancel_guard: StreamCancelGuard,
    _pool_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    _peer_guard: Option<crate::engine::InboundPoolPeerGuard>,
}

impl DirectStreamHandle {
    pub const fn peer_endpoint(&self) -> EndpointId {
        self.peer_endpoint
    }

    pub const fn peer_device(&self) -> DeviceRef {
        self.peer_device
    }

    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn object(&self) -> Option<ObjectId> {
        self.object
    }

    pub fn channel(&self) -> &EphemeralChannel {
        &self.channel
    }

    pub const fn mode(&self) -> DirectStreamMode {
        self.mode
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    /// Resolves immediately if already cancelled, or as soon as real-time revocation / teardown fires.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.cancel_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Sends one binary payload frame (bounded to `MAX_DIRECT_STREAM_FRAME_BYTES`), aborting
    /// immediately if real-time revocation fires while waiting for transport send capacity.
    pub async fn send(&self, payload: Bytes) -> Result<(), FabricError> {
        if self.is_cancelled() {
            self.stream.close().await;
            return Err(FabricError::Unauthorized);
        }
        if payload.len() > MAX_DIRECT_STREAM_FRAME_BYTES {
            return Err(FabricError::Transport(format!(
                "direct stream frame {} exceeds cap {MAX_DIRECT_STREAM_FRAME_BYTES}",
                payload.len()
            )));
        }
        let mut cancel_rx = self.cancel_rx.clone();
        tokio::select! {
            biased;
            Ok(()) | Err(_) = cancel_rx.changed() => {
                self.stream.close().await;
                Err(FabricError::Unauthorized)
            }
            res = self.stream.send_frame(payload) => {
                res.map_err(|e| FabricError::Transport(e.to_string()))
            }
        }
    }

    /// Receives the next binary payload frame, returning `Ok(None)` on clean remote EOF or
    /// real-time revocation / session teardown.
    pub async fn recv(&self) -> Result<Option<Bytes>, FabricError> {
        if self.is_cancelled() {
            self.stream.close().await;
            return Ok(None);
        }
        let mut cancel_rx = self.cancel_rx.clone();
        tokio::select! {
            biased;
            Ok(()) | Err(_) = cancel_rx.changed() => {
                self.stream.close().await;
                Ok(None)
            }
            res = self.stream.recv_frame() => {
                match res {
                    Ok(Some(bytes)) if bytes.len() > MAX_DIRECT_STREAM_FRAME_BYTES => {
                        self.stream.close().await;
                        Err(FabricError::Transport("incoming direct stream frame exceeds cap".into()))
                    }
                    Ok(opt) => Ok(opt),
                    Err(e) => Err(FabricError::Transport(e.to_string())),
                }
            }
        }
    }

    pub async fn close(&self) {
        self.stream.close().await;
    }
}

/// Listener handle receiving accepted inbound [`DirectStreamHandle`]s matching a [`DirectStreamFilter`].
/// Dropping this handle automatically unregisters the listener.
pub struct DirectStreamListener {
    listener_id: u64,
    filter: DirectStreamFilter,
    rx: mpsc::Receiver<DirectStreamHandle>,
    registry: Arc<Mutex<DirectStreamRegistry>>,
}

/// Synchronous handle that immediately unregisters a [`DirectStreamListener`] from the registry
/// without waiting for an async accept task to poll its `Drop`.
pub struct DirectStreamUnregister {
    listener_id: u64,
    filter: DirectStreamFilter,
    registry: Arc<Mutex<DirectStreamRegistry>>,
}

impl DirectStreamUnregister {
    pub fn unregister(&self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.remove(self.listener_id, &self.filter);
        }
    }
}

impl Drop for DirectStreamUnregister {
    fn drop(&mut self) {
        self.unregister();
    }
}

impl DirectStreamListener {
    pub async fn accept(&mut self) -> Option<DirectStreamHandle> {
        self.rx.recv().await
    }

    pub fn try_accept(&mut self) -> Option<DirectStreamHandle> {
        self.rx.try_recv().ok()
    }

    pub fn unregister_handle(&self) -> DirectStreamUnregister {
        DirectStreamUnregister {
            listener_id: self.listener_id,
            filter: self.filter.clone(),
            registry: Arc::clone(&self.registry),
        }
    }
}

impl Drop for DirectStreamListener {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.remove(self.listener_id, &self.filter);
        }
    }
}

#[derive(Default)]
pub(crate) struct DirectStreamRegistry {
    next_id: u64,
    by_filter: BTreeMap<DirectStreamFilter, (u64, mpsc::Sender<DirectStreamHandle>)>,
}

impl DirectStreamRegistry {
    pub(crate) fn register(
        registry: &Arc<Mutex<Self>>,
        filter: DirectStreamFilter,
    ) -> Result<DirectStreamListener, FabricError> {
        let mut reg = registry
            .lock()
            .map_err(|_| FabricError::Transport("direct listener registry poisoned".into()))?;
        if let Some((_, existing_tx)) = reg.by_filter.get(&filter)
            && !existing_tx.is_closed()
        {
            return Err(FabricError::Transport(
                "direct stream listener already registered for filter".into(),
            ));
        }
        if !reg.by_filter.contains_key(&filter) && reg.by_filter.len() >= MAX_DIRECT_LISTENERS {
            return Err(FabricError::Transport(
                "direct stream listener limit reached".into(),
            ));
        }
        reg.next_id = reg.next_id.saturating_add(1);
        let listener_id = reg.next_id;
        let (tx, rx) = mpsc::channel(DIRECT_LISTENER_QUEUE_CAPACITY);
        reg.by_filter.insert(filter.clone(), (listener_id, tx));
        Ok(DirectStreamListener {
            listener_id,
            filter,
            rx,
            registry: Arc::clone(registry),
        })
    }

    fn remove(&mut self, listener_id: u64, filter: &DirectStreamFilter) {
        if self
            .by_filter
            .get(filter)
            .is_some_and(|(id, _)| *id == listener_id)
        {
            self.by_filter.remove(filter);
        }
    }

    fn sender_for(&self, filter: &DirectStreamFilter) -> Option<mpsc::Sender<DirectStreamHandle>> {
        self.by_filter.get(filter).map(|(_, tx)| tx.clone())
    }

    pub(crate) fn has_active_listener(&self, filter: &DirectStreamFilter) -> bool {
        self.by_filter
            .get(filter)
            .is_some_and(|(_, tx)| !tx.is_closed())
    }

    pub(crate) fn clear(&mut self) {
        self.by_filter.clear();
    }
}

impl FabricNode {
    /// Discovers online peers currently listening for direct streams matching `filter` via the
    /// unified domain sparse discovery primitive (`PeerQuery` / `PeerOffer`).
    pub async fn query_direct_stream_peers(
        &self,
        filter: DirectStreamFilter,
        wait_ms: u64,
    ) -> Result<Vec<EndpointId>, FabricError> {
        let target = crate::wire::PeerQueryTargetV1::DirectListener {
            object: filter.object,
            channel: filter.channel,
        };
        let found = self
            .query_sparse_peers(filter.domain, vec![target.clone()], wait_ms)
            .await?;
        Ok(found.get(&target).cloned().unwrap_or_default())
    }

    /// Registers an inbound listener for direct streams matching `filter`.
    pub fn listen_direct_streams_impl(
        &self,
        filter: DirectStreamFilter,
    ) -> Result<DirectStreamListener, FabricError> {
        let local_dev = self.node.local_device()?;
        if !self.node.is_device_active(local_dev.device_ref())?
            || self
                .node
                .effective_role(filter.domain, local_dev.user_id())?
                .is_none()
        {
            return Err(FabricError::Unauthorized);
        }
        DirectStreamRegistry::register(&self.direct_listeners, filter)
    }

    async fn check_local_direct_open_authz(
        &self,
        domain: AccessDomainId,
        object: Option<ObjectId>,
        mode: DirectStreamMode,
    ) -> Result<(), FabricError> {
        let local_dev = self.node.local_device()?;
        if !self.node.is_device_active(local_dev.device_ref())?
            || self.is_domain_barrier_active(domain)?
        {
            return Err(FabricError::Unauthorized);
        }
        let role = self
            .node
            .effective_role(domain, local_dev.user_id())?
            .ok_or(FabricError::Unauthorized)?;
        if mode == DirectStreamMode::Write {
            if !role.can_edit() {
                return Err(FabricError::Unauthorized);
            }
            if let Some(oid) = object
                && !self
                    .node
                    .can_user_edit_object(domain, oid, local_dev.user_id())
                    .await?
            {
                return Err(FabricError::Unauthorized);
            }
        }
        Ok(())
    }

    /// Opens an outbound non-persisted direct stream to `spec.peer` over the pooled mutually
    /// authenticated `spacekernel/1` session (enforcing local & remote authorization plus real-time
    /// revocation teardown without TOCTOU gaps).
    pub async fn open_direct_stream_impl(
        &self,
        spec: DirectStreamSpec,
    ) -> Result<DirectStreamHandle, FabricError> {
        self.check_local_direct_open_authz(spec.domain, spec.object, spec.mode)
            .await?;

        let open_msg = DirectStreamOpenV1 {
            domain: spec.domain,
            object: spec.object,
            channel: spec.channel.clone(),
            mode: spec.mode,
        };
        let (verified, stream) = self
            .open_session_stream(spec.peer, &StreamOpenHeaderV1::Direct(open_msg))
            .await?;

        let (cancel_rx, cancel_guard) = self.register_domain_stream_cancel(
            verified.peer(),
            spec.domain,
            spec.object,
            false,
            spec.mode == DirectStreamMode::Write,
        );

        if !self.node.is_device_active(verified.peer())?
            || self
                .node
                .effective_role(spec.domain, verified.peer().user)?
                .is_none()
        {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        }

        let Some(decision_bytes) = self.recv_frame_timed(stream.as_ref()).await? else {
            stream.close().await;
            return Err(FabricError::Transport(
                "direct stream closed before accept decision".into(),
            ));
        };
        let decision = DirectStreamAcceptV1::from_canonical_bytes(&decision_bytes)
            .map_err(node_substrate::KernelError::from)?;
        match decision {
            DirectStreamAcceptV1::Accepted => {}
            DirectStreamAcceptV1::Unauthorized => {
                stream.close().await;
                return Err(FabricError::Unauthorized);
            }
            DirectStreamAcceptV1::NoListener => {
                stream.close().await;
                return Err(FabricError::Transport(
                    "remote peer has no direct stream listener".into(),
                ));
            }
            DirectStreamAcceptV1::Busy => {
                stream.close().await;
                return Err(FabricError::Transport(
                    "remote direct stream listener queue full".into(),
                ));
            }
        }

        if *cancel_rx.borrow()
            || !self.node.is_device_active(verified.peer())?
            || self
                .node
                .effective_role(spec.domain, verified.peer().user)?
                .is_none()
            || self
                .check_local_direct_open_authz(spec.domain, spec.object, spec.mode)
                .await
                .is_err()
        {
            stream.close().await;
            return Err(FabricError::Unauthorized);
        }

        Ok(DirectStreamHandle {
            peer_endpoint: spec.peer,
            peer_device: verified.peer(),
            domain: spec.domain,
            object: spec.object,
            channel: spec.channel,
            mode: spec.mode,
            stream,
            cancel_rx,
            _cancel_guard: cancel_guard,
            _pool_permit: None,
            _peer_guard: None,
        })
    }

    async fn is_inbound_direct_authorized(
        &self,
        peer_device: DeviceRef,
        open: &DirectStreamOpenV1,
    ) -> Result<bool, FabricError> {
        let Ok(local_dev) = self.node.local_device() else {
            return Ok(false);
        };
        let mut authorized = self.node.is_device_active(local_dev.device_ref())?
            && self.node.is_device_active(peer_device)?
            && !self.is_domain_barrier_active(open.domain)?
            && self
                .node
                .effective_role(open.domain, local_dev.user_id())?
                .is_some();
        if authorized {
            match self.node.effective_role(open.domain, peer_device.user)? {
                Some(role) => {
                    if open.mode == DirectStreamMode::Write {
                        if !role.can_edit() {
                            authorized = false;
                        } else if let Some(oid) = open.object {
                            authorized = self
                                .node
                                .can_user_edit_object(open.domain, oid, peer_device.user)
                                .await?;
                        }
                    }
                }
                None => authorized = false,
            }
        }
        Ok(authorized)
    }

    /// Inbound handler for `StreamOpenHeaderV1::Direct`: enforces local & remote device activity,
    /// domain barrier, active membership, write-mode object/domain RBAC, timed control framing,
    /// and TOCTOU-safe cancellation registration before handing off to the matching listener.
    pub(crate) async fn handle_inbound_direct_stream(
        &self,
        peer_endpoint: EndpointId,
        peer_device: DeviceRef,
        stream: Box<dyn ByteStream>,
        open: DirectStreamOpenV1,
        pool_permit: Option<tokio::sync::OwnedSemaphorePermit>,
        peer_guard: Option<crate::engine::InboundPoolPeerGuard>,
    ) -> Result<(), FabricError> {
        let (cancel_rx, cancel_guard) = self.register_domain_stream_cancel(
            peer_device,
            open.domain,
            open.object,
            open.mode == DirectStreamMode::Write,
            false,
        );
        let authorized = self
            .is_inbound_direct_authorized(peer_device, &open)
            .await?;
        if !authorized || *cancel_rx.borrow() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort unauthorized notice before closing direct stream"
            )]
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(DirectStreamAcceptV1::Unauthorized.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            stream.close().await;
            return Ok(());
        }

        let filter = DirectStreamFilter {
            domain: open.domain,
            object: open.object,
            channel: open.channel.clone(),
        };
        let maybe_tx = self
            .direct_listeners
            .lock()
            .ok()
            .and_then(|reg| reg.sender_for(&filter));
        let Some(tx) = maybe_tx else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort no-listener notice before closing direct stream"
            )]
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(DirectStreamAcceptV1::NoListener.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            stream.close().await;
            return Ok(());
        };

        let Ok(channel_permit) = tx.try_reserve() else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort busy notice when listener queue is saturated"
            )]
            let _ = self
                .send_frame_timed_ms(
                    stream.as_ref(),
                    Bytes::from(DirectStreamAcceptV1::Busy.to_canonical_bytes()),
                    crate::engine::PREAMBLE_TIMEOUT_MS,
                )
                .await;
            stream.close().await;
            return Ok(());
        };

        if self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(DirectStreamAcceptV1::Accepted.to_canonical_bytes()),
                crate::engine::PREAMBLE_TIMEOUT_MS,
            )
            .await
            .is_err()
        {
            stream.close().await;
            return Ok(());
        }

        if *cancel_rx.borrow()
            || !self
                .is_inbound_direct_authorized(peer_device, &open)
                .await?
        {
            stream.close().await;
            return Ok(());
        }

        let handle = DirectStreamHandle {
            peer_endpoint,
            peer_device,
            domain: open.domain,
            object: open.object,
            channel: open.channel,
            mode: open.mode,
            stream,
            cancel_rx,
            _cancel_guard: cancel_guard,
            _pool_permit: pool_permit,
            _peer_guard: peer_guard,
        };
        channel_permit.send(handle);
        Ok(())
    }
}
