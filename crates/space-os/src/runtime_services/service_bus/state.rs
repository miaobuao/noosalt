use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{
    AccessDomainId, DirectStreamHandle, FabricDataPlane, FabricEvent, ObjectId, TopicScope,
};
use tokio::sync::broadcast;

use super::wire::{
    ServiceBusEventWire, ServiceConnectionRecord, ServiceKind, encode_event_wire,
    format_ephemeral_event_json,
};
use super::{
    DIRECTIVE_CHANNEL_CAPACITY, LOCAL_EVENT_CHANNEL_CAPACITY, MAX_CONNECTIONS_PER_PID,
    ServiceBusState, ServiceConnectionEntry, ServiceConnectionState, StreamConnectionState,
    TeardownActions, UserlandConnectionState,
};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::manifest::{
    ContractId, ContractPattern, GrantedCapability, KernelContract, SRV_PUBSUB, SRV_STREAM,
    SrvGrant, UnitKind,
};
use crate::runtime_services::model::{ServiceBusDirective, ServiceCallerIdentity, ServiceEvent};
use crate::runtime_services::process::{AppProcess, ProcessManager};

/// Fabric-side resources released when service bus connections, subscriptions, or streams are torn down.
#[derive(Default)]
pub(crate) struct DroppedBusResources {
    pub ephemeral_objects: Vec<(AccessDomainId, ObjectId)>,
    pub streams: Vec<Arc<DirectStreamHandle>>,
}

impl DroppedBusResources {
    pub(crate) fn extend(&mut self, other: Self) {
        self.ephemeral_objects.extend(other.ephemeral_objects);
        self.streams.extend(other.streams);
    }
}

pub(crate) async fn release_bus_resources(
    fabric: &dyn FabricDataPlane,
    dropped: DroppedBusResources,
) {
    for (domain, oid) in dropped.ephemeral_objects {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort refcount release for torn-down ephemeral object subscriptions"
        )]
        let _ = fabric
            .unsubscribe_ephemeral(domain, TopicScope::Object(oid))
            .await;
    }
    for handle in dropped.streams {
        handle.close().await;
    }
}

fn collect_connection_resources(state: &ServiceConnectionState, out: &mut DroppedBusResources) {
    match state {
        ServiceConnectionState::Pubsub { ephemeral } => {
            for sub in ephemeral {
                let dom = sub.anchor.domain();
                for &oid in sub.anchor.object_ids() {
                    out.ephemeral_objects.push((dom, oid));
                }
            }
        }
        ServiceConnectionState::Stream(st) => {
            for active in st.streams.values() {
                out.streams.push(Arc::clone(&active.handle));
            }
        }
        ServiceConnectionState::Stateless(_) | ServiceConnectionState::Userland(_) => {}
    }
}

pub(super) fn stamp_caller_identity(
    pm: &ProcessManager,
    proc_ref: &AppProcess,
) -> ServiceCallerIdentity {
    ServiceCallerIdentity {
        pid: proc_ref.pid,
        app_id: proc_ref.app_id.clone(),
        source_space_hex: proc_ref.source_space.map(|s| hex::encode(s.as_bytes())),
        package_ref_key: proc_ref.package_ref.canonical_key(),
        unit_id: proc_ref.unit_id.clone(),
        instance_id: pm.instance_id_for_pid(proc_ref.pid),
    }
}

pub(super) fn collect_userland_teardown(
    connection_id: &str,
    u: &UserlandConnectionState,
    provider_initiated: bool,
    reason: &str,
    out: &mut TeardownActions,
) {
    let mut handles = u.connection_handles.clone();
    for call in u.inflight_calls.values() {
        handles.extend(call.call_handles.iter().cloned());
    }
    if !handles.is_empty() {
        out.unmount_provider_handles.push((u.provider_pid, handles));
    }
    if !provider_initiated && u.provider_unit_kind == UnitKind::Oneshot {
        out.terminate_workers
            .push((u.provider_pid, format!("oneshot_disconnected:{reason}")));
    }
    if provider_initiated {
        for call in u.inflight_calls.values() {
            out.events.push(ServiceEvent {
                pid: u.caller_pid,
                connection_id: connection_id.to_owned(),
                service_id: u.contract.clone(),
                event_json: encode_event_wire(&ServiceBusEventWire::SrvError {
                    call_id: &call.call_id,
                    error_code: ClientErrorCode::Cancelled,
                    message: reason,
                }),
                binary_payload: None,
            });
        }
        out.events.push(ServiceEvent {
            pid: u.caller_pid,
            connection_id: connection_id.to_owned(),
            service_id: u.contract.clone(),
            event_json: encode_event_wire(&ServiceBusEventWire::SrvDisconnected { reason }),
            binary_payload: None,
        });
    } else {
        for call in u.inflight_calls.values() {
            out.events.push(ServiceEvent {
                pid: u.provider_pid,
                connection_id: connection_id.to_owned(),
                service_id: u.contract.clone(),
                event_json: encode_event_wire(&ServiceBusEventWire::SrvCancel {
                    call_id: &call.call_id,
                    reason,
                }),
                binary_payload: None,
            });
        }
        out.events.push(ServiceEvent {
            pid: u.provider_pid,
            connection_id: connection_id.to_owned(),
            service_id: u.contract.clone(),
            event_json: encode_event_wire(&ServiceBusEventWire::SrvDisconnected { reason }),
            binary_payload: None,
        });
    }
}

impl ServiceBusState {
    pub(crate) fn new() -> Self {
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_CHANNEL_CAPACITY);
        let (directives_tx, _) = broadcast::channel(DIRECTIVE_CHANNEL_CAPACITY);
        Self {
            next_seq: AtomicU64::new(1),
            connections: Mutex::new(BTreeMap::new()),
            ready_providers: Mutex::new(BTreeMap::new()),
            pending_launches: Mutex::new(BTreeMap::new()),
            local_events_tx,
            directives_tx,
        }
    }

    pub(super) fn next_handle_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn alloc_ephemeral_id(&self, fabric: &dyn FabricDataPlane, prefix: &str) -> String {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_handle_seq();
        format!("{prefix}-{seq}-{}", hex::encode(raw))
    }

    pub(crate) fn subscribe_local_events(&self) -> broadcast::Receiver<ServiceEvent> {
        self.local_events_tx.subscribe()
    }

    pub(crate) fn subscribe_directives(&self) -> broadcast::Receiver<ServiceBusDirective> {
        self.directives_tx.subscribe()
    }

    pub(crate) fn emit_directive(&self, directive: ServiceBusDirective) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "directive delivery is best-effort when no host watcher is attached"
        )]
        let _ = self.directives_tx.send(directive);
    }

    pub(super) fn apply_teardown_actions(
        &self,
        actions: TeardownActions,
        pm: Option<&ProcessManager>,
    ) {
        if let Some(pm) = pm {
            for (provider_pid, handles) in actions.unmount_provider_handles {
                let _ = pm.unmount_transferred_handles(provider_pid, &handles);
            }
        }
        for ev in actions.events {
            self.emit_local_event(ev);
        }
        for (pid, reason) in actions.terminate_workers {
            self.emit_directive(ServiceBusDirective::TerminateIdleWorker { pid, reason });
        }
    }

    /// Immediately tears down any active `/srv` connections on `pids` whose process no longer
    /// holds the required service capability (hot-revocation enforcement).
    pub(crate) fn disconnect_revoked_for_pids(
        &self,
        pids: &[u64],
        pm: &ProcessManager,
    ) -> DroppedBusResources {
        let mut dropped = DroppedBusResources::default();
        if pids.is_empty() {
            return dropped;
        }
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, entry| {
                if !pids.contains(&entry.pid) {
                    return true;
                }
                let Ok(proc_ref) = pm.process(entry.pid) else {
                    if let ServiceConnectionState::Userland(u) = &entry.state {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            false,
                            "caller_exited",
                            &mut teardown,
                        );
                    }
                    collect_connection_resources(&entry.state, &mut dropped);
                    return false;
                };
                match &entry.state {
                    ServiceConnectionState::Stateless(kind) => match kind {
                        ServiceKind::Domains => {
                            proc_ref.has_any_domain_read()
                                || proc_ref
                                    .has_kernel_contract(KernelContract::DomainsChildrenManage)
                        }
                        ServiceKind::DomainsGovernance => {
                            proc_ref.has_kernel_contract(KernelContract::DomainsGovernance)
                        }
                        ServiceKind::Pubsub => proc_ref.has_kernel_contract(KernelContract::Pubsub),
                        ServiceKind::Stream => proc_ref.has_kernel_contract(KernelContract::Stream),
                        ServiceKind::Pkg => {
                            proc_ref.has_kernel_contract(KernelContract::PkgRead)
                                || proc_ref.has_kernel_contract(KernelContract::PkgManage)
                                || proc_ref.has_kernel_contract(KernelContract::Wm)
                        }
                        ServiceKind::Spaces => {
                            proc_ref.has_kernel_contract(KernelContract::SpacesRead)
                        }
                        ServiceKind::HostAssets => {
                            proc_ref.has_kernel_contract(KernelContract::HostAssetsRead)
                                || proc_ref.has_kernel_contract(KernelContract::HostAssetsWrite)
                        }
                        ServiceKind::Media => true,
                        ServiceKind::Wm => proc_ref.has_kernel_contract(KernelContract::Wm),
                        ServiceKind::PortalSecuritySpace => {
                            proc_ref.has_kernel_contract(KernelContract::PortalSecuritySpace)
                        }
                        ServiceKind::PortalSecurityAccount => {
                            proc_ref.has_kernel_contract(KernelContract::PortalSecurityAccount)
                        }
                    },
                    ServiceConnectionState::Pubsub { .. } => {
                        let keep = proc_ref.has_kernel_contract(KernelContract::Pubsub);
                        if !keep {
                            collect_connection_resources(&entry.state, &mut dropped);
                        }
                        keep
                    }
                    ServiceConnectionState::Stream(_) => {
                        let keep = proc_ref.has_kernel_contract(KernelContract::Stream);
                        if !keep {
                            collect_connection_resources(&entry.state, &mut dropped);
                        }
                        keep
                    }
                    ServiceConnectionState::Userland(u) => {
                        let still_allowed = ContractId::parse_userland(&u.contract)
                            .ok()
                            .is_some_and(|cid| {
                                proc_ref.has_capability(&GrantedCapability::Srv(
                                    SrvGrant::Userland(ContractPattern::Exact(cid)),
                                ))
                            });
                        if !still_allowed {
                            collect_userland_teardown(
                                conn_id,
                                u,
                                false,
                                "permission_revoked",
                                &mut teardown,
                            );
                            teardown.events.push(ServiceEvent {
                                pid: u.caller_pid,
                                connection_id: conn_id.clone(),
                                service_id: u.contract.clone(),
                                event_json: encode_event_wire(
                                    &ServiceBusEventWire::SrvDisconnected {
                                        reason: "permission_revoked",
                                    },
                                ),
                                binary_payload: None,
                            });
                        }
                        still_allowed
                    }
                }
            });
        }
        self.apply_teardown_actions(teardown, Some(pm));
        dropped
    }

    pub(crate) fn emit_local_event(&self, event: ServiceEvent) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "local event delivery is best-effort when no subscriber is listening"
        )]
        let _ = self.local_events_tx.send(event);
    }

    pub(crate) fn insert(
        &self,
        fabric: &dyn FabricDataPlane,
        pid: u64,
        kind: ServiceKind,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let connection_id = self.alloc_ephemeral_id(fabric, "srv");
        let state = match kind {
            ServiceKind::Pubsub => ServiceConnectionState::Pubsub {
                ephemeral: Vec::new(),
            },
            ServiceKind::Stream => ServiceConnectionState::Stream(StreamConnectionState::default()),
            other => ServiceConnectionState::Stateless(other),
        };
        let entry = ServiceConnectionEntry {
            connection_id: connection_id.clone(),
            pid,
            state,
        };
        let record = entry.record();
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        let active_for_pid = guard.values().filter(|rec| rec.pid == pid).count();
        if active_for_pid >= MAX_CONNECTIONS_PER_PID {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "too many open service connections for process",
            ));
        }
        guard.insert(connection_id, entry);
        Ok(record)
    }

    pub(crate) fn get_for_pid(
        &self,
        pid: u64,
        connection_id: &str,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let guard = self
            .connections
            .lock()
            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
        let entry = guard.get(connection_id).ok_or_else(|| {
            ClientError::not_found(format!("unknown service connection '{connection_id}'"))
        })?;
        if entry.pid != pid {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "service connection belongs to another process",
            ));
        }
        Ok(entry.record())
    }

    pub(crate) fn disconnect_with_pm(
        &self,
        pm: Option<&ProcessManager>,
        pid: u64,
        connection_id: &str,
    ) -> Result<(bool, DroppedBusResources), ClientError> {
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        let removed_entry = {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            if let Some(entry) = guard.get(connection_id) {
                let authorized = match &entry.state {
                    ServiceConnectionState::Userland(u) => {
                        u.caller_pid == pid || u.provider_pid == pid
                    }
                    _ => entry.pid == pid,
                };
                if !authorized {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "service connection belongs to another process",
                    ));
                }
            }
            guard.remove(connection_id)
        };
        let Some(entry) = removed_entry else {
            return Ok((false, DroppedBusResources::default()));
        };
        let mut dropped = DroppedBusResources::default();
        collect_connection_resources(&entry.state, &mut dropped);
        if let ServiceConnectionState::Userland(u) = &entry.state {
            let provider_initiated = u.provider_pid == pid;
            let reason = if provider_initiated {
                "provider_disconnected"
            } else {
                "caller_disconnected"
            };
            collect_userland_teardown(connection_id, u, provider_initiated, reason, &mut teardown);
        }
        self.apply_teardown_actions(teardown, pm);
        Ok((true, dropped))
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) -> DroppedBusResources {
        self.remove_pids_inner(pids, None)
    }

    pub(crate) fn remove_pids_with_pm(
        &self,
        pids: &[u64],
        pm: &ProcessManager,
    ) -> DroppedBusResources {
        self.remove_pids_inner(pids, Some(pm))
    }

    fn remove_pids_inner(&self, pids: &[u64], pm: Option<&ProcessManager>) -> DroppedBusResources {
        let mut dropped = DroppedBusResources::default();
        if pids.is_empty() {
            return dropped;
        }
        if let Ok(mut ready) = self.ready_providers.lock() {
            for pid in pids {
                ready.remove(pid);
            }
        }
        if let Ok(mut pending) = self.pending_launches.lock() {
            let mut cancel_ids = Vec::new();
            for (req_id, waiter) in pending.iter() {
                if pids.contains(&waiter.caller_pid) {
                    cancel_ids.push(req_id.clone());
                }
            }
            for req_id in cancel_ids {
                if let Some(mut waiter) = pending.remove(&req_id)
                    && let Some(tx) = waiter.tx.take()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "caller future may already be dropped on process teardown"
                    )]
                    let _ = tx.send(Err(ClientError::new(
                        ClientErrorCode::Cancelled,
                        "caller process exited",
                    )));
                }
            }
        }
        let mut teardown = TeardownActions {
            unmount_provider_handles: Vec::new(),
            events: Vec::new(),
            terminate_workers: Vec::new(),
        };
        if let Ok(mut guard) = self.connections.lock() {
            guard.retain(|conn_id, entry| match &entry.state {
                ServiceConnectionState::Userland(u) => {
                    let caller_dead = pids.contains(&u.caller_pid);
                    let provider_dead = pids.contains(&u.provider_pid);
                    if !caller_dead && !provider_dead {
                        return true;
                    }
                    if provider_dead && !caller_dead {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            true,
                            "provider_exited",
                            &mut teardown,
                        );
                    } else if caller_dead && !provider_dead {
                        collect_userland_teardown(
                            conn_id,
                            u,
                            false,
                            "caller_exited",
                            &mut teardown,
                        );
                    }
                    false
                }
                _ => {
                    let keep = !pids.contains(&entry.pid);
                    if !keep {
                        collect_connection_resources(&entry.state, &mut dropped);
                    }
                    keep
                }
            });
        }
        self.apply_teardown_actions(teardown, pm);
        dropped
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut guard) = self.connections.lock() {
            guard.clear();
        }
        if let Ok(mut ready) = self.ready_providers.lock() {
            ready.clear();
        }
        if let Ok(mut pending) = self.pending_launches.lock() {
            for (_, mut waiter) in std::mem::take(&mut *pending) {
                if let Some(tx) = waiter.tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort waiter notification on node shutdown"
                    )]
                    let _ = tx.send(Err(ClientError::new(
                        ClientErrorCode::SessionInvalidated,
                        "service bus cleared",
                    )));
                }
            }
        }
    }

    /// Prunes any `pubsub` subscriptions and `stream` listeners/handles on `pid` whose per-mount
    /// `FsPathAnchor` is no longer valid (mount unbound, replaced, downgraded, or shadowed).
    pub(crate) fn prune_for_pid(&self, pid: u64, pm: &ProcessManager) -> DroppedBusResources {
        let Ok(proc_ref) = pm.process(pid) else {
            return self.remove_pids(&[pid]);
        };
        let Ok(mut guard) = self.connections.lock() else {
            return DroppedBusResources::default();
        };
        let mut dropped = DroppedBusResources::default();
        let mut closed_stream_events = Vec::new();
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            match &mut entry.state {
                ServiceConnectionState::Pubsub { ephemeral } => {
                    ephemeral.retain(|sub| {
                        let keep = proc_ref.is_anchor_valid(&sub.anchor);
                        if !keep {
                            let dom = sub.anchor.domain();
                            for &oid in sub.anchor.object_ids() {
                                dropped.ephemeral_objects.push((dom, oid));
                            }
                        }
                        keep
                    });
                }
                ServiceConnectionState::Stream(st) => {
                    st.listeners
                        .retain(|_, lst| proc_ref.is_anchor_valid(&lst.anchor));
                    st.streams.retain(|sid, active| {
                        let keep = proc_ref.is_anchor_valid(&active.anchor);
                        if !keep {
                            dropped.streams.push(Arc::clone(&active.handle));
                            closed_stream_events.push(ServiceEvent {
                                pid,
                                connection_id: entry.connection_id.clone(),
                                service_id: SRV_STREAM.to_owned(),
                                event_json: encode_event_wire(&ServiceBusEventWire::StreamClosed {
                                    stream_id: sid,
                                    reason: "revoked",
                                }),
                                binary_payload: None,
                            });
                        }
                        keep
                    });
                }
                ServiceConnectionState::Stateless(_) | ServiceConnectionState::Userland(_) => {}
            }
        }
        drop(guard);
        for ev in closed_stream_events {
            self.emit_local_event(ev);
        }
        dropped
    }

    pub(crate) fn prune_unmounted_domain_for_pid(
        &self,
        pid: u64,
        domain: AccessDomainId,
        pm: &ProcessManager,
    ) -> DroppedBusResources {
        let mut dropped = self.prune_for_pid(pid, pm);
        let Ok(proc_ref) = pm.process(pid) else {
            return dropped;
        };
        if proc_ref.has_domain_mount(domain, false) {
            return dropped;
        }
        let Ok(mut guard) = self.connections.lock() else {
            return dropped;
        };
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            match &mut entry.state {
                ServiceConnectionState::Pubsub { ephemeral } => {
                    ephemeral.retain(|sub| {
                        let keep = sub.anchor.domain() != domain;
                        if !keep {
                            for &oid in sub.anchor.object_ids() {
                                dropped.ephemeral_objects.push((domain, oid));
                            }
                        }
                        keep
                    });
                }
                ServiceConnectionState::Stream(st) => {
                    st.listeners.retain(|_, lst| lst.anchor.domain() != domain);
                    st.streams.retain(|_, active| {
                        let keep = active.anchor.domain() != domain;
                        if !keep {
                            dropped.streams.push(Arc::clone(&active.handle));
                        }
                        keep
                    });
                }
                ServiceConnectionState::Stateless(_) | ServiceConnectionState::Userland(_) => {}
            }
        }
        dropped
    }

    /// Reaps connections belonging to dead processes and returns their fabric resources for
    /// proper async release (`unsubscribe_ephemeral` + `DirectStreamHandle::close`).
    pub(crate) fn reap_dead_pids(&self, pm: &ProcessManager) -> DroppedBusResources {
        let mut dead_pids: Vec<u64> = Vec::new();
        if let Ok(guard) = self.connections.lock() {
            for entry in guard.values() {
                if pm.process(entry.pid).is_err() && !dead_pids.contains(&entry.pid) {
                    dead_pids.push(entry.pid);
                }
            }
        }
        if dead_pids.is_empty() {
            return DroppedBusResources::default();
        }
        self.remove_pids(&dead_pids)
    }

    fn collect_matching_ephemeral_events(
        &self,
        msg: &peer_fabric::EphemeralMessage,
        skip_connection_id: Option<&str>,
        pm: &ProcessManager,
    ) -> Vec<ServiceEvent> {
        let mut out = Vec::new();
        let Some(target_object) = msg.target.object() else {
            return out;
        };
        let Ok(guard) = self.connections.lock() else {
            return out;
        };
        for entry in guard.values() {
            if skip_connection_id.is_some_and(|skip| entry.connection_id == skip) {
                continue;
            }
            let ServiceConnectionState::Pubsub { ephemeral } = &entry.state else {
                continue;
            };
            let Ok(proc_ref) = pm.ensure_pubsub(entry.pid) else {
                continue;
            };
            for sub in ephemeral {
                if sub.anchor.domain() != msg.domain
                    || sub.channel != msg.channel
                    || !sub.anchor.object_ids().contains(&target_object)
                    || !proc_ref.is_anchor_valid(&sub.anchor)
                {
                    continue;
                }
                let event_json =
                    format_ephemeral_event_json(msg, &sub.sub_id, sub.anchor.fs_path.as_str());
                out.push(ServiceEvent {
                    pid: entry.pid,
                    connection_id: entry.connection_id.clone(),
                    service_id: SRV_PUBSUB.to_owned(),
                    event_json,
                    binary_payload: Some(msg.payload.as_slice().to_vec()),
                });
            }
        }
        out
    }

    pub(crate) fn dispatch_fabric_event(
        &self,
        event: &FabricEvent,
        pm: &ProcessManager,
    ) -> Vec<ServiceEvent> {
        if let FabricEvent::EphemeralReceived(msg) = event {
            self.collect_matching_ephemeral_events(msg, None, pm)
        } else {
            Vec::new()
        }
    }

    /// Delivers a locally published ephemeral frame to all OTHER valid local `kernel.pubsub@1`
    /// subscriptions anchored to the same `(domain, object, channel)` so split-pane / multi-window
    /// apps on the same device collaborate in real time without echoing back to the sender.
    pub(crate) fn dispatch_local_ephemeral_loopback(
        &self,
        msg: &peer_fabric::EphemeralMessage,
        sender_connection_id: &str,
        pm: &ProcessManager,
    ) {
        let events = self.collect_matching_ephemeral_events(msg, Some(sender_connection_id), pm);
        for ev in events {
            self.emit_local_event(ev);
        }
    }
}
