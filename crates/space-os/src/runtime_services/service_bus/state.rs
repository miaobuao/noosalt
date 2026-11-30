use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{AccessDomainId, EphemeralTarget, FabricEvent, FabricFacade, SpaceId};
use tokio::sync::broadcast;

use super::wire::{
    ServiceBusEventWire, ServiceConnectionRecord, ServiceKind, encode_event_wire,
    format_ephemeral_event_json,
};
use super::{
    DIRECTIVE_CHANNEL_CAPACITY, EphemeralSubScope, LOCAL_EVENT_CHANNEL_CAPACITY,
    MAX_CONNECTIONS_PER_PID, ServiceBusState, ServiceConnectionEntry, ServiceConnectionState,
    TeardownActions, UserlandConnectionState,
};
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::manifest::{
    ContractId, ContractPattern, GrantedCapability, KernelContract, SRV_PUBSUB, SrvGrant, UnitKind,
    topic_pattern_matches,
};
use crate::runtime_services::model::{ServiceBusDirective, ServiceCallerIdentity, ServiceEvent};
use crate::runtime_services::process::{AppProcess, ProcessManager};

pub(super) fn stamp_caller_identity(
    pm: &ProcessManager,
    proc_ref: &AppProcess,
) -> ServiceCallerIdentity {
    ServiceCallerIdentity {
        pid: proc_ref.pid,
        app_id: proc_ref.app_id.clone(),
        source_space_hex: proc_ref.source_space.map(|s| hex::encode(s.as_bytes())),
        package_ref_key: proc_ref.package_ref.domain_local_key(),
        unit_id: proc_ref.unit_id.clone(),
        context_domain_hex: hex::encode(proc_ref.context_domain.as_bytes()),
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
    pub(crate) fn disconnect_revoked_for_pids(&self, pids: &[u64], pm: &ProcessManager) {
        if pids.is_empty() {
            return;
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
                        ServiceKind::Pubsub => {
                            proc_ref.has_kernel_contract(KernelContract::PubsubWatch)
                                || proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral)
                        }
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
                        proc_ref.has_kernel_contract(KernelContract::PubsubWatch)
                            || proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral)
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
        fabric: &Arc<dyn FabricFacade>,
        pid: u64,
        space: SpaceId,
        app_id: String,
        kind: ServiceKind,
    ) -> Result<ServiceConnectionRecord, ClientError> {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let connection_id = format!("srv-{seq}-{}", hex::encode(raw));
        let state = match kind {
            ServiceKind::Pubsub => ServiceConnectionState::Pubsub {
                watch: None,
                ephemeral: Vec::new(),
            },
            other => ServiceConnectionState::Stateless(other),
        };
        let entry = ServiceConnectionEntry {
            connection_id: connection_id.clone(),
            pid,
            space,
            app_id,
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
    ) -> Result<bool, ClientError> {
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
            return Ok(false);
        };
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
        Ok(true)
    }

    pub(crate) fn remove_pids(&self, pids: &[u64]) {
        self.remove_pids_inner(pids, None);
    }

    pub(crate) fn remove_pids_with_pm(&self, pids: &[u64], pm: &ProcessManager) {
        self.remove_pids_inner(pids, Some(pm));
    }

    fn remove_pids_inner(&self, pids: &[u64], pm: Option<&ProcessManager>) {
        if pids.is_empty() {
            return;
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
                _ => !pids.contains(&entry.pid),
            });
        }
        self.apply_teardown_actions(teardown, pm);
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

    pub(crate) fn prune_for_pid(&self, pid: u64, pm: &ProcessManager) {
        let Ok(proc_ref) = pm.process(pid) else {
            self.remove_pids(&[pid]);
            return;
        };
        let Ok(mut guard) = self.connections.lock() else {
            return;
        };
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            if let ServiceConnectionState::Pubsub { watch, ephemeral } = &mut entry.state {
                if let Some(sub) = watch.as_mut() {
                    sub.domains.retain(|d| proc_ref.has_domain_mount(*d, false));
                }
                ephemeral.retain_mut(|sub| match &mut sub.scope {
                    EphemeralSubScope::ObjectBound { path, binding } => {
                        if let Some(new_epoch) = proc_ref.verify_ephemeral_binding_with_epoch(
                            path,
                            binding.expected_space_path.as_ref(),
                            binding.domain,
                            binding.object,
                        ) {
                            binding.mount_revocation_epoch = new_epoch;
                            true
                        } else {
                            false
                        }
                    }
                    EphemeralSubScope::DomainWide => {
                        let is_parent = proc_ref
                            .space
                            .is_some_and(|s| s.default_domain() == sub.domain);
                        is_parent || proc_ref.has_domain_mount(sub.domain, false)
                    }
                });
            }
        }
    }

    pub(crate) fn prune_unmounted_domain_for_pid(
        &self,
        pid: u64,
        domain: AccessDomainId,
        pm: &ProcessManager,
    ) {
        self.prune_for_pid(pid, pm);
        let Ok(proc_ref) = pm.process(pid) else {
            return;
        };
        if proc_ref.has_domain_mount(domain, false) {
            return;
        }
        let Ok(mut guard) = self.connections.lock() else {
            return;
        };
        for entry in guard.values_mut() {
            if entry.pid != pid {
                continue;
            }
            if let ServiceConnectionState::Pubsub { watch, ephemeral } = &mut entry.state {
                if let Some(sub) = watch.as_mut() {
                    sub.domains.remove(&domain);
                }
                ephemeral.retain(|sub| sub.domain != domain);
            }
        }
    }

    pub(crate) fn dispatch_fabric_event(
        &self,
        event: &FabricEvent,
        pm: &ProcessManager,
    ) -> Vec<ServiceEvent> {
        let mut out = Vec::new();
        let Ok(mut guard) = self.connections.lock() else {
            return out;
        };
        guard.retain(|_, entry| pm.process(entry.pid).is_ok());

        match event {
            FabricEvent::EphemeralReceived(msg) => {
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub { ephemeral, .. } = &entry.state else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.process(entry.pid) else {
                        continue;
                    };
                    // A5: Ephemeral delivery strictly requires CAP_PUBSUB_EPHEMERAL (watch-only PIDs excluded!).
                    if pm.ensure_pubsub_ephemeral(entry.pid).is_err() {
                        continue;
                    }
                    let current_epoch = proc_ref.namespace.mount_revocation_epoch();
                    for sub in ephemeral {
                        if sub.domain != msg.domain || sub.channel != msg.channel {
                            continue;
                        }
                        let matched_path = match &sub.scope {
                            EphemeralSubScope::ObjectBound { path, binding } => {
                                if msg.target.object() != Some(binding.object)
                                    || binding.mount_revocation_epoch != current_epoch
                                {
                                    continue;
                                }
                                Some(path.as_str())
                            }
                            EphemeralSubScope::DomainWide => {
                                // A5: Object-scoped payloads & EditDelta MUST NEVER be delivered to
                                // domain-wide unbound subscriptions; require active object read binding!
                                if !matches!(msg.target, EphemeralTarget::Presence { object: None })
                                {
                                    continue;
                                }
                                if sub.domain != entry.space.default_domain()
                                    && !proc_ref.has_domain_mount(sub.domain, false)
                                {
                                    continue;
                                }
                                None
                            }
                        };
                        let event_json = format_ephemeral_event_json(msg, matched_path);
                        out.push(ServiceEvent {
                            pid: entry.pid,
                            connection_id: entry.connection_id.clone(),
                            service_id: SRV_PUBSUB.to_owned(),
                            event_json,
                            binary_payload: Some(msg.payload.as_slice().to_vec()),
                        });
                    }
                }
            }
            FabricEvent::RecordAccepted {
                domain,
                object,
                record_id,
            } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    let matches_domain = ((sub.include_parent
                        && entry.space.default_domain() == *domain)
                        || sub.domains.contains(domain))
                        && proc_ref.has_domain_mount(*domain, false);
                    if !matches_domain {
                        continue;
                    }
                    let event_json = encode_event_wire(&ServiceBusEventWire::RecordAccepted {
                        domain_hex: hex::encode(domain.as_bytes()),
                        object_hex: hex::encode(object.as_bytes()),
                        record_hex: hex::encode(record_id.as_bytes()),
                        published_at_ms: ts,
                    });
                    out.push(ServiceEvent {
                        pid: entry.pid,
                        connection_id: entry.connection_id.clone(),
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json,
                        binary_payload: None,
                    });
                }
            }
            FabricEvent::DomainControlUpdated { domain, head } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    let matches_domain = ((sub.include_parent
                        && entry.space.default_domain() == *domain)
                        || sub.domains.contains(domain))
                        && proc_ref.has_domain_mount(*domain, false);
                    if !matches_domain {
                        continue;
                    }
                    let event_json = encode_event_wire(&ServiceBusEventWire::DomainUpdated {
                        domain_hex: hex::encode(domain.as_bytes()),
                        control_hex: hex::encode(head.as_bytes()),
                        published_at_ms: ts,
                    });
                    out.push(ServiceEvent {
                        pid: entry.pid,
                        connection_id: entry.connection_id.clone(),
                        service_id: SRV_PUBSUB.to_owned(),
                        event_json,
                        binary_payload: None,
                    });
                }
            }
            FabricEvent::DropUserPayloadReceived { parent_domain, .. } => {
                let ts = now_epoch_ms();
                for entry in guard.values() {
                    let ServiceConnectionState::Pubsub {
                        watch: Some(sub), ..
                    } = &entry.state
                    else {
                        continue;
                    };
                    let Ok(proc_ref) = pm.ensure_pubsub_watch(entry.pid) else {
                        continue;
                    };
                    if sub.include_parent
                        && entry.space.default_domain() == *parent_domain
                        && proc_ref.has_domain_mount(entry.space.default_domain(), false)
                    {
                        let event_json = encode_event_wire(&ServiceBusEventWire::DomainsChanged {
                            parent_domain_hex: hex::encode(parent_domain.as_bytes()),
                            published_at_ms: ts,
                        });
                        out.push(ServiceEvent {
                            pid: entry.pid,
                            connection_id: entry.connection_id.clone(),
                            service_id: SRV_PUBSUB.to_owned(),
                            event_json,
                            binary_payload: None,
                        });
                    }
                }
            }
            _ => {}
        }
        out
    }

    pub(super) fn matching_topic_targets(
        &self,
        space: SpaceId,
        topic: &str,
        exclude_conn_id: Option<&str>,
        pm: &ProcessManager,
    ) -> Vec<ServiceConnectionRecord> {
        let Ok(guard) = self.connections.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (conn_id, entry) in guard.iter() {
            if exclude_conn_id.is_some_and(|ex| ex == conn_id) {
                continue;
            }
            if entry.space != space {
                continue;
            }
            let ServiceConnectionState::Pubsub {
                watch: Some(sub), ..
            } = &entry.state
            else {
                continue;
            };
            if pm.ensure_pubsub_watch(entry.pid).is_err() {
                continue;
            }
            if sub.topics.iter().any(|p| topic_pattern_matches(p, topic)) {
                out.push(entry.record());
            }
        }
        out
    }
}
