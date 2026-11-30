use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use peer_fabric::{AccessDomainId, FabricFacade, SpaceId};
use tokio::sync::oneshot;

use super::state::{collect_userland_teardown, stamp_caller_identity};
use super::wire::{
    ServiceBusEventWire, ServiceKind, encode_event_wire, is_supported_v1_range, unit_kind_to_info,
};
use super::{
    MAX_CONNECTIONS_PER_PID, MAX_PENDING_LAUNCH_WAITERS, PendingLaunchWaiter, ReadyProviderRecord,
    ServiceBusState, ServiceConnectionEntry, ServiceConnectionState, TeardownActions,
    UserlandConnectionState,
};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::Hex32;
use crate::runtime_services::manifest::{
    ContractId, ContractPattern, DomainKind, GrantedCapability, KernelContract, SrvGrant, UnitKind,
};
use crate::runtime_services::model::{
    PermissionStateKind, PermissionTargetInput, ServiceBusDirective, ServiceConnectionInfo,
    ServiceEndpointKind, ServiceEvent, ServiceInstanceInfo, ServiceTargetInput,
};
use crate::runtime_services::package::ready_personal_space;
use crate::runtime_services::process::{AppProcess, ProcessKind, ProcessManager};

impl ServiceBusState {
    pub(crate) fn mark_ready(
        &self,
        pm: &ProcessManager,
        pid: u64,
        contracts: Vec<String>,
    ) -> Result<(), ClientError> {
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.ready process", &e))?;
        let mut validated = BTreeSet::new();
        for raw in contracts {
            let cid = ContractId::parse_userland(&raw)
                .map_err(|e| ClientError::from_vfs("srv.ready contract", &e))?;
            if !proc_ref.unit_provides.iter().any(|p| p == cid.as_str()) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    format!(
                        "unit '{}' does not declare contract '{}' in provides",
                        proc_ref.unit_id,
                        cid.as_str()
                    ),
                ));
            }
            validated.insert(cid.as_str().to_owned());
        }
        if validated.is_empty() {
            return Err(ClientError::invalid_input(
                "srv.ready requires at least one declared contract",
            ));
        }

        let pkg_ref_key = proc_ref.package_ref.domain_local_key();
        let context_domain = proc_ref.context_domain;
        let unit_id = proc_ref.unit_id.clone();
        {
            let mut ready = self
                .ready_providers
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let entry = ready.entry(pid).or_insert_with(|| ReadyProviderRecord {
                pid,
                context_domain,
                package_ref_key: pkg_ref_key.clone(),
                app_id: proc_ref.app_id.clone(),
                source_space_hex: proc_ref.source_space.map(|s| hex::encode(s.as_bytes())),
                unit_id: unit_id.clone(),
                unit_kind: proc_ref.unit_kind,
                contracts: BTreeSet::new(),
            });
            entry.contracts.extend(validated.iter().cloned());
        }

        // Wake all pending cold-start launch waiters matching this ready provider.
        let mut wake_txs = Vec::new();
        if let Ok(mut pending) = self.pending_launches.lock() {
            let mut matched_ids = Vec::new();
            for (req_id, waiter) in pending.iter() {
                if waiter.context_domain == context_domain
                    && waiter.package_ref_key == pkg_ref_key
                    && waiter.unit_id == unit_id
                    && validated.contains(&waiter.contract)
                {
                    matched_ids.push(req_id.clone());
                }
            }
            for req_id in matched_ids {
                if let Some(mut waiter) = pending.remove(&req_id)
                    && let Some(tx) = waiter.tx.take()
                {
                    wake_txs.push(tx);
                }
            }
        }
        for tx in wake_txs {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller future may have timed out before provider signalled srv.ready"
            )]
            let _ = tx.send(Ok(pid));
        }
        Ok(())
    }

    pub(crate) fn mark_unready(
        &self,
        pm: &ProcessManager,
        pid: u64,
        contracts: Vec<String>,
    ) -> Result<(), ClientError> {
        let remove_all = contracts.is_empty();
        let remove_set: BTreeSet<String> = contracts
            .into_iter()
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
        if let Ok(mut ready) = self.ready_providers.lock() {
            if remove_all {
                ready.remove(&pid);
            } else if let Some(rec) = ready.get_mut(&pid) {
                rec.contracts.retain(|c| !remove_set.contains(c));
                if rec.contracts.is_empty() {
                    ready.remove(&pid);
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
                ServiceConnectionState::Userland(u)
                    if u.provider_pid == pid
                        && (remove_all || remove_set.contains(&u.contract)) =>
                {
                    collect_userland_teardown(conn_id, u, true, "provider_unready", &mut teardown);
                    false
                }
                _ => true,
            });
        }
        self.apply_teardown_actions(teardown, Some(pm));
        Ok(())
    }

    pub(crate) fn report_provider_launch_error(
        &self,
        request_id: &str,
        error_code: ClientErrorCode,
        message: String,
    ) -> Result<bool, ClientError> {
        let waiter = {
            let mut pending = self
                .pending_launches
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            pending.remove(request_id.trim())
        };
        let Some(mut waiter) = waiter else {
            return Ok(false);
        };
        if let Some(tx) = waiter.tx.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller future may have already timed out"
            )]
            let _ = tx.send(Err(ClientError::new(error_code, message)));
        }
        Ok(true)
    }

    pub(crate) async fn list_instances(
        &self,
        pm: &Arc<ProcessManager>,
        pid: u64,
        contract: &str,
    ) -> Result<Vec<ServiceInstanceInfo>, ClientError> {
        let cid = ContractId::parse_userland(contract)
            .map_err(|e| ClientError::from_vfs("srv.listInstances contract", &e))?;
        let caller_proc = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.listInstances process", &e))?;
        let cap_key =
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(cid.clone())))
                .to_key();
        let perm = pm
            .permissions_query(pid, &PermissionTargetInput::Capability { key: cap_key })
            .await
            .map_err(|e| ClientError::from_vfs("srv.listInstances permission", &e))?;
        // `Granted` and `Prompt` may discover active instances; `Denied` is strictly rejected.
        if perm.state == PermissionStateKind::Denied {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                format!(
                    "process lacks srv:connect permission to list '{}'",
                    cid.as_str()
                ),
            ));
        }

        let ready_snapshot: Vec<ReadyProviderRecord> = {
            let guard = self
                .ready_providers
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            guard
                .values()
                .filter(|r| r.contracts.contains(cid.as_str()))
                .cloned()
                .collect()
        };

        let mut out = Vec::new();
        for rec in ready_snapshot {
            let Ok(provider_proc) = pm.process(rec.pid) else {
                continue;
            };
            if !provider_proc.unit_exported {
                continue;
            }
            // Enforce Space isolation: a Space-scoped caller cannot see Space-scoped providers in
            // other Spaces.
            if caller_proc.manifest_scope == DomainKind::Space
                && provider_proc.manifest_scope == DomainKind::Space
                && caller_proc.context_domain != provider_proc.context_domain
            {
                continue;
            }
            let instance_id = pm
                .instance_id_for_pid(rec.pid)
                .unwrap_or_else(|| format!("svc:{}", rec.pid));
            out.push(ServiceInstanceInfo {
                instance_id,
                pid: rec.pid,
                app_id: rec.app_id,
                source_space_hex: rec.source_space_hex,
                unit_id: rec.unit_id,
                unit_kind: unit_kind_to_info(rec.unit_kind),
                context_domain_hex: hex::encode(rec.context_domain.as_bytes()),
                contracts: rec.contracts.into_iter().collect(),
            });
        }
        out.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        Ok(out)
    }

    fn find_ready_provider_pid(
        &self,
        pm: &ProcessManager,
        context_domain: AccessDomainId,
        package_ref_key: &str,
        unit_id: &str,
        contract: &str,
    ) -> Option<u64> {
        let guard = self.ready_providers.lock().ok()?;
        guard.values().find_map(|rec| {
            if rec.context_domain == context_domain
                && rec.package_ref_key == package_ref_key
                && rec.unit_id == unit_id
                && rec.contracts.contains(contract)
                && pm.process(rec.pid).is_ok()
            {
                Some(rec.pid)
            } else {
                None
            }
        })
    }

    fn is_pid_ready_for_contract(&self, pid: u64, contract: &str) -> bool {
        self.ready_providers
            .lock()
            .ok()
            .is_some_and(|g| g.get(&pid).is_some_and(|r| r.contracts.contains(contract)))
    }

    fn insert_userland_connection(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &ProcessManager,
        caller_proc: &AppProcess,
        provider_proc: &AppProcess,
        contract: String,
    ) -> Result<ServiceConnectionInfo, ClientError> {
        let mut raw = [0u8; 8];
        fabric.fill_random(&mut raw);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let connection_id = format!("srv-{seq}-{}", hex::encode(raw));
        let caller_identity = stamp_caller_identity(pm, caller_proc);
        let connected_event_json = encode_event_wire(&ServiceBusEventWire::SrvConnected {
            contract: &contract,
            caller: &caller_identity,
        });
        let space = caller_proc
            .space
            .unwrap_or_else(|| SpaceId::from_bytes([0u8; 32]));
        let entry = ServiceConnectionEntry {
            connection_id: connection_id.clone(),
            pid: caller_proc.pid,
            space,
            app_id: caller_proc.app_id.clone(),
            state: ServiceConnectionState::Userland(Box::new(UserlandConnectionState {
                contract: contract.clone(),
                caller_pid: caller_proc.pid,
                caller_identity,
                provider_pid: provider_proc.pid,
                provider_unit_kind: provider_proc.unit_kind,
                connection_handles: Vec::new(),
                inflight_calls: BTreeMap::new(),
                pending_frames_to_caller: 0,
                pending_bytes_to_caller: 0,
                pending_frames_to_provider: 0,
                pending_bytes_to_provider: 0,
            })),
        };
        {
            let mut guard = self
                .connections
                .lock()
                .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
            let active_for_pid = guard
                .values()
                .filter(|rec| rec.pid == caller_proc.pid)
                .count();
            if active_for_pid >= MAX_CONNECTIONS_PER_PID {
                return Err(ClientError::new(
                    ClientErrorCode::ResourceExhausted,
                    "too many open service connections for process",
                ));
            }
            guard.insert(connection_id.clone(), entry);
        }
        self.emit_local_event(ServiceEvent {
            pid: provider_proc.pid,
            connection_id: connection_id.clone(),
            service_id: contract.clone(),
            event_json: connected_event_json,
            binary_payload: None,
        });
        Ok(ServiceConnectionInfo {
            connection_id,
            service_id: contract,
            endpoint_kind: ServiceEndpointKind::Userland,
            provider_pid: Some(provider_proc.pid),
            provider_app_id: Some(provider_proc.app_id.clone()),
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "connect_target resolves both builtin and userland contract/instance endpoints with configurable readiness timeout"
    )]
    pub(crate) async fn connect_target(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &Arc<ProcessManager>,
        pid: u64,
        target: ServiceTargetInput,
        version_range: Option<String>,
        ready_timeout_ms: u64,
    ) -> Result<ServiceConnectionInfo, ClientError> {
        if !is_supported_v1_range(version_range.as_deref()) {
            return Err(ClientError::invalid_input(format!(
                "unsupported service version range {:?}",
                version_range
            )));
        }

        // Fast path: builtin closed-set `kernel.*` (or legacy `sys.domains@1` / `sys.pubsub@1`).
        if let ServiceTargetInput::Contract {
            ref contract,
            space_hex: None,
        } = target
            && let Some(kind) = ServiceKind::from_id(contract)
        {
            return self.connect_builtin(fabric, pm, pid, contract.clone(), kind);
        }

        // Reject reserved `kernel.*` names when passed via `Instance` or with unknown suffix.
        let contract_raw = match &target {
            ServiceTargetInput::Contract { contract, .. }
            | ServiceTargetInput::Instance { contract, .. } => contract.trim(),
        };
        if contract_raw.starts_with("kernel.") || contract_raw == "kernel" {
            return Err(ClientError::not_found(format!(
                "unknown reserved kernel service '{contract_raw}'"
            )));
        }
        let cid = ContractId::parse_userland(contract_raw)
            .map_err(|e| ClientError::from_vfs("srv.connect contract", &e))?;
        let contract = cid.as_str().to_owned();

        let caller_proc = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("srv.connect process", &e))?;

        // Enforce unified three-state `GrantStore` permission gate (`Granted` only; `Prompt`
        // NEVER silently pops UI on background `connect`).
        let cap_key =
            GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(cid))).to_key();
        let perm = pm
            .permissions_query(pid, &PermissionTargetInput::Capability { key: cap_key })
            .await
            .map_err(|e| ClientError::from_vfs("srv.connect permission", &e))?;
        match perm.state {
            PermissionStateKind::Granted => {}
            PermissionStateKind::Prompt => {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionPromptRequired,
                    format!("permission prompt required to connect to '{contract}'"),
                ));
            }
            PermissionStateKind::Denied => {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    format!("process lacks srv:connect permission for '{contract}'"),
                ));
            }
        }

        match target {
            ServiceTargetInput::Instance { instance_id, .. } => {
                let provider_proc = pm
                    .find_running_process_by_instance(&instance_id)
                    .ok_or_else(|| {
                        ClientError::not_found(format!(
                            "no running service instance '{instance_id}'"
                        ))
                    })?;
                if !provider_proc.unit_exported
                    || !provider_proc.unit_provides.iter().any(|c| c == &contract)
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("instance '{instance_id}' does not export contract '{contract}'"),
                    ));
                }
                if caller_proc.manifest_scope == DomainKind::Space
                    && provider_proc.manifest_scope == DomainKind::Space
                    && caller_proc.context_domain != provider_proc.context_domain
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "space-scoped process cannot connect across spaces",
                    ));
                }
                if !self.is_pid_ready_for_contract(provider_proc.pid, &contract) {
                    return Err(ClientError::new(
                        ClientErrorCode::Conflict,
                        format!("instance '{instance_id}' is not ready for '{contract}'"),
                    ));
                }
                self.insert_userland_connection(fabric, pm, &caller_proc, &provider_proc, contract)
            }
            ServiceTargetInput::Contract { space_hex, .. } => {
                let actor = fabric
                    .local_user()
                    .await
                    .map_err(|e| ClientError::from_fabric("srv.connect actor", &e))?;
                let personal_space = SpaceId::personal(actor);
                let target_space = match space_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let sp = SpaceId::from_bytes(Hex32::parse(raw, "spaceHex")?.0);
                        if caller_proc.manifest_scope == DomainKind::Space
                            && caller_proc.space != Some(sp)
                        {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "space-scoped process cannot connect across spaces",
                            ));
                        }
                        let info = fabric
                            .domain_info(sp.default_domain())
                            .await
                            .map_err(|e| ClientError::from_fabric("srv.connect target space", &e))?
                            .ok_or_else(|| ClientError::not_found("target space not found"))?;
                        if info.parent_domain.is_some()
                            || info.local_role.is_none()
                            || info.parent_access_blocked
                        {
                            return Err(ClientError::new(
                                ClientErrorCode::PermissionDenied,
                                "target space is not accessible",
                            ));
                        }
                        sp
                    }
                    None => match caller_proc.space {
                        Some(sp) => sp,
                        None => ready_personal_space(fabric)
                            .await
                            .map_err(|e| ClientError::from_vfs("srv.connect home space", &e))?
                            .unwrap_or(personal_space),
                    },
                };

                let provider = pm
                    .resolve_userland_contract_provider(target_space, &contract)
                    .await
                    .map_err(|e| ClientError::from_vfs("srv.connect provider", &e))?;

                // Headless workers MUST NEVER activate a foreground Surface UI provider.
                if provider.unit.kind == UnitKind::Surface
                    && caller_proc.kind == ProcessKind::Service
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "headless worker cannot activate foreground surface provider",
                    ));
                }

                // Four-quadrant Home/Space provider context domain resolution.
                let provider_context_domain = match provider.manifest_scope {
                    DomainKind::Home => personal_space.default_domain(),
                    DomainKind::Space => target_space.default_domain(),
                };
                let provider_pkg_key = provider.package_ref.domain_local_key();
                let provider_target_space_hex = match provider.manifest_scope {
                    DomainKind::Home => None,
                    DomainKind::Space => Some(hex::encode(target_space.as_bytes())),
                };

                // Reuse an already-ready provider process unless the unit is `Oneshot`.
                let existing_pid = if provider.unit.kind == UnitKind::Oneshot {
                    None
                } else {
                    self.find_ready_provider_pid(
                        pm,
                        provider_context_domain,
                        &provider_pkg_key,
                        &provider.unit.id,
                        &contract,
                    )
                };

                let provider_pid = if let Some(ready_pid) = existing_pid {
                    ready_pid
                } else {
                    let mut raw = [0u8; 8];
                    fabric.fill_random(&mut raw);
                    let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
                    let request_id = format!("launch-{seq}-{}", hex::encode(raw));
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut pending = self
                            .pending_launches
                            .lock()
                            .map_err(|_| ClientError::internal("service bus lock poisoned"))?;
                        if pending.len() >= MAX_PENDING_LAUNCH_WAITERS {
                            return Err(ClientError::new(
                                ClientErrorCode::ResourceExhausted,
                                "too many pending provider cold starts",
                            ));
                        }
                        pending.insert(
                            request_id.clone(),
                            PendingLaunchWaiter {
                                caller_pid: pid,
                                context_domain: provider_context_domain,
                                package_ref_key: provider_pkg_key.clone(),
                                unit_id: provider.unit.id.clone(),
                                contract: contract.clone(),
                                tx: Some(tx),
                            },
                        );
                    }
                    self.emit_directive(ServiceBusDirective::EnsureProviderUnit {
                        request_id: request_id.clone(),
                        contract: contract.clone(),
                        app_id: provider.app_id.clone(),
                        source_space_hex: provider.source_space_hex.clone(),
                        unit_id: provider.unit.id.clone(),
                        unit_kind: unit_kind_to_info(provider.unit.kind),
                        target_space_hex: provider_target_space_hex,
                        caller_pid: pid,
                        caller_is_gui: caller_proc.kind == ProcessKind::Gui,
                    });

                    let wait_ms = ready_timeout_ms.max(1);
                    let wait_res = tokio::select! {
                        res = rx => Some(res),
                        () = n0_future::time::sleep(Duration::from_millis(wait_ms)) => None,
                    };
                    match wait_res {
                        Some(Ok(Ok(spawned_pid))) => spawned_pid,
                        Some(Ok(Err(err))) => return Err(err),
                        Some(Err(_)) => {
                            return Err(ClientError::new(
                                ClientErrorCode::Cancelled,
                                "provider launch aborted",
                            ));
                        }
                        None => {
                            if let Ok(mut pending) = self.pending_launches.lock() {
                                pending.remove(&request_id);
                            }
                            return Err(ClientError::new(
                                ClientErrorCode::Timeout,
                                format!(
                                    "timed out after {wait_ms}ms waiting for provider '{contract}' srv.ready"
                                ),
                            ));
                        }
                    }
                };

                let provider_proc = pm
                    .process(provider_pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect provider process", &e))?;
                self.insert_userland_connection(fabric, pm, &caller_proc, &provider_proc, contract)
            }
        }
    }

    fn connect_builtin(
        &self,
        fabric: &Arc<dyn FabricFacade>,
        pm: &Arc<ProcessManager>,
        pid: u64,
        service_id: String,
        kind: ServiceKind,
    ) -> Result<ServiceConnectionInfo, ClientError> {
        let proc_ref = match kind {
            ServiceKind::Domains => pm
                .ensure_domains_any(pid)
                .map_err(|e| ClientError::from_vfs("srv.connect domains", &e))?,
            ServiceKind::DomainsGovernance => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect governance", &e))?;
                if !p.has_kernel_contract(KernelContract::DomainsGovernance) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.domains.governance@1 capability",
                    ));
                }
                p
            }
            ServiceKind::Pubsub => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect pubsub", &e))?;
                if !(p.has_capability(&GrantedCapability::kernel_srv(KernelContract::PubsubWatch))
                    || p.has_capability(&GrantedCapability::kernel_srv(
                        KernelContract::PubsubEphemeral,
                    )))
                {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks pubsub capability",
                    ));
                }
                p
            }
            ServiceKind::Pkg => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect pkg", &e))?;
                let needs_manage = service_id == KernelContract::PkgManage.as_str();
                let allowed = if needs_manage {
                    p.has_kernel_contract(KernelContract::PkgManage)
                } else {
                    p.has_kernel_contract(KernelContract::PkgRead)
                        || p.has_kernel_contract(KernelContract::PkgManage)
                        || p.has_kernel_contract(KernelContract::Wm)
                };
                if !allowed {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("process lacks {service_id} capability"),
                    ));
                }
                p
            }
            ServiceKind::Spaces => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect spaces", &e))?;
                if !p.has_kernel_contract(KernelContract::SpacesRead) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.spaces.read@1 capability",
                    ));
                }
                p
            }
            ServiceKind::HostAssets => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect host.assets", &e))?;
                let needs_write = service_id == KernelContract::HostAssetsWrite.as_str();
                let allowed = if needs_write {
                    p.has_kernel_contract(KernelContract::HostAssetsWrite)
                } else {
                    p.has_kernel_contract(KernelContract::HostAssetsRead)
                        || p.has_kernel_contract(KernelContract::HostAssetsWrite)
                };
                if !allowed {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        format!("process lacks {service_id} capability"),
                    ));
                }
                p
            }
            ServiceKind::Media => pm
                .process(pid)
                .map_err(|e| ClientError::from_vfs("srv.connect media", &e))?,
            ServiceKind::Wm => {
                let p = pm
                    .process(pid)
                    .map_err(|e| ClientError::from_vfs("srv.connect wm", &e))?;
                if !p.has_kernel_contract(KernelContract::Wm) {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "process lacks kernel.wm@1 capability",
                    ));
                }
                p
            }
            ServiceKind::PortalSecuritySpace => pm
                .ensure_security_action(pid, KernelContract::PortalSecuritySpace)
                .map_err(|e| ClientError::from_vfs("srv.connect portal.security.space", &e))?,
            ServiceKind::PortalSecurityAccount => pm
                .ensure_security_action(pid, KernelContract::PortalSecurityAccount)
                .map_err(|e| ClientError::from_vfs("srv.connect portal.security.account", &e))?,
        };
        let space = if kind.requires_process_space() {
            proc_ref
                .require_space()
                .map_err(|e| ClientError::from_vfs("srv.connect space", &e))?
        } else {
            proc_ref
                .space
                .unwrap_or_else(|| SpaceId::from_bytes([0u8; 32]))
        };
        let rec = self.insert(fabric, pid, space, proc_ref.app_id.clone(), kind)?;
        Ok(ServiceConnectionInfo {
            connection_id: rec.connection_id,
            service_id,
            endpoint_kind: ServiceEndpointKind::Kernel,
            provider_pid: None,
            provider_app_id: None,
        })
    }
}
