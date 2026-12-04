use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::SpaceId;
use space_fs::{FsBackend, FsError, FsPath};

use super::app_process::slice_backend_subtree;
use super::{
    AppProcess, ProcessManager, fs_mount_info_from, grant_persistence_kind, grant_state_kind,
    host_grant_decision_from, http_endpoint_scheme_from, http_scheme_kind_from,
    parse_package_ref_key_display, permission_commit_info_from, permission_query_info_from,
    picked_handle_info_from, space_binding_from_info, subject_grant_item_cap,
};
use crate::fs::map_fabric_err;
use crate::runtime_services::grants::{
    GrantPersistence, GrantState, GrantTarget, HandleGrant, HostGrantDecision, HttpEndpointGrant,
    PendingApprovalKind, SpaceBinding, SubjectKey, validate_handle_id,
};
use crate::runtime_services::manifest::{
    FsGrant, GrantedCapability, KernelContract, PackageRef, UnitSubject, parse_capability_set,
    validate_capability_invariants,
};
use crate::runtime_services::model::{
    HttpHostPolicyDecision, PermissionCommitInfo, PermissionDecisionKind,
    PermissionProcessUpdateInfo, PermissionQueryInfo, PermissionRequestOutcomeInfo,
    PermissionStateKind, PermissionTargetInput, SpaceBindingInfo, SubjectGrantItemInfo,
    SubjectPermissionsInfo,
};
use crate::runtime_services::package::parse_space_id_hex;

impl ProcessManager {
    pub fn ensure_workbench(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        self.ensure_wm(pid)
    }

    pub fn ensure_spaces_read(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if proc_ref.has_kernel_contract(KernelContract::SpacesRead) {
            Ok(proc_ref)
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    pub fn ensure_wm(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::Wm) {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_bindings_manage(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        self.ensure_pkg_manage(pid)
    }

    pub fn ensure_pkg_manage(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_manage() {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_pkg_read(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_read() {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_security_action(
        &self,
        pid: u64,
        contract: KernelContract,
    ) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_security_action(contract) {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Guard for root Space governance (`listGrants`, `createInvitation`, `revokeGrant`,
    /// `setMemberRole`, `removeMember`, `transferOwnership`): strictly requires
    /// `kernel.domains.governance@1` (NEVER `kernel.domains.children.manage@1`) and rejects Personal Space on writes.
    pub fn ensure_governable_space(
        &self,
        pid: u64,
        target_space_hex: Option<&str>,
        allow_personal: bool,
    ) -> Result<(Arc<AppProcess>, SpaceId), FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
            return Err(FsError::PermissionDenied);
        }
        let space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let target = parse_space_id_hex(raw)?;
                if target != proc_ref.personal_space
                    && !proc_ref.has_domain_mount(target.default_domain(), false)
                    && !proc_ref.has_kernel_contract(KernelContract::SpacesRead)
                    && !proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                {
                    return Err(FsError::PermissionDenied);
                }
                target
            }
            None => proc_ref.personal_space,
        };
        if !allow_personal && space == SpaceId::personal(proc_ref.actor) {
            return Err(FsError::PermissionDenied);
        }
        Ok((proc_ref, space))
    }

    /// `kernel.domains.children.manage@1` does NOT implicitly grant read; callers needing both must declare both.
    pub fn ensure_domains_read(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_any_domain_read() {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Allows connecting to child-domain service operations only;
    /// `kernel.domains.governance@1` does NOT unlock child-domain operations.
    pub fn ensure_domains_any(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_any_domain_read()
            || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage))
        {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_domains_manage_app_children(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage) {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    fn parse_permission_target(input: &PermissionTargetInput) -> Result<GrantTarget, FsError> {
        match input {
            PermissionTargetInput::Capability { key } => {
                let cap = GrantedCapability::parse_key(key).ok_or_else(|| {
                    FsError::InvalidInput(format!("invalid capability key '{key}'"))
                })?;
                Ok(GrantTarget::Capability(cap))
            }
            PermissionTargetInput::HttpEndpoint { scheme, host, port } => {
                let sch = http_endpoint_scheme_from(*scheme);
                let ep = HttpEndpointGrant::new(sch, host, *port)?;
                Ok(GrantTarget::HttpEndpoint(ep))
            }
            PermissionTargetInput::Handle { handle_id } => {
                let hid = validate_handle_id(handle_id)?;
                Ok(GrantTarget::Handle(hid))
            }
        }
    }

    fn package_effective_caps_for_subject(
        &self,
        subject: &SubjectKey,
        extra_base: Option<&BTreeSet<GrantedCapability>>,
    ) -> BTreeSet<GrantedCapability> {
        let mut combined = extra_base.cloned().unwrap_or_default();
        if let Ok(map) = self.processes.read() {
            for proc_ref in map.values() {
                let pk = proc_ref.subject_key();
                if pk.actor_hex == subject.actor_hex
                    && pk.package_ref_key == subject.package_ref_key
                {
                    combined.extend(proc_ref.capability_set_snapshot());
                }
            }
        }
        combined
    }

    /// Queries the live permission state for `pid` against `target` without side effects.
    pub async fn permissions_query(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionQueryInfo, FsError> {
        let proc_ref = self.process(pid)?;
        let target = Self::parse_permission_target(input)?;
        let subject = proc_ref.subject_key();
        let snap = self
            .grants
            .snapshot_for_subject(&subject, Some(pid))
            .await?;

        match target {
            GrantTarget::Capability(cap) => {
                // Undeclared capability is unconditionally Denied (never prompts!).
                let declared = proc_ref
                    .declared_capabilities()
                    .iter()
                    .any(|decl| cap.is_covered_by(decl));
                if !declared {
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                }
                if let Some(explicit) = snap.capabilities.get(&cap) {
                    return Ok(permission_query_info_from(*explicit, None));
                }
                if snap
                    .capabilities
                    .iter()
                    .any(|(held, st)| st.is_granted() && cap.is_runtime_granted_by(held))
                {
                    let pers = snap
                        .capabilities
                        .iter()
                        .find_map(|(held, st)| match st {
                            GrantState::Granted { persistence }
                                if cap.is_runtime_granted_by(held) =>
                            {
                                Some(*persistence)
                            }
                            _ => None,
                        })
                        .unwrap_or(GrantPersistence::Persistent);
                    return Ok(permission_query_info_from(
                        GrantState::Granted { persistence: pers },
                        None,
                    ));
                }
                if proc_ref.has_capability(&cap) {
                    return Ok(permission_query_info_from(
                        GrantState::Granted {
                            persistence: GrantPersistence::Persistent,
                        },
                        None,
                    ));
                }
                // Userland wildcard `srv:connect:*` approved at install enables per-contract Prompt.
                if matches!(
                    cap,
                    GrantedCapability::Srv(crate::runtime_services::manifest::SrvGrant::Userland(
                        crate::runtime_services::manifest::ContractPattern::Exact(_)
                    ))
                ) && proc_ref.has_capability(&GrantedCapability::Srv(
                    crate::runtime_services::manifest::SrvGrant::Userland(
                        crate::runtime_services::manifest::ContractPattern::Any,
                    ),
                )) {
                    return Ok(permission_query_info_from(GrantState::Prompt, None));
                }
                Ok(permission_query_info_from(GrantState::Denied, None))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let decision = self
                    .check_process_http_target(pid, ep.scheme, &ep.host, ep.port)
                    .await?;
                match decision {
                    HttpHostPolicyDecision::Allowed { .. } => {
                        let pers = match snap.http_endpoints.get(&ep) {
                            Some(GrantState::Granted { persistence }) => *persistence,
                            _ => GrantPersistence::Persistent,
                        };
                        Ok(permission_query_info_from(
                            GrantState::Granted { persistence: pers },
                            None,
                        ))
                    }
                    HttpHostPolicyDecision::RequiresApproval { .. } => {
                        Ok(permission_query_info_from(GrantState::Prompt, None))
                    }
                    HttpHostPolicyDecision::Denied { .. } => {
                        Ok(permission_query_info_from(GrantState::Denied, None))
                    }
                }
            }
            GrantTarget::Handle(handle_id) => {
                let Some((grant, state)) = snap.handles.get(&handle_id) else {
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                };
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    } | GrantState::Prompt
                );
                if state.is_granted() {
                    let is_mounted = proc_ref
                        .mount_state
                        .read()
                        .ok()
                        .and_then(|st| st.durable_handles.get(&handle_id).cloned());
                    if let Some(mounted) = is_mounted {
                        return Ok(permission_query_info_from(
                            *state,
                            Some(picked_handle_info_from(&mounted, persistent, None)),
                        ));
                    }
                    return Ok(PermissionQueryInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        handle: None,
                    });
                }
                Ok(permission_query_info_from(
                    *state,
                    Some(picked_handle_info_from(grant, persistent, None)),
                ))
            }
        }
    }

    /// Evaluates a `permissions.request` from `pid`:
    /// - Already granted -> returns `Granted` immediately without modal.
    /// - Undeclared / `Denied` / violates dual redlines -> silently returns `Denied` (never prompts!).
    /// - `Prompt` -> issues a single-use kernel `PendingHostApproval` ticket for the L5 Grant Sheet.
    pub async fn permissions_prepare_request(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionRequestOutcomeInfo, FsError> {
        let proc_ref = self.process(pid)?;
        let query = self.permissions_query(pid, input).await?;
        match query.state {
            PermissionStateKind::Granted => {
                return Ok(PermissionRequestOutcomeInfo {
                    state: PermissionStateKind::Granted,
                    persistence: query.persistence,
                    approval_id: None,
                    reason: None,
                    handle: query.handle,
                });
            }
            PermissionStateKind::Denied => {
                return Ok(PermissionRequestOutcomeInfo {
                    state: PermissionStateKind::Denied,
                    persistence: None,
                    approval_id: None,
                    reason: Some("permission is denied or undeclared in manifest".into()),
                    handle: None,
                });
            }
            PermissionStateKind::Prompt => {}
        }

        let target = Self::parse_permission_target(input)?;
        let subject = proc_ref.subject_key();
        let kind = match target {
            GrantTarget::Capability(cap) => {
                // Pre-check privilege isolation invariant against ALL persisted sibling units
                // (including stopped/dormant units) plus active session grants before prompting.
                let mut candidate = self
                    .grants
                    .package_effective_capabilities_with_sessions(
                        &subject.actor_hex,
                        &subject.package_ref_key,
                    )
                    .await?;
                candidate.insert(cap.clone());
                if let Err(err) = validate_capability_invariants(&candidate) {
                    return Ok(PermissionRequestOutcomeInfo {
                        state: PermissionStateKind::Denied,
                        persistence: None,
                        approval_id: None,
                        reason: Some(err.to_string()),
                        handle: None,
                    });
                }
                PendingApprovalKind::Capability(cap)
            }
            GrantTarget::HttpEndpoint(ep) => PendingApprovalKind::HttpEndpoint(ep),
            GrantTarget::Handle(handle_id) => PendingApprovalKind::HandleRegrant { handle_id },
        };
        let ticket = self.grants.issue_pending_approval(pid, subject, kind)?;
        Ok(PermissionRequestOutcomeInfo {
            state: PermissionStateKind::Prompt,
            persistence: None,
            approval_id: Some(ticket.approval_id),
            reason: None,
            handle: query.handle,
        })
    }

    async fn apply_hot_grant_to_live_processes(
        &self,
        subject: &SubjectKey,
        target: &GrantTarget,
        state: GrantState,
        handle_opt: Option<&HandleGrant>,
        space_binding_opt: Option<&SpaceBinding>,
    ) -> Result<Vec<PermissionProcessUpdateInfo>, FsError> {
        let matching: Vec<Arc<super::AppProcess>> = {
            let map = self
                .processes
                .read()
                .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| &p.subject_key() == subject && !p.namespace.is_invalidated())
                .cloned()
                .collect()
        };
        let needs_space_reconcile = matches!(
            target,
            GrantTarget::Capability(GrantedCapability::Fs(FsGrant::Space(_)))
        );
        let ready_spaces = if needs_space_reconcile && !matching.is_empty() {
            self.list_ready_root_spaces_with_access().await?
        } else {
            Vec::new()
        };
        let mut updates = Vec::with_capacity(matching.len());
        for proc_ref in matching {
            if let GrantState::Granted {
                persistence: GrantPersistence::Session { pid: session_pid },
            } = state
                && proc_ref.pid != session_pid
            {
                continue;
            }
            match target {
                GrantTarget::Capability(cap) => {
                    if state.is_granted() {
                        if let Ok(mut caps) = proc_ref.capabilities.write() {
                            caps.insert(cap.clone());
                        }
                        match cap {
                            GrantedCapability::Fs(FsGrant::LocalRead) => {
                                let local_ro = slice_backend_subtree(
                                    Arc::clone(&self.local_fs) as Arc<dyn FsBackend>,
                                    None,
                                    true,
                                );
                                let local_path = FsPath::parse("/local")?;
                                let _ = proc_ref.namespace.unbind(&local_path)?;
                                proc_ref.namespace.bind(
                                    local_path,
                                    local_ro,
                                    false,
                                    "local-root",
                                )?;
                            }
                            GrantedCapability::Fs(FsGrant::Space(mount)) => {
                                if let Some(binding) = space_binding_opt
                                    && let Ok(mut st) = proc_ref.mount_state.write()
                                {
                                    st.space_bindings.insert(mount.clone(), binding.clone());
                                }
                                let _ = self
                                    .reconcile_process_space_mounts(&proc_ref, &ready_spaces)
                                    .await?;
                            }
                            _ => {}
                        }
                    } else {
                        if let Ok(mut caps) = proc_ref.capabilities.write() {
                            caps.remove(cap);
                        }
                        match cap {
                            GrantedCapability::Fs(FsGrant::LocalRead) => {
                                let _ = proc_ref.namespace.unbind(&FsPath::parse("/local")?)?;
                            }
                            GrantedCapability::Fs(FsGrant::Space(mount)) => {
                                if matches!(state, GrantState::Denied)
                                    && let Ok(mut st) = proc_ref.mount_state.write()
                                {
                                    st.space_bindings.remove(mount);
                                }
                                let _ = self
                                    .reconcile_process_space_mounts(&proc_ref, &ready_spaces)
                                    .await?;
                            }
                            GrantedCapability::Srv(
                                crate::runtime_services::manifest::SrvGrant::Kernel(
                                    KernelContract::DomainsChildrenRead
                                    | KernelContract::DomainsChildrenManage
                                    | KernelContract::DomainsAllRead,
                                ),
                            ) => {
                                let _ = self
                                    .reconcile_process_space_mounts(&proc_ref, &ready_spaces)
                                    .await?;
                            }
                            GrantedCapability::Srv(
                                crate::runtime_services::manifest::SrvGrant::Kernel(
                                    KernelContract::PkgRead
                                    | KernelContract::Wm
                                    | KernelContract::SpacesRead
                                    | KernelContract::HostNode,
                                ),
                            ) => {
                                // Evict any open handles beneath newly revoked `/sys/*` paths
                                // without churning `/sys`'s mount generation for unrelated active
                                // watches; live capability gates in `SysNamespaceBackend` and
                                // `FsWatchGuard::is_alive()` take effect immediately.
                                if !proc_ref.has_kernel_contract(KernelContract::PkgRead) {
                                    proc_ref
                                        .namespace
                                        .evict_handles_under(&FsPath::parse("/sys/apps")?)?;
                                    proc_ref
                                        .namespace
                                        .evict_handles_under(&FsPath::parse("/sys/packages")?)?;
                                }
                                if !proc_ref.has_kernel_contract(KernelContract::SpacesRead) {
                                    proc_ref
                                        .namespace
                                        .evict_handles_under(&FsPath::parse("/sys/spaces")?)?;
                                }
                                if !proc_ref.has_kernel_contract(KernelContract::HostNode) {
                                    for p in ["/sys/node", "/sys/devices", "/sys/storage"] {
                                        proc_ref
                                            .namespace
                                            .evict_handles_under(&FsPath::parse(p)?)?;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                GrantTarget::Handle(handle_id) => {
                    if state.is_granted() {
                        if let Some(h) = handle_opt
                            && let Some((mounted_grant, sm_entry, oh_entry)) = self
                                .mount_handle_grant_on_ns(&proc_ref.namespace, h)
                                .await?
                        {
                            Self::record_mounted_handle_on_process(
                                &proc_ref,
                                &mounted_grant,
                                sm_entry,
                                oh_entry,
                            )?;
                        }
                    } else {
                        let _ = Self::unmount_handle_on_process(&proc_ref, handle_id)?;
                    }
                }
                GrantTarget::HttpEndpoint(_) => {}
            }
            updates.push(PermissionProcessUpdateInfo {
                pid: proc_ref.pid,
                mounts: proc_ref
                    .namespace
                    .mounts()?
                    .into_iter()
                    .map(fs_mount_info_from)
                    .collect(),
                capabilities: proc_ref.capabilities(),
            });
        }
        Ok(updates)
    }

    /// Commits a host-confirmed L5 Unified Grant Sheet verdict by consuming the single-use
    /// kernel `PendingHostApproval` token.
    pub async fn permissions_commit_approval(
        &self,
        pid: u64,
        approval_id: &str,
        decision: PermissionDecisionKind,
        space_binding: Option<&SpaceBindingInfo>,
    ) -> Result<PermissionCommitInfo, FsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let ticket = self
            .grants
            .take_pending_approval(approval_id, pid, &subject)?;
        let host_dec = host_grant_decision_from(decision);
        match ticket.kind {
            PendingApprovalKind::Capability(cap) => {
                let parsed_binding = space_binding.map(space_binding_from_info).transpose()?;
                let effective = self.package_effective_caps_for_subject(&subject, None);
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap.clone(),
                        host_dec,
                        Some(pid),
                        &effective,
                        parsed_binding.clone(),
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Capability(cap),
                        state,
                        None,
                        parsed_binding.as_ref(),
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            PendingApprovalKind::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep.clone(), host_dec, Some(pid))
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::HttpEndpoint(ep),
                        state,
                        None,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            PendingApprovalKind::HandleRegrant { handle_id } => {
                let Some((grant, state)) = self
                    .grants
                    .set_handle_state(&subject, &handle_id, host_dec, Some(pid))
                    .await?
                else {
                    return Err(FsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
                        None,
                    )
                    .await?;
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    }
                );
                Ok(permission_commit_info_from(
                    state,
                    Some(picked_handle_info_from(&grant, persistent, None)),
                    updates,
                ))
            }
            PendingApprovalKind::KernelWrite { .. } => Err(FsError::PermissionDenied),
        }
    }

    /// Lets a process cleanly revoke its own `/open/<handle>`, HTTP endpoint, or dynamic grant
    /// (immediately unmounting handles and bumping `mount_revocation_epoch`).
    ///
    /// Strictly monotonic downward: a target already in `Denied` stays `Denied` as a no-op
    /// (never transitioning `Denied -> Prompt`), preventing malicious apps from looping
    /// `revoke -> request` to spam permission prompts.
    pub async fn permissions_revoke_self(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionCommitInfo, FsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let target = Self::parse_permission_target(input)?;
        let current = self.permissions_query(pid, input).await?;
        if current.state == PermissionStateKind::Denied {
            return Ok(permission_commit_info_from(
                GrantState::Denied,
                current.handle,
                Vec::new(),
            ));
        }
        match target.clone() {
            GrantTarget::Handle(handle_id) => {
                let _ = self
                    .grants
                    .set_handle_state(&subject, &handle_id, HostGrantDecision::Deny, Some(pid))
                    .await?;
                let _ = Self::unmount_handle_on_process(&proc_ref, &handle_id)?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        GrantState::Denied,
                        None,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(
                    GrantState::Denied,
                    None,
                    updates,
                ))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(
                        &subject,
                        ep.clone(),
                        HostGrantDecision::Prompt,
                        Some(pid),
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::HttpEndpoint(ep),
                        state,
                        None,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            GrantTarget::Capability(cap) => {
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap,
                        HostGrantDecision::Prompt,
                        Some(pid),
                        &BTreeSet::new(),
                        None,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(&subject, &target, state, None, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
        }
    }

    /// Lists all subjects and their grants for the local actor on behalf of a verified calling
    /// process holding `kernel.permissions.read@1` (or `kernel.permissions.manage@1`).
    pub async fn permissions_list_for_actor_by_pid(
        &self,
        caller_pid: u64,
    ) -> Result<Vec<SubjectPermissionsInfo>, FsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_kernel_contract(KernelContract::PermissionsRead) {
            return Err(FsError::PermissionDenied);
        }
        self.permissions_list_for_actor().await
    }

    fn host_permission_mutation_digest(
        package_ref_key: &str,
        unit_id: &str,
        target: &GrantTarget,
        decision: HostGrantDecision,
        space_binding: Option<&SpaceBinding>,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"spacekernel/host-permission-mutation/v1\0");
        hasher.update(package_ref_key.trim().as_bytes());
        hasher.update(b"\0");
        hasher.update(unit_id.trim().as_bytes());
        hasher.update(b"\0");
        match target {
            GrantTarget::Capability(cap) => {
                hasher.update(b"cap\0");
                hasher.update(cap.to_key().as_bytes());
            }
            GrantTarget::HttpEndpoint(ep) => {
                hasher.update(b"http\0");
                hasher.update(ep.canonical_key().as_bytes());
            }
            GrantTarget::Handle(hid) => {
                hasher.update(b"handle\0");
                hasher.update(hid.as_bytes());
            }
        }
        hasher.update(b"\0");
        let dec_tag: &[u8] = match decision {
            HostGrantDecision::GrantSession => b"session",
            HostGrantDecision::GrantPersistent => b"persistent",
            HostGrantDecision::Prompt => b"prompt",
            HostGrantDecision::Deny => b"deny",
        };
        hasher.update(dec_tag);
        hasher.update(b"\0");
        match space_binding {
            None => {
                hasher.update(b"bind:none");
            }
            Some(SpaceBinding::All) => {
                hasher.update(b"bind:all");
            }
            Some(SpaceBinding::Selected(spaces)) => {
                hasher.update(b"bind:selected");
                for sp in spaces {
                    hasher.update(b"\0");
                    hasher.update(sp.as_bytes());
                }
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// Prepares a single-use kernel-issued confirmation ticket for a process holding
    /// `kernel.permissions.manage@1` to mutate another unit's permissions via the host modal.
    pub fn permissions_prepare_host_mutation(
        &self,
        caller_pid: u64,
        package_ref_key: &str,
        unit_id: &str,
        input: &PermissionTargetInput,
        decision: PermissionDecisionKind,
        space_binding: Option<&SpaceBindingInfo>,
    ) -> Result<String, FsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_kernel_contract(KernelContract::PermissionsManage) {
            return Err(FsError::PermissionDenied);
        }
        let target = Self::parse_permission_target(input)?;
        let host_dec = host_grant_decision_from(decision);
        if matches!(host_dec, HostGrantDecision::GrantSession) {
            return Err(FsError::InvalidInput(
                "host settings mutation must be persistent, prompt, or deny".into(),
            ));
        }
        let parsed_binding = space_binding.map(space_binding_from_info).transpose()?;
        if parsed_binding.is_some()
            && !matches!(
                target,
                GrantTarget::Capability(GrantedCapability::Fs(FsGrant::Space(_)))
            )
        {
            return Err(FsError::InvalidInput(
                "space_binding is only valid for fs:mount capabilities".into(),
            ));
        }
        let digest = Self::host_permission_mutation_digest(
            package_ref_key,
            unit_id,
            &target,
            host_dec,
            parsed_binding.as_ref(),
        );
        self.grants.issue_kernel_write_approval(
            caller_pid,
            caller.subject_key(),
            KernelContract::PermissionsManage.as_str(),
            "setByHost",
            digest,
        )
    }

    /// Commits a host-confirmed permission mutation initiated by `caller_pid` (requiring
    /// `kernel.permissions.manage@1` AND consuming the matching single-use kernel approval ticket).
    #[allow(
        clippy::too_many_arguments,
        reason = "permission mutation requires explicit caller, approval ticket, target, decision, and optional binding"
    )]
    pub async fn permissions_set_by_host_for_pid(
        &self,
        caller_pid: u64,
        approval_id: &str,
        package_ref_key: &str,
        unit_id: &str,
        input: &PermissionTargetInput,
        decision: PermissionDecisionKind,
        space_binding: Option<&SpaceBindingInfo>,
    ) -> Result<PermissionCommitInfo, FsError> {
        let caller = self.process(caller_pid)?;
        if !caller.has_kernel_contract(KernelContract::PermissionsManage) {
            return Err(FsError::PermissionDenied);
        }
        let target = Self::parse_permission_target(input)?;
        let host_dec = host_grant_decision_from(decision);
        if matches!(host_dec, HostGrantDecision::GrantSession) {
            return Err(FsError::InvalidInput(
                "host settings mutation must be persistent, prompt, or deny".into(),
            ));
        }
        let parsed_binding = space_binding.map(space_binding_from_info).transpose()?;
        let digest = Self::host_permission_mutation_digest(
            package_ref_key,
            unit_id,
            &target,
            host_dec,
            parsed_binding.as_ref(),
        );
        self.grants.consume_kernel_write_approval(
            approval_id,
            caller_pid,
            &caller.subject_key(),
            KernelContract::PermissionsManage.as_str(),
            "setByHost",
            digest,
        )?;
        self.permissions_set_by_host(package_ref_key, unit_id, input, decision, space_binding)
            .await
    }

    /// Lists all subjects and their capabilities, Space bindings, HTTP endpoints, and
    /// `/open/<handle>` grants for the local actor (used by Settings Permissions view and host).
    pub async fn permissions_list_for_actor(&self) -> Result<Vec<SubjectPermissionsInfo>, FsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let actor_hex = hex::encode(actor.as_bytes());
        let stored = self.grants.list_for_actor(actor).await?;
        let installed = self.list_installed_packages().await?;
        let mut by_subject: BTreeMap<SubjectKey, SubjectPermissionsInfo> = BTreeMap::new();

        for pkg in &installed {
            let pkg_ref = match pkg.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let sp = parse_space_id_hex(hex_str)?;
                    PackageRef::domain(sp.default_domain(), &pkg.app_id)
                }
                None => PackageRef::bundled(&pkg.app_id),
            };
            for unit in &pkg.units {
                let subject = SubjectKey::from_unit_subject(&UnitSubject {
                    actor,
                    package_ref: pkg_ref.clone(),
                    unit_id: unit.id.clone(),
                });
                let snap = stored.get(&subject);
                let mut entries: Vec<SubjectGrantItemInfo> = Vec::new();
                let mut seen_caps = BTreeSet::new();
                for cap_str in &unit.capabilities {
                    let Some(cap) = GrantedCapability::parse_key(cap_str) else {
                        continue;
                    };
                    seen_caps.insert(cap.clone());
                    let state = match snap.and_then(|s| s.capabilities.get(&cap).copied()) {
                        Some(GrantState::Granted {
                            persistence: GrantPersistence::Persistent,
                        }) if matches!(
                            cap,
                            GrantedCapability::Srv(
                                crate::runtime_services::manifest::SrvGrant::Userland(
                                    crate::runtime_services::manifest::ContractPattern::Any
                                )
                            )
                        ) =>
                        {
                            GrantState::Prompt
                        }
                        Some(st) => st,
                        None => GrantState::Denied,
                    };
                    let binding = match &cap {
                        GrantedCapability::Fs(FsGrant::Space(m)) => {
                            snap.and_then(|s| s.space_bindings.get(m))
                        }
                        _ => None,
                    };
                    entries.push(subject_grant_item_cap(cap, state, binding));
                }
                if let Some(s) = snap {
                    for (cap, st) in &s.capabilities {
                        if !seen_caps.contains(cap) {
                            let binding = match cap {
                                GrantedCapability::Fs(FsGrant::Space(m)) => s.space_bindings.get(m),
                                _ => None,
                            };
                            entries.push(subject_grant_item_cap(cap.clone(), *st, binding));
                        }
                    }
                    for (ep, st) in &s.http_endpoints {
                        entries.push(SubjectGrantItemInfo {
                            target: PermissionTargetInput::HttpEndpoint {
                                scheme: http_scheme_kind_from(ep.scheme),
                                host: ep.host.clone(),
                                port: ep.port,
                            },
                            state: grant_state_kind(*st),
                            persistence: grant_persistence_kind(*st),
                            handle: None,
                            space_binding: None,
                        });
                    }
                    for (hid, (grant, st)) in &s.handles {
                        let persistent = matches!(
                            st,
                            GrantState::Granted {
                                persistence: GrantPersistence::Persistent
                            } | GrantState::Prompt
                        );
                        entries.push(SubjectGrantItemInfo {
                            target: PermissionTargetInput::Handle {
                                handle_id: hid.clone(),
                            },
                            state: grant_state_kind(*st),
                            persistence: grant_persistence_kind(*st),
                            handle: Some(picked_handle_info_from(grant, persistent, None)),
                            space_binding: None,
                        });
                    }
                }
                by_subject.insert(
                    subject.clone(),
                    SubjectPermissionsInfo {
                        actor_hex: actor_hex.clone(),
                        package_ref_key: subject.package_ref_key.clone(),
                        app_id: pkg.app_id.clone(),
                        source_space_hex: pkg.source_space_hex.clone(),
                        unit_id: unit.id.clone(),
                        app_name: pkg.name.clone(),
                        icon_data_url: pkg.icon_data_url.clone(),
                        entries,
                    },
                );
            }
        }

        // Also surface any stored subjects whose package is no longer in the registry.
        for (subject, snap) in stored {
            if by_subject.contains_key(&subject) {
                continue;
            }
            let mut entries = Vec::new();
            for (cap, st) in snap.capabilities {
                let binding = match &cap {
                    GrantedCapability::Fs(FsGrant::Space(m)) => snap.space_bindings.get(m),
                    _ => None,
                };
                entries.push(subject_grant_item_cap(cap, st, binding));
            }
            for (ep, st) in snap.http_endpoints {
                entries.push(SubjectGrantItemInfo {
                    target: PermissionTargetInput::HttpEndpoint {
                        scheme: http_scheme_kind_from(ep.scheme),
                        host: ep.host,
                        port: ep.port,
                    },
                    state: grant_state_kind(st),
                    persistence: grant_persistence_kind(st),
                    handle: None,
                    space_binding: None,
                });
            }
            for (hid, (grant, st)) in snap.handles {
                let persistent = matches!(
                    st,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    } | GrantState::Prompt
                );
                entries.push(SubjectGrantItemInfo {
                    target: PermissionTargetInput::Handle { handle_id: hid },
                    state: grant_state_kind(st),
                    persistence: grant_persistence_kind(st),
                    handle: Some(picked_handle_info_from(&grant, persistent, None)),
                    space_binding: None,
                });
            }
            let (app_id, source_space_hex) =
                parse_package_ref_key_display(&subject.package_ref_key);
            let pkg_meta = installed
                .iter()
                .find(|p| p.app_id == app_id && p.source_space_hex == source_space_hex);
            let mut fallback_name = BTreeMap::new();
            fallback_name.insert("en".to_owned(), app_id.clone());
            by_subject.insert(
                subject.clone(),
                SubjectPermissionsInfo {
                    actor_hex: subject.actor_hex,
                    package_ref_key: subject.package_ref_key,
                    app_id,
                    source_space_hex,
                    unit_id: subject.unit_id,
                    app_name: pkg_meta.map(|p| p.name.clone()).unwrap_or(fallback_name),
                    icon_data_url: pkg_meta.and_then(|p| p.icon_data_url.clone()),
                    entries,
                },
            );
        }

        Ok(by_subject.into_values().collect())
    }

    /// Trusted host-confirmed permission mutation (e.g. from Settings after L5 confirmation).
    /// Enforces privilege isolation, persists to `GrantStore`, and immediately hot-updates /
    /// remounts / revokes all live processes matching `subject`.
    pub async fn permissions_set_by_host(
        &self,
        package_ref_key: &str,
        unit_id: &str,
        input: &PermissionTargetInput,
        decision: PermissionDecisionKind,
        space_binding: Option<&SpaceBindingInfo>,
    ) -> Result<PermissionCommitInfo, FsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let subject = SubjectKey::from_raw(actor, package_ref_key, unit_id)?;
        let target = Self::parse_permission_target(input)?;
        let host_dec = host_grant_decision_from(decision);
        if matches!(host_dec, HostGrantDecision::GrantSession) {
            return Err(FsError::InvalidInput(
                "host settings mutation must be persistent, prompt, or deny".into(),
            ));
        }
        match target.clone() {
            GrantTarget::Capability(cap) => {
                let parsed_binding = space_binding.map(space_binding_from_info).transpose()?;
                let (app_id, source_space_hex) =
                    parse_package_ref_key_display(&subject.package_ref_key);
                let installed = self.list_installed_packages().await?;
                let matched_pkg = installed
                    .iter()
                    .find(|p| p.app_id == app_id && p.source_space_hex == source_space_hex);
                if matches!(host_dec, HostGrantDecision::GrantPersistent)
                    && let Some(pkg) = matched_pkg
                {
                    let unit_declared = pkg
                        .units
                        .iter()
                        .find(|u| u.id == subject.unit_id)
                        .map(|u| {
                            parse_capability_set(u.capabilities.iter().map(String::as_str))
                                .unwrap_or_default()
                        })
                        .unwrap_or_default();
                    if !unit_declared.iter().any(|d| cap.is_covered_by(d)) {
                        return Err(FsError::PermissionDenied);
                    }
                }
                let snap = self.grants.snapshot_for_subject(&subject, None).await?;
                let base_caps: BTreeSet<GrantedCapability> = snap
                    .capabilities
                    .iter()
                    .filter(|&(_, st)| st.is_granted())
                    .map(|(c, _)| c.clone())
                    .collect();
                let effective = self.package_effective_caps_for_subject(&subject, Some(&base_caps));
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap,
                        host_dec,
                        None,
                        &effective,
                        parsed_binding.clone(),
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &target,
                        state,
                        None,
                        parsed_binding.as_ref(),
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep.clone(), host_dec, None)
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::HttpEndpoint(ep),
                        state,
                        None,
                        None,
                    )
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            GrantTarget::Handle(handle_id) => {
                let Some((grant, state)) = self
                    .grants
                    .set_handle_state(&subject, &handle_id, host_dec, None)
                    .await?
                else {
                    return Err(FsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
                        None,
                    )
                    .await?;
                let persistent = matches!(
                    state,
                    GrantState::Granted {
                        persistence: GrantPersistence::Persistent
                    }
                );
                Ok(permission_commit_info_from(
                    state,
                    Some(picked_handle_info_from(&grant, persistent, None)),
                    updates,
                ))
            }
        }
    }

    pub fn ensure_pubsub(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::Pubsub) {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_stream(&self, pid: u64) -> Result<Arc<AppProcess>, FsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::Stream) {
            return Err(FsError::PermissionDenied);
        }
        Ok(proc_ref)
    }
}
