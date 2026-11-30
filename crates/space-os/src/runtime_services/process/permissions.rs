use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::SpaceId;
use space_vfs::{VfsBackend, VfsError, VfsPath};

use super::app_process::slice_backend_subtree;
use super::{
    AppProcess, ProcessManager, grant_persistence_kind, grant_state_kind, host_grant_decision_from,
    http_endpoint_scheme_from, http_scheme_kind_from, parse_package_ref_key_display,
    permission_commit_info_from, permission_query_info_from, picked_handle_info_from,
    subject_grant_item_cap, vfs_mount_info_from,
};
use crate::runtime_services::grants::{
    GrantPersistence, GrantState, GrantTarget, HandleGrant, HostGrantDecision, HttpEndpointGrant,
    PendingApprovalKind, SubjectKey, validate_handle_id,
};
use crate::runtime_services::manifest::{
    DomainKind, GrantedCapability, KernelContract, PackageRef, SpaceMountGrant, SpaceScope,
    SpaceTreeNode, SpaceTreeNodeKind, UnitSubject, VfsGrant, parse_capability_set,
    validate_capability_invariants,
};
use crate::runtime_services::model::{
    DomainKindInfo, HttpHostPolicyDecision, PermissionCommitInfo, PermissionDecisionKind,
    PermissionProcessUpdateInfo, PermissionQueryInfo, PermissionRequestOutcomeInfo,
    PermissionStateKind, PermissionTargetInput, SubjectGrantItemInfo, SubjectPermissionsInfo,
};
use crate::runtime_services::package::parse_space_id_hex;
use crate::vfs::map_fabric_err;

impl ProcessManager {
    pub fn ensure_workbench(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        self.ensure_wm(pid)
    }

    pub fn ensure_spaces_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if proc_ref.has_kernel_contract(KernelContract::SpacesRead) {
            Ok(proc_ref)
        } else {
            Err(VfsError::PermissionDenied)
        }
    }

    pub fn ensure_wm(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::Wm) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_bindings_manage(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        self.ensure_pkg_manage(pid)
    }

    pub fn ensure_pkg_manage(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_manage() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_pkg_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_pkg_read() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_security_action(
        &self,
        pid: u64,
        contract: KernelContract,
    ) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_security_action(contract) {
            return Err(VfsError::PermissionDenied);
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
    ) -> Result<(Arc<AppProcess>, SpaceId), VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
            return Err(VfsError::PermissionDenied);
        }
        let space = match target_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let target = parse_space_id_hex(raw)?;
                if proc_ref.space != Some(target)
                    && !proc_ref.has_kernel_contract(KernelContract::SpacesRead)
                    && !proc_ref.has_kernel_contract(KernelContract::DomainsAllRead)
                {
                    return Err(VfsError::PermissionDenied);
                }
                target
            }
            None => proc_ref.require_space()?,
        };
        if !allow_personal && space == SpaceId::personal(proc_ref.actor) {
            return Err(VfsError::PermissionDenied);
        }
        Ok((proc_ref, space))
    }

    /// `kernel.domains.children.manage@1` does NOT implicitly grant read; callers needing both must declare both.
    pub fn ensure_domains_read(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_any_domain_read() {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    /// Allows connecting to child-domain service operations only;
    /// `kernel.domains.governance@1` does NOT unlock child-domain operations.
    pub fn ensure_domains_any(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_any_domain_read()
            || proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage))
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_domains_manage_app_children(
        &self,
        pid: u64,
    ) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::DomainsChildrenManage) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    fn parse_permission_target(input: &PermissionTargetInput) -> Result<GrantTarget, VfsError> {
        match input {
            PermissionTargetInput::Capability { key } => {
                let cap = GrantedCapability::parse_key(key).ok_or_else(|| {
                    VfsError::InvalidInput(format!("invalid capability key '{key}'"))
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
                    && pk.context_domain_hex == subject.context_domain_hex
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
    ) -> Result<PermissionQueryInfo, VfsError> {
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
                        .durable_handles
                        .read()
                        .ok()
                        .and_then(|dh| dh.get(&handle_id).cloned());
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
    ) -> Result<PermissionRequestOutcomeInfo, VfsError> {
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
                // Pre-check dual redlines before ever presenting a prompt to the user.
                let mut candidate = self.package_effective_caps_for_subject(&subject, None);
                candidate.insert(cap.clone());
                if let Err(err) =
                    validate_capability_invariants(&candidate, proc_ref.manifest_scope)
                {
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
    ) -> Result<Vec<PermissionProcessUpdateInfo>, VfsError> {
        let matching: Vec<Arc<AppProcess>> = {
            let map = self
                .processes
                .read()
                .map_err(|_| VfsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| &p.subject_key() == subject && !p.namespace.is_invalidated())
                .cloned()
                .collect()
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
                        if matches!(cap, GrantedCapability::Vfs(VfsGrant::LocalRead))
                            && proc_ref.domain_kind == DomainKind::Home
                        {
                            let local_ro = slice_backend_subtree(
                                Arc::clone(&self.local_fs) as Arc<dyn VfsBackend>,
                                None,
                                false,
                            );
                            let local_path = VfsPath::parse("/local")?;
                            let _ = proc_ref.namespace.unbind(&local_path)?;
                            proc_ref
                                .namespace
                                .bind(local_path, local_ro, false, "local-root")?;
                        }
                    } else {
                        if let Ok(mut caps) = proc_ref.capabilities.write() {
                            caps.remove(cap);
                        }
                        match cap {
                            GrantedCapability::Vfs(VfsGrant::LocalRead) => {
                                let _ = proc_ref.namespace.unbind(&VfsPath::parse("/local")?)?;
                            }
                            GrantedCapability::Vfs(VfsGrant::Space(m)) => {
                                Self::unbind_revoked_space_mount(&proc_ref, m)?;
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
                    .map(vfs_mount_info_from)
                    .collect(),
                capabilities: proc_ref.capabilities(),
            });
        }
        Ok(updates)
    }

    fn unbind_revoked_space_mount(
        proc_ref: &AppProcess,
        revoked: &SpaceMountGrant,
    ) -> Result<(), VfsError> {
        match revoked.scope {
            SpaceScope::All => {
                let mounts = proc_ref.namespace.mounts()?;
                let suffix = match revoked.node.kind() {
                    SpaceTreeNodeKind::Files => Some("/files"),
                    SpaceTreeNodeKind::OwnData => Some("/data"),
                    SpaceTreeNodeKind::Apps => Some("/apps"),
                    SpaceTreeNodeKind::Members => Some("/etc/members"),
                    SpaceTreeNodeKind::Root => None,
                };
                for m in mounts {
                    let is_spaces = m.mount_point.as_str().starts_with("/spaces/");
                    if !is_spaces {
                        continue;
                    }
                    let matches_node = match suffix {
                        Some(s) => m.mount_point.as_str().ends_with(s),
                        None => m.mount_point.segments().count() == 2,
                    };
                    if matches_node {
                        let _ = proc_ref.namespace.unbind(&m.mount_point)?;
                        if let Ok(mut sm) = proc_ref.space_mounts.write() {
                            sm.retain(|b| b.mount_point != m.mount_point.as_str());
                        }
                    }
                }
                if revoked.node.kind() == SpaceTreeNodeKind::Members
                    && proc_ref.domain_kind == DomainKind::Home
                {
                    let _ = proc_ref.namespace.unbind(&VfsPath::parse("/home/etc")?)?;
                    if proc_ref
                        .vfs_mount_mode(SpaceScope::Current, SpaceTreeNodeKind::Members)
                        .is_none()
                    {
                        let _ = proc_ref
                            .namespace
                            .unbind(&VfsPath::parse("/home/etc/members")?)?;
                    }
                }
            }
            SpaceScope::Current => {
                let mp = match &revoked.node {
                    SpaceTreeNode::OwnData => Some("/data"),
                    SpaceTreeNode::Root => Some("/space-root"),
                    SpaceTreeNode::Members => Some("/etc/members"),
                    SpaceTreeNode::Files { .. } | SpaceTreeNode::Apps => None,
                };
                if let Some(p) = mp {
                    let _ = proc_ref.namespace.unbind(&VfsPath::parse(p)?)?;
                    if let Ok(mut sm) = proc_ref.space_mounts.write() {
                        sm.retain(|b| b.mount_point != p);
                    }
                }
                if matches!(revoked.node, SpaceTreeNode::Files { .. }) {
                    let files_prefix = VfsPath::parse("/files")?;
                    let to_unbind: Vec<String> = proc_ref
                        .space_mounts
                        .read()
                        .ok()
                        .map(|sm| {
                            sm.iter()
                                .filter(|b| {
                                    if b.mount_point.starts_with("/open/")
                                        || b.mount_point.starts_with("/spaces/")
                                        || b.mount_point.starts_with("/domains/")
                                        || b.mount_point == "/data"
                                        || b.mount_point == "/space-root"
                                        || b.mount_point == "/etc/members"
                                        || b.mount_point == "/home/etc/members"
                                    {
                                        return false;
                                    }
                                    let sub = VfsPath::parse(&b.space_subpath)
                                        .ok()
                                        .and_then(|p| {
                                            p.strip_prefix(&files_prefix)
                                                .map(|rel| (!rel.is_root()).then_some(rel))
                                        })
                                        .flatten();
                                    !proc_ref.has_vfs_mount(
                                        SpaceScope::Current,
                                        SpaceTreeNode::Files { subpath: sub },
                                        false,
                                    )
                                })
                                .map(|b| b.mount_point.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    for p in to_unbind {
                        if let Ok(vp) = VfsPath::parse(&p) {
                            let _ = proc_ref.namespace.unbind(&vp)?;
                        }
                        if let Ok(mut sm) = proc_ref.space_mounts.write() {
                            sm.retain(|b| b.mount_point != p);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Commits a host-confirmed L5 Unified Grant Sheet verdict by consuming the single-use
    /// kernel `PendingHostApproval` token.
    pub async fn permissions_commit_approval(
        &self,
        pid: u64,
        approval_id: &str,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let ticket = self
            .grants
            .take_pending_approval(approval_id, pid, &subject)?;
        let host_dec = host_grant_decision_from(decision);
        match ticket.kind {
            PendingApprovalKind::Capability(cap) => {
                let effective = self.package_effective_caps_for_subject(&subject, None);
                let state = self
                    .grants
                    .set_capability_grant(
                        &subject,
                        cap.clone(),
                        host_dec,
                        Some(pid),
                        &effective,
                        proc_ref.manifest_scope,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Capability(cap),
                        state,
                        None,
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
                    return Err(VfsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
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
            PendingApprovalKind::KernelWrite { .. } => Err(VfsError::PermissionDenied),
        }
    }

    /// Lets a process cleanly revoke its own `/open/<handle>`, HTTP endpoint, or dynamic grant
    /// (immediately unmounting handles and bumping `mount_revocation_epoch`).
    pub async fn permissions_revoke_self(
        &self,
        pid: u64,
        input: &PermissionTargetInput,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let proc_ref = self.process(pid)?;
        let subject = proc_ref.subject_key();
        let target = Self::parse_permission_target(input)?;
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
                    .set_http_endpoint_grant(&subject, ep, HostGrantDecision::Prompt, Some(pid))
                    .await?;
                Ok(permission_commit_info_from(state, None, Vec::new()))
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
                        proc_ref.manifest_scope,
                    )
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(&subject, &target, state, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
        }
    }

    /// Lists all subjects and their capabilities, HTTP endpoints, and `/open/<handle>` grants
    /// for the local actor (used by Settings Permissions view and trusted L5 host).
    pub async fn permissions_list_for_actor(
        &self,
    ) -> Result<Vec<SubjectPermissionsInfo>, VfsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let actor_hex = hex::encode(actor.as_bytes());
        let personal = SpaceId::personal(actor);
        let stored = self.grants.list_for_actor(actor).await?;
        let installed = self.list_installed_packages(personal).await?;
        let mut by_subject: BTreeMap<SubjectKey, SubjectPermissionsInfo> = BTreeMap::new();

        for pkg in &installed {
            let pkg_ref = match pkg.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let sp = parse_space_id_hex(hex_str)?;
                    PackageRef::domain(sp.default_domain(), &pkg.app_id)
                }
                None => PackageRef::bundled(&pkg.app_id),
            };
            let ctx_domain = personal.default_domain();
            let approved_set =
                parse_capability_set(pkg.approved_capabilities.iter().map(String::as_str))
                    .unwrap_or_default();
            for unit in &pkg.units {
                let subject = SubjectKey::from_unit_subject(&UnitSubject {
                    actor,
                    context_domain: ctx_domain,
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
                    let state = snap
                        .and_then(|s| s.capabilities.get(&cap).copied())
                        .unwrap_or_else(|| {
                            if approved_set.contains(&cap) {
                                if matches!(
                                    cap,
                                    GrantedCapability::Srv(
                                        crate::runtime_services::manifest::SrvGrant::Userland(
                                            crate::runtime_services::manifest::ContractPattern::Any
                                        )
                                    )
                                ) {
                                    GrantState::Prompt
                                } else {
                                    GrantState::Granted {
                                        persistence: GrantPersistence::Persistent,
                                    }
                                }
                            } else {
                                GrantState::Denied
                            }
                        });
                    entries.push(subject_grant_item_cap(cap, state));
                }
                if let Some(s) = snap {
                    for (cap, st) in &s.capabilities {
                        if !seen_caps.contains(cap) {
                            entries.push(subject_grant_item_cap(cap.clone(), *st));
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
                        });
                    }
                }
                by_subject.insert(
                    subject.clone(),
                    SubjectPermissionsInfo {
                        actor_hex: actor_hex.clone(),
                        context_domain_hex: subject.context_domain_hex.clone(),
                        package_ref_key: subject.package_ref_key.clone(),
                        app_id: pkg.app_id.clone(),
                        source_space_hex: pkg.source_space_hex.clone(),
                        unit_id: unit.id.clone(),
                        app_name: pkg.name.clone(),
                        icon_data_url: pkg.icon_data_url.clone(),
                        scope: match pkg.scope {
                            DomainKind::Home => DomainKindInfo::Home,
                            DomainKind::Space => DomainKindInfo::Space,
                        },
                        entries,
                    },
                );
            }
        }

        // Also collect installed packages from every Space referenced in `stored` so Space-scoped
        // apps surface their localized display name and icon in Settings Permissions.
        let mut all_installed = installed.clone();
        let mut extra_spaces = BTreeSet::new();
        for subject in stored.keys() {
            let (_, src_hex) = parse_package_ref_key_display(&subject.package_ref_key);
            if let Some(hex_str) = src_hex {
                extra_spaces.insert(hex_str);
            }
            extra_spaces.insert(subject.context_domain_hex.clone());
        }
        for sp_hex in extra_spaces {
            if let Ok(sp_id) = parse_space_id_hex(&sp_hex)
                && sp_id != personal
                && let Ok(space_pkgs) = self.list_installed_packages(sp_id).await
            {
                for p in space_pkgs {
                    if !all_installed
                        .iter()
                        .any(|e| e.app_id == p.app_id && e.source_space_hex == p.source_space_hex)
                    {
                        all_installed.push(p);
                    }
                }
            }
        }

        // Also surface any Space-context subject grants stored in GrantStore (e.g. per-Space handles/HTTP).
        for (subject, snap) in stored {
            if by_subject.contains_key(&subject) {
                continue;
            }
            let mut entries = Vec::new();
            for (cap, st) in snap.capabilities {
                entries.push(subject_grant_item_cap(cap, st));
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
                });
            }
            let (app_id, source_space_hex) =
                parse_package_ref_key_display(&subject.package_ref_key);
            let pkg_meta = all_installed
                .iter()
                .find(|p| p.app_id == app_id && p.source_space_hex == source_space_hex);
            let mut fallback_name = BTreeMap::new();
            fallback_name.insert("en".to_owned(), app_id.clone());
            by_subject.insert(
                subject.clone(),
                SubjectPermissionsInfo {
                    actor_hex: subject.actor_hex,
                    context_domain_hex: subject.context_domain_hex,
                    package_ref_key: subject.package_ref_key,
                    app_id,
                    source_space_hex,
                    unit_id: subject.unit_id,
                    app_name: pkg_meta.map(|p| p.name.clone()).unwrap_or(fallback_name),
                    icon_data_url: pkg_meta.and_then(|p| p.icon_data_url.clone()),
                    scope: pkg_meta
                        .map(|p| match p.scope {
                            DomainKind::Home => DomainKindInfo::Home,
                            DomainKind::Space => DomainKindInfo::Space,
                        })
                        .unwrap_or(DomainKindInfo::Space),
                    entries,
                },
            );
        }

        Ok(by_subject.into_values().collect())
    }

    /// Trusted host-confirmed permission mutation (e.g. from Settings after L5 confirmation).
    /// Enforces dual redlines, persists to `GrantStore`, and immediately hot-updates / revokes
    /// all live processes matching `subject`.
    pub async fn permissions_set_by_host(
        &self,
        context_domain_hex: &str,
        package_ref_key: &str,
        unit_id: &str,
        input: &PermissionTargetInput,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionCommitInfo, VfsError> {
        let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
        let subject = SubjectKey::from_raw(actor, context_domain_hex, package_ref_key, unit_id)?;
        let target = Self::parse_permission_target(input)?;
        let host_dec = host_grant_decision_from(decision);
        if matches!(host_dec, HostGrantDecision::GrantSession) {
            return Err(VfsError::InvalidInput(
                "host settings mutation must be persistent, prompt, or deny".into(),
            ));
        }
        match target.clone() {
            GrantTarget::Capability(cap) => {
                // Determine package manifest scope & declared capability ceiling.
                let (app_id, source_space_hex) =
                    parse_package_ref_key_display(&subject.package_ref_key);
                let personal = SpaceId::personal(actor);
                let lookup_space = source_space_hex
                    .as_deref()
                    .and_then(|h| parse_space_id_hex(h).ok())
                    .or_else(|| parse_space_id_hex(&subject.context_domain_hex).ok())
                    .unwrap_or(personal);
                let installed = self.list_installed_packages(lookup_space).await?;
                let matched_pkg = installed
                    .iter()
                    .find(|p| p.app_id == app_id && p.source_space_hex == source_space_hex);
                let manifest_scope = matched_pkg.map(|p| p.scope).unwrap_or(DomainKind::Space);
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
                        return Err(VfsError::PermissionDenied);
                    }
                }
                let mut base_caps = matched_pkg
                    .and_then(|p| {
                        parse_capability_set(p.approved_capabilities.iter().map(String::as_str))
                            .ok()
                    })
                    .unwrap_or_default();
                let snap = self.grants.snapshot_for_subject(&subject, None).await?;
                for (c, st) in &snap.capabilities {
                    if st.is_granted() {
                        base_caps.insert(c.clone());
                    } else {
                        base_caps.remove(c);
                    }
                }
                let effective = self.package_effective_caps_for_subject(&subject, Some(&base_caps));
                let state = self
                    .grants
                    .set_capability_grant(&subject, cap, host_dec, None, &effective, manifest_scope)
                    .await?;
                let updates = self
                    .apply_hot_grant_to_live_processes(&subject, &target, state, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, updates))
            }
            GrantTarget::HttpEndpoint(ep) => {
                let state = self
                    .grants
                    .set_http_endpoint_grant(&subject, ep, host_dec, None)
                    .await?;
                Ok(permission_commit_info_from(state, None, Vec::new()))
            }
            GrantTarget::Handle(handle_id) => {
                let Some((grant, state)) = self
                    .grants
                    .set_handle_state(&subject, &handle_id, host_dec, None)
                    .await?
                else {
                    return Err(VfsError::NotFound);
                };
                let updates = self
                    .apply_hot_grant_to_live_processes(
                        &subject,
                        &GrantTarget::Handle(handle_id),
                        state,
                        Some(&grant),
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

    pub fn ensure_pubsub_watch(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PubsubWatch) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }

    pub fn ensure_pubsub_ephemeral(&self, pid: u64) -> Result<Arc<AppProcess>, VfsError> {
        let proc_ref = self.process(pid)?;
        if !proc_ref.has_kernel_contract(KernelContract::PubsubEphemeral) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(proc_ref)
    }
}
