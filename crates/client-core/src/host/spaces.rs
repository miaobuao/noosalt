use peer_runtime::RuntimeHandle;
use peer_workflows::{ClaimerInvitationPhase, OutboxExecution};
use protocol_types::{AccessDomainId, EntryName, InvitationId, OperationId, SpaceId, UserId};
use replica_kernel::GrantAudience;
use replica_kernel::authority::Role;
use space_apps::{
    clear_space_icon as clear_space_icon_vfs, resolve_space_icon_data_url,
    set_space_icon as set_space_icon_vfs,
};
use space_vfs_adapters::SpaceBackend;

use super::helpers::{
    collect_endpoint_addrs, format_transport_addrs, map_claimer_phase, map_role, map_vfs_error,
    parse_hex_32, parse_transport_addrs, rand_32, role_into_kernel,
};
use super::state::{
    HostObjects, HostRepo, NodeDirectory, flush_if_web_for_handle, get_node, get_node_vfs,
    get_node_with_icon_cache, run_on_runtime,
};
use crate::bundle::{InvitationBundleV1, InvitationEntrypoint};
use crate::error::{ClientError, ClientErrorCode};
use crate::model::*;

fn build_space_info_base(
    s: peer_workflows::product::SpaceSummary,
    icon_data_url: Option<String>,
) -> SpaceInfo {
    let name = s
        .names
        .first()
        .map(|n| n.name.as_str().to_owned())
        .unwrap_or_else(|| hex::encode(s.space.as_bytes()));
    SpaceInfo {
        space_hex: hex::encode(s.space.as_bytes()),
        domain_hex: hex::encode(s.default_domain.as_bytes()),
        root_resource_hex: hex::encode(s.root_directory.as_bytes()),
        name,
        owner_hex: hex::encode(s.owner.as_bytes()),
        role: map_role(s.role.unwrap_or(Role::Viewer)),
        member_count: s.member_count as u64,
        crypto_ready: s.crypto_ready,
        is_personal: s.is_personal,
        icon_data_url,
    }
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        let mut out = Vec::with_capacity(spaces.len());
        for s in spaces {
            let icon_data_url = if s.crypto_ready {
                let backend = SpaceBackend::new(handle.clone(), s.space);
                resolve_space_icon_data_url(s.space, &backend, &icon_cache).await
            } else {
                None
            };
            out.push(build_space_info_base(s, icon_data_url));
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.is_personal));
        Ok(out)
    })
    .await
}

pub async fn create_space(node_id: u64, name: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let entry_name = EntryName::new(&name)
            .map_err(|e| ClientError::invalid_input(format!("invalid space name: {e}")))?;
        let op = OperationId::from_bytes(rand_32()?);
        let space = SpaceId::from_bytes(rand_32()?);
        let s = handle
            .create_space(op, space, entry_name)
            .map_err(|e| ClientError::from_runtime("create space", &e))?;
        let mut info = build_space_info_base(s, None);
        info.name = name;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "space is already durably created; desktop bookmark metadata is best-effort"
        )]
        let _ = space_apps::record_space_bookmark(&handle, space, &info.name, 0).await;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(info)
    })
    .await
}

async fn require_space_icon_maintainer(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space_hex: &str,
) -> Result<(SpaceId, peer_workflows::product::SpaceSummary), ClientError> {
    let space = SpaceId::from_bytes(parse_hex_32(space_hex, "space")?);
    let spaces = handle
        .list_spaces_committed()
        .await
        .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
    let summary = spaces
        .into_iter()
        .find(|s| s.space == space)
        .ok_or_else(|| ClientError::not_found(format!("unknown space '{space_hex}'")))?;
    if !matches!(summary.role, Some(Role::Owner | Role::Manager { .. })) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "only space owners and managers can change the space icon",
        ));
    }
    Ok((space, summary))
}

pub async fn set_space_icon(
    node_id: u64,
    space_hex: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (space, summary) = require_space_icon_maintainer(&handle, &space_hex).await?;
        let backend = SpaceBackend::new(handle.clone(), space);
        let icon_url = set_space_icon_vfs(space, &backend, &icon_cache, &file_name, &bytes)
            .await
            .map_err(|e| map_vfs_error("set space icon", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(build_space_info_base(summary, Some(icon_url)))
    })
    .await
}

pub async fn clear_space_icon(node_id: u64, space_hex: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (space, summary) = require_space_icon_maintainer(&handle, &space_hex).await?;
        let backend = SpaceBackend::new(handle.clone(), space);
        clear_space_icon_vfs(space, &backend, &icon_cache)
            .await
            .map_err(|e| map_vfs_error("clear space icon", e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(build_space_info_base(summary, None))
    })
    .await
}

async fn list_domain_members_committed(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    domain: AccessDomainId,
) -> Result<Vec<MemberInfo>, ClientError> {
    let (owner, members) = handle
        .domain_members_committed(domain)
        .await
        .map_err(|e| ClientError::from_runtime("domain members", &e))?;
    Ok(members
        .into_iter()
        .map(|(user, role)| MemberInfo {
            user_hex: hex::encode(user.as_bytes()),
            role: map_role(role),
            is_owner: user == owner,
        })
        .collect())
}

pub async fn domain_members(
    node_id: u64,
    domain_hex: String,
) -> Result<Vec<MemberInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let domain = AccessDomainId::from_bytes(parse_hex_32(&domain_hex, "domain")?);
        list_domain_members_committed(&handle, domain).await
    })
    .await
}

struct SpaceInvitationOptions {
    space: SpaceId,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
}

async fn build_space_invitation(
    dir: &NodeDirectory,
    relay_enabled: bool,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    opts: SpaceInvitationOptions,
) -> Result<InvitationCreated, ClientError> {
    let SpaceInvitationOptions {
        space,
        role,
        expected_user_hex,
        max_uses,
        expires_at_unix_secs,
    } = opts;
    let parsed_role = role_into_kernel(role);
    if max_uses == Some(0) {
        return Err(ClientError::invalid_input("max_uses must be at least 1"));
    }
    let expected_user = expected_user_hex
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_hex_32(&s, "expected_user").map(UserId::from_bytes))
        .transpose()?;
    let audience = match expected_user {
        Some(user) => GrantAudience::Targeted(user),
        None => GrantAudience::Open { max_uses },
    };
    let invitation = handle
        .create_space_invitation(space, parsed_role, true, audience, expires_at_unix_secs)
        .map_err(|e| ClientError::from_runtime("create invitation", &e))?;
    let admit = invitation
        .grant
        .admit_member()
        .ok_or_else(|| ClientError::internal("created grant missing AdmitMember action"))?;
    let invitation_hex = hex::encode(invitation.invitation_id().as_bytes());
    let domain = admit.domain;
    let domain_hex = hex::encode(domain.as_bytes());
    let local_addrs = collect_endpoint_addrs(handle, relay_enabled).await;
    let local_ep = handle.endpoint_id();
    let mut entrypoints = vec![InvitationEntrypoint {
        endpoint: local_ep,
        addrs: local_addrs,
    }];
    if let Ok(extra) = handle.domain_host_and_manager_entrypoints(domain, 8) {
        for (ep, taddrs) in extra {
            if ep != local_ep {
                entrypoints.push(InvitationEntrypoint {
                    endpoint: ep,
                    addrs: format_transport_addrs(&taddrs),
                });
            }
        }
    }
    let hint_space_name = handle
        .list_spaces_committed()
        .await
        .ok()
        .and_then(|spaces| {
            spaces
                .into_iter()
                .find(|s| s.space == space)
                .and_then(|s| s.names.first().map(|n| n.name.as_str().to_owned()))
        });
    let bundle = InvitationBundleV1 {
        invitation,
        entrypoints,
        hint_space_name,
    };
    flush_if_web_for_handle(dir, handle).await?;
    Ok(InvitationCreated {
        invitation_hex,
        domain_hex,
        bundle_hex: bundle.to_hex(),
    })
}

pub async fn create_space_invitation(
    node_id: u64,
    space_hex: String,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreated, ClientError> {
    run_on_runtime(async move {
        let (dir, relay_enabled, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        build_space_invitation(
            &dir,
            relay_enabled,
            &handle,
            SpaceInvitationOptions {
                space,
                role,
                expected_user_hex,
                max_uses,
                expires_at_unix_secs,
            },
        )
        .await
    })
    .await
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimed, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let bundle = InvitationBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode invitation bundle: {e:?}")))?;
        let admit = bundle
            .invitation
            .grant
            .admit_member()
            .ok_or_else(|| ClientError::invalid_input("unsupported grant action in bundle"))?;
        if admit.space.is_none() {
            return Err(ClientError::invalid_input(
                "standalone domain invitations are not supported; use a space invitation",
            ));
        }
        let mut entrypoints = Vec::with_capacity(bundle.entrypoints.len().max(1));
        for ep in bundle.entrypoints {
            entrypoints.push((ep.endpoint, parse_transport_addrs(&ep.addrs)?));
        }
        if entrypoints.is_empty() {
            entrypoints.push((bundle.invitation.issuer_endpoint, Vec::new()));
        }
        let status = handle
            .claim_invitation_transport(bundle.invitation, entrypoints, bundle.hint_space_name)
            .await
            .map_err(|e| ClientError::from_runtime("claim invitation", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(InvitationClaimed {
            invitation_hex: hex::encode(status.invitation.as_bytes()),
            domain_hex: hex::encode(status.domain.as_bytes()),
            phase: map_claimer_phase(status.phase),
            hint_space_name: status.hint_space_name,
        })
    })
    .await
}

pub async fn list_pending_invitations(
    node_id: u64,
) -> Result<Vec<PendingInvitationInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let spaces = handle
            .list_spaces_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list spaces", &e))?;
        let settled_domains: std::collections::BTreeSet<_> =
            spaces.into_iter().map(|s| s.default_domain).collect();
        let records = handle
            .list_pending_invitations_committed()
            .await
            .map_err(|e| ClientError::from_runtime("list pending invitations", &e))?;
        Ok(records
            .into_iter()
            .filter(|rec| {
                rec.status.phase != ClaimerInvitationPhase::Rejected
                    && !settled_domains.contains(&rec.status.domain)
            })
            .map(|rec| PendingInvitationInfo {
                invitation_hex: hex::encode(rec.status.invitation.as_bytes()),
                domain_hex: hex::encode(rec.status.domain.as_bytes()),
                space_hex: rec.status.space.map(|s| hex::encode(s.as_bytes())),
                hint_space_name: rec.status.hint_space_name,
                role: map_role(rec.status.role),
                include_history: rec.status.include_history,
                phase: map_claimer_phase(rec.status.phase),
                expires_at_unix_secs: rec.status.expires_at_unix_secs,
                inviter_hex: hex::encode(rec.status.inviter.user.as_bytes()),
            })
            .collect())
    })
    .await
}

pub async fn cancel_pending_invitation(
    node_id: u64,
    invitation_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let invitation = InvitationId::from_bytes(parse_hex_32(&invitation_hex, "invitation")?);
        handle
            .cancel_pending_invitation(invitation)
            .map_err(|e| ClientError::from_runtime("cancel pending invitation", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(())
    })
    .await
}

fn map_domain_grant_summary(g: peer_workflows::DomainGrantSummary) -> SpaceGrantInfo {
    let (audience_kind, target_user_hex, max_uses) = match g.audience {
        GrantAudience::Targeted(u) => (
            GrantAudienceKind::Targeted,
            Some(hex::encode(u.as_bytes())),
            Some(1),
        ),
        GrantAudience::Open { max_uses } => (GrantAudienceKind::Open, None, max_uses),
    };
    SpaceGrantInfo {
        grant_id_hex: hex::encode(g.grant_id.as_bytes()),
        domain_hex: hex::encode(g.domain.as_bytes()),
        space_hex: g.space.map(|s| hex::encode(s.as_bytes())),
        issuer_hex: hex::encode(g.issuer.user.as_bytes()),
        role: map_role(g.role),
        include_history: g.include_history,
        audience_kind,
        target_user_hex,
        max_uses,
        expires_at_unix_secs: g.expires_at_unix_secs,
        uses: g.uses,
        revoked: g.revoked,
        expired: g.expired,
        exhausted: g.exhausted,
    }
}

pub async fn list_space_grants(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<SpaceGrantInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let grants = handle
            .list_domain_grants_committed(space.default_domain())
            .await
            .map_err(|e| ClientError::from_runtime("list space grants", &e))?;
        Ok(grants.into_iter().map(map_domain_grant_summary).collect())
    })
    .await
}

pub async fn revoke_space_grant(
    node_id: u64,
    space_hex: String,
    grant_id_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, _, handle) = get_node(node_id)?;
        let space = SpaceId::from_bytes(parse_hex_32(&space_hex, "space")?);
        let domain = space.default_domain();
        let grant_id = InvitationId::from_bytes(parse_hex_32(&grant_id_hex, "grant_id")?);
        let outcome = handle
            .revoke_domain_grant(domain, grant_id)
            .map_err(|e| ClientError::from_runtime("revoke space grant", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(match outcome {
            OutboxExecution::Executed(record) => ManagementActionResult {
                executed: true,
                control_hex: Some(hex::encode(record.object_id().as_bytes())),
                operation_hex: Some(hex::encode(
                    OperationId::for_grant_revocation(domain, grant_id).as_bytes(),
                )),
            },
            OutboxExecution::Queued(status) => ManagementActionResult {
                executed: false,
                control_hex: None,
                operation_hex: Some(hex::encode(status.id.as_bytes())),
            },
        })
    })
    .await
}

pub async fn members_list(node_id: u64, pid: u64) -> Result<Vec<MemberInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_read(pid)
            .map_err(|e| map_vfs_error("members list", e))?;
        let space = proc_ref
            .require_space()
            .map_err(|e| map_vfs_error("members list", e))?;
        list_domain_members_committed(&handle, space.default_domain()).await
    })
    .await
}

pub async fn members_create_invitation(
    node_id: u64,
    pid: u64,
    role: MemberRole,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreated, ClientError> {
    run_on_runtime(async move {
        let (_, relay_enabled, _) = get_node(node_id)?;
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members invite", e))?;
        let space = proc_ref
            .require_space()
            .map_err(|e| map_vfs_error("members invite", e))?;
        build_space_invitation(
            &dir,
            relay_enabled,
            &handle,
            SpaceInvitationOptions {
                space,
                role,
                expected_user_hex,
                max_uses,
                expires_at_unix_secs,
            },
        )
        .await
    })
    .await
}

pub async fn members_list_grants(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceGrantInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members list grants", e))?;
        let space = proc_ref
            .require_space()
            .map_err(|e| map_vfs_error("members list grants", e))?;
        let grants = handle
            .list_domain_grants_committed(space.default_domain())
            .await
            .map_err(|e| ClientError::from_runtime("members list grants", &e))?;
        Ok(grants.into_iter().map(map_domain_grant_summary).collect())
    })
    .await
}

pub async fn members_revoke_grant(
    node_id: u64,
    pid: u64,
    grant_id_hex: String,
) -> Result<ManagementActionResult, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .ensure_members_manage(pid)
            .map_err(|e| map_vfs_error("members revoke grant", e))?;
        let domain = proc_ref
            .require_space()
            .map_err(|e| map_vfs_error("members revoke grant", e))?
            .default_domain();
        let grant_id = InvitationId::from_bytes(parse_hex_32(&grant_id_hex, "grant_id")?);
        let outcome = handle
            .revoke_domain_grant(domain, grant_id)
            .map_err(|e| ClientError::from_runtime("members revoke grant", &e))?;
        flush_if_web_for_handle(&dir, &handle).await?;
        Ok(match outcome {
            OutboxExecution::Executed(record) => ManagementActionResult {
                executed: true,
                control_hex: Some(hex::encode(record.object_id().as_bytes())),
                operation_hex: Some(hex::encode(
                    OperationId::for_grant_revocation(domain, grant_id).as_bytes(),
                )),
            },
            OutboxExecution::Queued(status) => ManagementActionResult {
                executed: false,
                control_hex: None,
                operation_hex: Some(hex::encode(status.id.as_bytes())),
            },
        })
    })
    .await
}
