use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, DomainGenesisSpec, FabricDataPlane, FabricFacade,
    InvitationBundleV1, InvitationId, SpaceId, UserId,
};
use space_fs::{FsError, FsPath};

use super::blind::flush_local_dedicated_nodes_to_personal_space_if_missing;
use super::lifecycle::refresh_cross_space_mounts_and_prune;
use super::mappers::{map_claimer_phase, map_grantable_role, map_role};
use super::push::flush_local_push_preferences_to_personal_space_if_missing;
use super::{
    StagedSpaceEntry, StagedSpaceRegistry, get_node, get_node_fs, get_node_staged_spaces,
    parse_id_hex, rand_32, run_on_runtime,
};
use crate::fs::{SpaceFsBackend, commit_domain_root, create_staged_domain_root};
use crate::runtime_services::driver::platform_driver;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::manifest::KernelContract;
use crate::runtime_services::model::*;
use crate::runtime_services::sys_views::SysWatchTopic;

pub(in crate::runtime_services) fn build_space_info(
    local_user: Option<UserId>,
    info: peer_fabric::DomainInfoSnapshot,
) -> SpaceInfo {
    let space = SpaceId::from_domain(info.domain);
    let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == space);
    let root_resource_hex = info
        .domain_roots
        .first()
        .map(|o| hex::encode(o.as_bytes()))
        .unwrap_or_default();
    SpaceInfo {
        space_hex: hex::encode(space.as_bytes()),
        domain_hex: hex::encode(info.domain.as_bytes()),
        root_resource_hex,
        owner_hex: hex::encode(info.owner.as_bytes()),
        role: info.local_role.map(map_role),
        member_count: info.member_count(),
        crypto_ready: info.crypto_ready,
        is_personal,
    }
}

/// Returns whether a root Space domain is visible to userland listings.
///
/// Actively staged Spaces and unmaterialized non-personal domains founded by the local user
/// stay hidden until `commit_create_space` publishes `SetDomainRoot`.
pub(in crate::runtime_services) fn is_space_visible(
    local_user: Option<UserId>,
    staged_spaces: &StagedSpaceRegistry,
    info: &peer_fabric::DomainInfoSnapshot,
) -> bool {
    if info.parent_domain.is_some() {
        return false;
    }
    if staged_spaces.contains_domain(info.domain) {
        return false;
    }
    let space = SpaceId::from_domain(info.domain);
    let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == space);
    if !is_personal && info.domain_roots.is_empty() && local_user == Some(info.owner) {
        return false;
    }
    true
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let local_user = data_plane.local_user().await.ok();
        let domains = data_plane
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list spaces", &e))?;
        let mut out = Vec::new();
        for domain in domains {
            if let Ok(Some(info)) = data_plane.domain_info(domain).await
                && is_space_visible(local_user, &staged_spaces, &info)
            {
                out.push(build_space_info(local_user, info));
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.is_personal));
        Ok(out)
    })
    .await
}

/// Phase 1 of two-phase Space creation: creates the `AccessDomain` and a staged `ManagersOnly`
/// root directory object without emitting `SetDomainRoot`. The Space stays hidden from apps and
/// sync roots until userland initializes its volume layout and calls `commit_create_space`.
///
/// Passing `space_hex = Some(personal)` initializes (or resumes interrupted initialization of)
/// the deterministic Personal Space before its `DomainRoot` has been committed.
pub async fn begin_create_space(
    node_id: u64,
    space_hex: Option<String>,
) -> Result<StagedSpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let owner = data_plane
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("begin create space local_user", &e))?;
        let personal = SpaceId::personal(owner);
        let space = match space_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed = parse_id_hex(raw, "space", SpaceId::from_hex)?;
                if parsed != personal {
                    return Err(ClientError::invalid_input(
                        "explicit spaceHex in begin_create_space is only permitted for the personal space",
                    ));
                }
                parsed
            }
            None => SpaceId::from_bytes(rand_32()?),
        };
        let domain = space.default_domain();
        if staged_spaces.contains_domain(domain) {
            return Err(ClientError::new(
                ClientErrorCode::AlreadyExists,
                "a staged creation session is already active for this space",
            ));
        }

        let created_domain = match data_plane
            .domain_info(domain)
            .await
            .map_err(|e| ClientError::from_fabric("begin create space domain_info", &e))?
        {
            Some(existing) => {
                if !existing.domain_roots.is_empty() {
                    return Err(ClientError::new(
                        ClientErrorCode::AlreadyExists,
                        "space domain root is already materialized",
                    ));
                }
                false
            }
            None => {
                data_plane
                    .create_domain(DomainGenesisSpec {
                        domain,
                        parent_domain: None,
                        initial_members: BTreeMap::new(),
                    })
                    .await
                    .map_err(|e| ClientError::from_fabric("begin create space domain", &e))?;
                true
            }
        };

        let root_object = match create_staged_domain_root(
            &data_plane,
            domain,
            owner,
            BaseWritePolicy::ManagersOnly,
            None,
        )
        .await
        {
            Ok(root) => root,
            Err(err) => {
                if created_domain && space != personal {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort rollback of freshly created domain on staged root error"
                    )]
                    let _ = fabric.forget_domain_tree(domain).await;
                }
                return Err(ClientError::from_fs("create staged domain root", &err));
            }
        };

        let staging_id = format!("stg-{}", hex::encode(&rand_32()?[..16]));
        let backend = Arc::new(SpaceFsBackend::new(data_plane, domain, root_object));
        staged_spaces.insert(
            staging_id.clone(),
            StagedSpaceEntry {
                domain,
                space,
                root_object,
                backend,
            },
        )?;

        Ok(StagedSpaceInfo {
            staging_id,
            space_hex: hex::encode(space.as_bytes()),
            domain_hex: hex::encode(domain.as_bytes()),
            root_object_hex: hex::encode(root_object.as_bytes()),
        })
    })
    .await
}

/// Phase 2 of two-phase Space creation: atomically materializes the staged Space by publishing
/// `DomainControlOp::SetDomainRoot` and refreshing active process mounts.
pub async fn commit_create_space(
    node_id: u64,
    staging_id: String,
) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        let (_, pm) = get_node_fs(node_id)?;
        let entry = staged_spaces.remove(&staging_id)?.ok_or_else(|| {
            ClientError::not_found(format!("unknown staged space '{staging_id}'"))
        })?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let owner = data_plane
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("commit create space local_user", &e))?;
        if let Err(err) = commit_domain_root(&data_plane, entry.domain, entry.root_object).await {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort re-insertion of staged entry after commit failure"
            )]
            let _ = staged_spaces.insert(staging_id, entry);
            return Err(ClientError::from_fs("commit staged domain root", &err));
        }
        if entry.space == SpaceId::personal(owner) {
            flush_local_dedicated_nodes_to_personal_space_if_missing(&fabric).await?;
            flush_local_push_preferences_to_personal_space_if_missing(&fabric).await?;
        }
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        pm.notify_sys_topic(SysWatchTopic::Spaces);
        pm.notify_sys_topic(SysWatchTopic::Storage);
        let info = data_plane
            .domain_info(entry.domain)
            .await
            .map_err(|e| ClientError::from_fabric("commit create space info", &e))?
            .ok_or_else(|| ClientError::internal("committed space missing"))?;
        Ok(build_space_info(Some(owner), info))
    })
    .await
}

/// Aborts an uncommitted staged Space creation, forgetting non-personal domains cleanly.
pub async fn abort_create_space(node_id: u64, staging_id: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        let Some(entry) = staged_spaces.remove(&staging_id)? else {
            return Ok(());
        };
        let local_user = fabric.local_user().await.ok();
        let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == entry.space);
        if !is_personal {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of aborted staged Space domain"
            )]
            let _ = fabric.forget_domain_tree(entry.domain).await;
        }
        Ok(())
    })
    .await
}

pub async fn remove_space(node_id: u64, space_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let (fabric, pm) = get_node_fs(node_id)?;
        let owner = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("remove space local_user", &e))?;
        if space == SpaceId::personal(owner) {
            return Err(ClientError::invalid_input(
                "personal home space cannot be removed",
            ));
        }
        fabric
            .forget_domain_tree(space.default_domain())
            .await
            .map_err(|e| ClientError::from_fabric("remove space forget_domain_tree", &e))?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        pm.notify_sys_topic(SysWatchTopic::Spaces);
        pm.notify_sys_topic(SysWatchTopic::Storage);
        Ok(())
    })
    .await
}

async fn touch_space_hot_inner(
    fabric: &Arc<dyn FabricFacade>,
    staged_spaces: &StagedSpaceRegistry,
    space: SpaceId,
) -> Result<(), ClientError> {
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("touch space hot local_user", &e))?;
    let domain = space.default_domain();
    let Some(info) = fabric
        .domain_info(domain)
        .await
        .map_err(|e| ClientError::from_fabric("touch space hot domain_info", &e))?
    else {
        return Err(ClientError::not_found("space not found"));
    };
    if info.local_role.is_none() || !is_space_visible(Some(local_user), staged_spaces, &info) {
        return Err(ClientError::not_found("space not found"));
    }
    fabric
        .touch_domain_hot(domain)
        .await
        .map_err(|e| ClientError::from_fabric("touch space hot", &e))
}

pub async fn touch_space_hot(node_id: u64, space_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        touch_space_hot_inner(&fabric, &staged_spaces, space).await
    })
    .await
}

pub async fn touch_space_hot_for_pid(
    node_id: u64,
    caller_pid: u64,
    space_hex: String,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let (fabric, pm) = get_node_fs(node_id)?;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_fs("touch space hot caller", &e))?;
        if !caller.has_kernel_contract(KernelContract::SpacesRead) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "kernel.spaces.read@1 is required to warm a space",
            ));
        }
        let (_, staged_spaces) = get_node_staged_spaces(node_id)?;
        touch_space_hot_inner(&fabric, &staged_spaces, space).await
    })
    .await
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimed, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_fs(node_id)?;
        let bundle = InvitationBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode invitation bundle: {e:?}")))?;
        let status = fabric
            .claim_invitation(bundle)
            .await
            .map_err(|e| ClientError::from_fabric("claim invitation", &e))?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        pm.notify_sys_topic(SysWatchTopic::Spaces);
        Ok(InvitationClaimed {
            invitation_hex: hex::encode(status.invitation_id.as_bytes()),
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
        let fabric = get_node(node_id)?;
        let domains: BTreeSet<AccessDomainId> = fabric
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list domains", &e))?
            .into_iter()
            .collect();
        let records = fabric
            .list_pending_invitations()
            .await
            .map_err(|e| ClientError::from_fabric("list pending invitations", &e))?;
        Ok(records
            .into_iter()
            .filter(|rec| !domains.contains(&rec.domain))
            .map(|rec| PendingInvitationInfo {
                invitation_hex: hex::encode(rec.invitation_id.as_bytes()),
                domain_hex: hex::encode(rec.domain.as_bytes()),
                space_hex: rec.space.map(|s| hex::encode(s.as_bytes())),
                hint_space_name: rec.hint_space_name,
                role: map_grantable_role(rec.role),
                phase: map_claimer_phase(rec.phase),
                expires_at_unix_secs: rec.expires_at_unix_secs,
                inviter_hex: hex::encode(rec.inviter.as_bytes()),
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
        let fabric = get_node(node_id)?;
        let invitation = parse_id_hex(&invitation_hex, "invitation", InvitationId::from_hex)?;
        fabric
            .cancel_pending_invitation(invitation)
            .await
            .map_err(|e| ClientError::from_fabric("cancel pending invitation", &e))
    })
    .await
}

// ==================== Apps, Packages, Open/SaveAs, Bindings ====================

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientError> {
    let fs_path = FsPath::parse(&path).map_err(|e| ClientError::from_fs("sys asset path", &e))?;
    let rel_path = FsPath::parse("/sys")
        .ok()
        .and_then(|prefix| fs_path.strip_prefix(&prefix))
        .unwrap_or(fs_path);
    let sys = platform_driver()?.shared_sys_tree()?;
    sys.backend().read(&rel_path).await.map_err(|e| match e {
        FsError::NotFound => ClientError::not_found(format!("missing sys asset '{path}'")),
        other => ClientError::from_fs("read sys asset", &other),
    })
}
