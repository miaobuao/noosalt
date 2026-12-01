use std::collections::BTreeSet;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, FabricDataPlane, InvitationBundleV1, InvitationClaimPhase, InvitationId, Role,
    SpaceId, UserId,
};
use space_vfs::{VfsError, VfsPath};

use super::identity::ensure_root_space_initialized;
use super::lifecycle::refresh_cross_space_mounts_and_prune;
use super::mappers::{map_claimer_phase, map_grantable_role, map_role, map_safe_raster};
use super::{
    get_node, get_node_vfs, get_node_with_icon_cache, parse_id_hex, rand_32, run_on_runtime,
};
use crate::runtime_services::driver::platform_driver;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::member_profiles;
use crate::runtime_services::model::*;
use crate::runtime_services::space_meta::{
    SpaceIconCache, clear_space_icon as clear_space_icon_vfs, read_space_name,
    resolve_space_icon_data_url, set_space_icon as set_space_icon_vfs,
};
use crate::vfs::SpaceVfsBackend;

pub(in crate::runtime_services) async fn build_space_info(
    fabric: &Arc<dyn FabricDataPlane>,
    icon_cache: &Arc<SpaceIconCache>,
    local_user: Option<UserId>,
    info: peer_fabric::DomainInfoSnapshot,
) -> SpaceInfo {
    let space = SpaceId::from_domain(info.domain);
    let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == space);
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
    let name = if info.crypto_ready && !info.domain_roots.is_empty() {
        read_space_name(&backend)
            .await
            .ok()
            .flatten()
            .or_else(|| info.label.clone())
            .unwrap_or_else(|| {
                if is_personal {
                    "Personal".to_owned()
                } else {
                    hex::encode(space.as_bytes())
                }
            })
    } else {
        info.label
            .clone()
            .unwrap_or_else(|| hex::encode(space.as_bytes()))
    };
    let icon_data_url = if info.crypto_ready && !info.domain_roots.is_empty() {
        resolve_space_icon_data_url(space, &backend, icon_cache).await
    } else {
        None
    };
    let root_resource_hex = info
        .domain_roots
        .first()
        .map(|o| hex::encode(o.as_bytes()))
        .unwrap_or_default();
    SpaceInfo {
        space_hex: hex::encode(space.as_bytes()),
        domain_hex: hex::encode(info.domain.as_bytes()),
        root_resource_hex,
        name,
        owner_hex: hex::encode(info.owner.as_bytes()),
        role: info.local_role.map(map_role),
        member_count: info.member_count(),
        crypto_ready: info.crypto_ready,
        is_personal,
        icon_data_url,
    }
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceInfo>, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let local_user = data_plane.local_user().await.ok();
        let domains = data_plane
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list spaces", &e))?;
        let mut out = Vec::new();
        for domain in domains {
            if let Ok(Some(info)) = data_plane.domain_info(domain).await
                && info.parent_domain.is_none()
            {
                out.push(build_space_info(&data_plane, &icon_cache, local_user, info).await);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.is_personal));
        Ok(out)
    })
    .await
}

pub async fn create_space(node_id: u64, name: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(ClientError::invalid_input("invalid space name"));
        }
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (_, pm) = get_node_vfs(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let owner = data_plane
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("create space local_user", &e))?;
        let space = SpaceId::from_bytes(rand_32()?);
        let _ = ensure_root_space_initialized(&data_plane, space, trimmed, owner).await?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        let info = data_plane
            .domain_info(space.default_domain())
            .await
            .map_err(|e| ClientError::from_fabric("create space info", &e))?
            .ok_or_else(|| ClientError::internal("created space missing"))?;
        Ok(build_space_info(&data_plane, &icon_cache, Some(owner), info).await)
    })
    .await
}

pub async fn remove_space(node_id: u64, space_hex: String) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let space = parse_id_hex(&space_hex, "space", SpaceId::from_hex)?;
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let (_, pm) = get_node_vfs(node_id)?;
        let owner = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("remove space local_user", &e))?;
        if space == SpaceId::personal(owner) {
            return Err(ClientError::invalid_input(
                "personal home space cannot be removed",
            ));
        }
        icon_cache.invalidate(space);
        fabric
            .forget_domain_tree(space.default_domain())
            .await
            .map_err(|e| ClientError::from_fabric("remove space forget_domain_tree", &e))?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
        Ok(())
    })
    .await
}

async fn require_space_icon_maintainer(
    fabric: &dyn FabricDataPlane,
    space_hex: &str,
) -> Result<(SpaceId, peer_fabric::DomainInfoSnapshot), ClientError> {
    let space = parse_id_hex(space_hex, "space", SpaceId::from_hex)?;
    let info = fabric
        .domain_info(space.default_domain())
        .await
        .map_err(|e| ClientError::from_fabric("space icon info", &e))?
        .ok_or_else(|| ClientError::not_found(format!("unknown space '{space_hex}'")))?;
    if !matches!(info.local_role, Some(Role::Owner | Role::Manager)) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "only space owners and managers can change the space icon",
        ));
    }
    Ok((space, info))
}

pub async fn set_space_icon(
    node_id: u64,
    space_hex: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let local_user = data_plane.local_user().await.ok();
        let (space, info) = require_space_icon_maintainer(data_plane.as_ref(), &space_hex).await?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&data_plane), space);
        let _ = set_space_icon_vfs(space, &backend, &icon_cache, &file_name, &bytes)
            .await
            .map_err(|e| ClientError::from_vfs("set space icon", &e))?;
        Ok(build_space_info(&data_plane, &icon_cache, local_user, info).await)
    })
    .await
}

pub async fn clear_space_icon(node_id: u64, space_hex: String) -> Result<SpaceInfo, ClientError> {
    run_on_runtime(async move {
        let (fabric, icon_cache) = get_node_with_icon_cache(node_id)?;
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let local_user = data_plane.local_user().await.ok();
        let (space, info) = require_space_icon_maintainer(data_plane.as_ref(), &space_hex).await?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(&data_plane), space);
        clear_space_icon_vfs(space, &backend, &icon_cache)
            .await
            .map_err(|e| ClientError::from_vfs("clear space icon", &e))?;
        Ok(build_space_info(&data_plane, &icon_cache, local_user, info).await)
    })
    .await
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimed, ClientError> {
    run_on_runtime(async move {
        let (fabric, pm) = get_node_vfs(node_id)?;
        let bundle = InvitationBundleV1::from_hex(&bundle_hex)
            .map_err(|e| ClientError::invalid_input(format!("decode invitation bundle: {e:?}")))?;
        let status = fabric
            .claim_invitation(bundle)
            .await
            .map_err(|e| ClientError::from_fabric("claim invitation", &e))?;
        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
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
            .filter(|rec| {
                rec.phase != InvitationClaimPhase::Rejected && !domains.contains(&rec.domain)
            })
            .map(|rec| PendingInvitationInfo {
                invitation_hex: hex::encode(rec.invitation_id.as_bytes()),
                domain_hex: hex::encode(rec.domain.as_bytes()),
                space_hex: rec.space.map(|s| hex::encode(s.as_bytes())),
                hint_space_name: rec.hint_space_name,
                role: map_grantable_role(rec.role),
                include_history: rec.include_history,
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

pub async fn get_self_avatar_bytes(
    node_id: u64,
) -> Result<Option<SafeRasterImageInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("self avatar status", &e))?;
        if !status.is_unlocked() {
            return Ok(None);
        }
        let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let img = member_profiles::read_verified_self_avatar(&data_plane).await?;
        Ok(img.map(map_safe_raster))
    })
    .await
}

// ==================== Apps, Packages, Open/SaveAs, Bindings ====================

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientError> {
    let vfs_path =
        VfsPath::parse(&path).map_err(|e| ClientError::from_vfs("sys asset path", &e))?;
    let rel_path = VfsPath::parse("/sys")
        .ok()
        .and_then(|prefix| vfs_path.strip_prefix(&prefix))
        .unwrap_or(vfs_path);
    let sys = platform_driver()?.shared_sys_tree()?;
    sys.backend().read(&rel_path).await.map_err(|e| match e {
        VfsError::NotFound => ClientError::not_found(format!("missing sys asset '{path}'")),
        other => ClientError::from_vfs("read sys asset", &other),
    })
}
