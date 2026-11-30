use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlOp,
    DomainGenesisSpec, FabricFacade, GrantableRole, InlinePayload, MAX_MERGEABLE_PARENTS,
    ObjectFlags, ObjectGenesisV1, RecordPayloadV1, TypeId, WireValue, WritePolicy,
};
use serde::{Deserialize, Serialize};

use super::ServiceBusState;
use super::wire::{DomainMemberWire, DomainSnapshotWire, ServiceConnectionRecord, role_pascal};
use crate::projectors::{DirOpV1, SpaceName, TYPE_CORE_DIR};
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::kernel_services::{
    DomainHex, Hex32, SpaceHex, SpaceOptParams, UserHex, WireGrantableRole, de_bool_default_true,
    de_null_default, de_opt_hex, decode_params, ok_typed,
};
use crate::runtime_services::manifest::{GrantedCapability, KernelContract};
use crate::runtime_services::model::ServiceCallResponse;
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::streaming::StreamingSessionRegistry;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    member_user_hexes: Vec<UserHex>,
    #[serde(default = "default_true", deserialize_with = "de_bool_default_true")]
    mount: bool,
    #[serde(default)]
    mount_point: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MountChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(default = "default_true", deserialize_with = "de_bool_default_true")]
    writable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnmountChildParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    #[serde(default)]
    mount_point: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex")]
    domain_hex: Option<DomainHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InviteMembersParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    #[serde(default, deserialize_with = "de_null_default")]
    role: WireGrantableRole,
    #[serde(default, deserialize_with = "de_null_default")]
    member_user_hexes: Vec<UserHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemoveChildMemberParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
    user_hex: UserHex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChildDomainParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    domain_hex: DomainHex,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainMembersListWire {
    domain_hex: DomainHex,
    members: Vec<DomainMemberWire>,
}

#[derive(Serialize)]
struct DomainsListWire<'a> {
    domains: Vec<DomainSnapshotWire<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MountedChildWire {
    domain_hex: DomainHex,
    mount_point: String,
    writable: bool,
}

#[derive(Serialize)]
struct UnmountedWire {
    unmounted: bool,
}

#[derive(Serialize)]
struct RemovedFlagWire {
    removed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlHexWire {
    control_hex: Hex32,
}

fn resolve_domains_parent(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    space_hex: Option<SpaceHex>,
) -> Result<AccessDomainId, ClientError> {
    let own_domain = conn.space.default_domain();
    let Some(target_space) = space_hex.map(SpaceHex::into_inner) else {
        return Ok(own_domain);
    };
    let target_domain = target_space.default_domain();
    if target_domain == own_domain {
        return Ok(own_domain);
    }
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("domains target space", &e))?;
    if !proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::DomainsAllRead,
    )) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "spaceHex is outside process domain scope",
        ));
    }
    Ok(target_domain)
}

pub(super) async fn handle_domains_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    service_bus: &Arc<ServiceBusState>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "listMembers" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .process(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.listMembers", &e))?;
            if !proc_ref.has_kernel_contract(KernelContract::DomainsRead) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "kernel.domains.read@1 or kernel.domains.all.read@1 is required",
                ));
            }
            let info = fabric
                .domain_info(parent_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.listMembers", &e))?
                .ok_or_else(|| ClientError::not_found("unknown space domain"))?;
            if info.local_role.is_none() || info.parent_access_blocked {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "local user is not an active member of this space",
                ));
            }
            let members = info
                .members
                .into_iter()
                .map(|(user, role)| DomainMemberWire {
                    user_hex: UserHex(user),
                    role: role_pascal(role),
                })
                .collect();
            ok_typed(&DomainMembersListWire {
                domain_hex: DomainHex(parent_domain),
                members,
            })
        }
        "listChildren" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.listChildren", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let children = fabric
                .list_children(parent_domain, Some(owner_tag))
                .await
                .map_err(|e| ClientError::from_fabric("domains.listChildren", &e))?;
            let domains = children
                .iter()
                .map(|c| DomainSnapshotWire::from_snapshot(c, None))
                .collect();
            ok_typed(&DomainsListWire { domains })
        }
        "createChild" => {
            let p: CreateChildParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.createChild", &e))?;
            // Fail-fast BEFORE creating the domain or sending invitations when mounting is requested!
            if p.mount {
                let _ = pm
                    .ensure_domains_read(conn.pid)
                    .map_err(|e| ClientError::from_vfs("domains.createChild mount precheck", &e))?;
            }
            let owner_tag = proc_ref.package_ref.domain_local_key();

            let local_user = fabric
                .local_user()
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild local_user", &e))?;
            let parsed_space_name = match p.label.as_deref() {
                Some(raw) if !raw.trim().is_empty() => Some(
                    SpaceName::parse(raw)
                        .map_err(|_| ClientError::invalid_input("invalid child domain label"))?,
                ),
                _ => None,
            };
            let mut initial_members = BTreeMap::new();
            let mut invitees = Vec::new();
            let mut seen = BTreeSet::new();
            seen.insert(local_user);
            for user_hex in p.member_user_hexes {
                let u = user_hex.into_inner();
                if seen.insert(u) {
                    initial_members.insert(u, GrantableRole::Editor);
                    invitees.push(u);
                }
            }
            let mut child_bytes = [0u8; 32];
            fabric.fill_random(&mut child_bytes);
            let child_domain = AccessDomainId::from_bytes(child_bytes);
            fabric
                .create_domain(DomainGenesisSpec {
                    domain: child_domain,
                    parent_domain: Some(parent_domain),
                    initial_members,
                })
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild create_domain", &e))?;

            let mut nonce = [0u8; 32];
            fabric.fill_random(&mut nonce);
            let dir_type = TypeId::new(TYPE_CORE_DIR)
                .map_err(|e| ClientError::internal(format!("core.dir type: {e}")))?;
            let init_op = DirOpV1::InitializeSpace {
                space_name: parsed_space_name,
            };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(init_op.to_canonical_bytes())
                    .map_err(|e| ClientError::internal(format!("core.dir payload: {e:?}")))?,
            );
            let spec = ObjectGenesisV1 {
                type_id: dir_type,
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::DomainEditors,
                },
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| ClientError::internal(format!("core.dir dag policy: {e:?}")))?,
                flags: ObjectFlags::NONE,
                creator_user: local_user,
                creation_nonce: nonce,
                initial_content_root: Some(payload.content_root()),
            };
            let (root_dir, _) = fabric
                .create_object(
                    child_domain,
                    spec,
                    Some(payload),
                    BoundedCanonicalSet::empty(),
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild root_dir", &e))?;
            fabric
                .apply_domain_control(
                    child_domain,
                    DomainControlOp::SetDomainRoot {
                        root_object: root_dir,
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild set_root", &e))?;
            fabric
                .apply_domain_control(
                    child_domain,
                    DomainControlOp::SetDomainMeta {
                        label: p.label,
                        app_tag: Some(owner_tag),
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild set_meta", &e))?;
            if !invitees.is_empty() {
                fabric
                    .invite_child_members(parent_domain, child_domain, invitees)
                    .await
                    .map_err(|e| {
                        ClientError::from_fabric("domains.createChild invite_child_members", &e)
                    })?;
            }
            let mounted_path = if p.mount {
                let (mp, _) = pm
                    .mount_child_domain(conn.pid, child_domain, p.mount_point.as_deref(), true)
                    .await
                    .map_err(|e| ClientError::from_vfs("domains.createChild mount", &e))?;
                Some(mp)
            } else {
                None
            };
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.createChild info", &e))?
                .ok_or_else(|| ClientError::internal("created child domain missing"))?;
            ok_typed(&DomainSnapshotWire::from_snapshot(
                &info,
                mounted_path.as_deref(),
            ))
        }
        "mountChild" => {
            let p: MountChildParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.mountChild info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let (mp, eff_writable) = pm
                .mount_child_domain(conn.pid, child_domain, p.mount_point.as_deref(), p.writable)
                .await
                .map_err(|e| ClientError::from_vfs("domains.mountChild", &e))?;
            ok_typed(&MountedChildWire {
                domain_hex: p.domain_hex,
                mount_point: mp,
                writable: eff_writable,
            })
        }
        "unmountChild" => {
            let p: UnmountChildParams = decode_params(params_json)?;
            let _ = resolve_domains_parent(pm, conn, p.space_hex)?;
            pm.ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.unmountChild", &e))?;
            let mp = match p.mount_point {
                Some(mp) => mp,
                None => {
                    let d = p.domain_hex.ok_or_else(|| {
                        ClientError::invalid_input("mountPoint or domainHex is required")
                    })?;
                    format!("/domains/{d}")
                }
            };
            let unmounted_domain = pm
                .unmount_child_domain(conn.pid, &mp)
                .map_err(|e| ClientError::from_vfs("domains.unmountChild", &e))?;
            if let Some(domain) = unmounted_domain {
                service_bus.prune_unmounted_domain_for_pid(conn.pid, domain, pm);
                if let Ok(proc_ref) = pm.process(conn.pid) {
                    let epoch = proc_ref.namespace.mount_revocation_epoch();
                    streaming
                        .abort_stale_vfs_writes_for_pid(fabric, conn.pid, epoch)
                        .await;
                }
            }
            ok_typed(&UnmountedWire {
                unmounted: unmounted_domain.is_some(),
            })
        }
        "inviteMembers" => {
            let p: InviteMembersParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.inviteMembers", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.inviteMembers info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let role: GrantableRole = p.role.into();
            let mut users = Vec::with_capacity(p.member_user_hexes.len());
            for user_hex in p.member_user_hexes {
                let u = user_hex.into_inner();
                fabric
                    .apply_domain_control(
                        child_domain,
                        DomainControlOp::SetMemberRole { user: u, role },
                    )
                    .await
                    .map_err(|e| ClientError::from_fabric("domains.inviteMembers add", &e))?;
                users.push(u);
            }
            if !users.is_empty() {
                fabric
                    .invite_child_members(parent_domain, child_domain, users)
                    .await
                    .map_err(|e| ClientError::from_fabric("domains.inviteMembers deliver", &e))?;
            }
            let updated = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.inviteMembers reload", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            ok_typed(&DomainSnapshotWire::from_snapshot(&updated, None))
        }
        "removeMember" => {
            let p: RemoveChildMemberParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.removeMember", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
            let user = p.user_hex.into_inner();
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.removeMember info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            fabric
                .apply_domain_control(child_domain, DomainControlOp::RemoveMember { user })
                .await
                .map_err(|e| ClientError::from_fabric("domains.removeMember", &e))?;
            ok_typed(&RemovedFlagWire { removed: true })
        }
        "advanceParentAnchor" => {
            let p: ChildDomainParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_manage_app_children(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.advanceParentAnchor", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            let child_domain = p.domain_hex.into_inner();
            let info = fabric
                .domain_info(child_domain)
                .await
                .map_err(|e| ClientError::from_fabric("domains.advanceParentAnchor info", &e))?
                .ok_or_else(|| ClientError::not_found("unknown child domain"))?;
            if info.parent_domain != Some(parent_domain)
                || info.app_tag.as_deref() != Some(owner_tag.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "child domain does not belong to this package in this space",
                ));
            }
            let cid = fabric
                .apply_domain_control(child_domain, DomainControlOp::AdvanceParentAnchor)
                .await
                .map_err(|e| ClientError::from_fabric("domains.advanceParentAnchor", &e))?;
            ok_typed(&ControlHexWire {
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        "syncDomains" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let parent_domain = resolve_domains_parent(pm, conn, p.space_hex)?;
            let proc_ref = pm
                .ensure_domains_read(conn.pid)
                .map_err(|e| ClientError::from_vfs("domains.syncDomains", &e))?;
            let owner_tag = proc_ref.package_ref.domain_local_key();
            fabric
                .trigger_sync()
                .await
                .map_err(|e| ClientError::from_fabric("domains.syncDomains", &e))?;
            let children = fabric
                .list_children(parent_domain, Some(owner_tag))
                .await
                .map_err(|e| ClientError::from_fabric("domains.syncDomains list", &e))?;
            let domains = children
                .iter()
                .map(|c| DomainSnapshotWire::from_snapshot(c, None))
                .collect();
            ok_typed(&DomainsListWire { domains })
        }
        other => Err(ClientError::not_found(format!(
            "unknown sys.domains@1 method '{other}'"
        ))),
    }
}
