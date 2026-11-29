//! Closed `kernel.*` service endpoints hosted on the unified `/srv` bus.
//!
//! All high-risk kernel write operations require a kernel-issued single-use
//! `PendingHostApproval` token bound to `(pid, subject, contract, operation, params_digest)`,
//! supplied exclusively via the out-of-band `host_approval_id` parameter so untrusted
//! JSON callers can never observe or forge native host confirmation.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use peer_fabric::{
    DomainControlOp, FabricFacade, GrantAudience, GrantableRole, InvitationId, JoinGrantLifecycle,
    JoinGrantState, SpaceId, UserId,
};
use serde_json::{Map, Value};

use super::accounts::now_epoch_ms;
use super::bindings::{BindingMatchKind, BindingScope};
use super::error::{ClientError, ClientErrorCode};
use super::host::get_node_service_bus;
#[cfg(not(target_arch = "wasm32"))]
use super::host::get_node_shell_state;
use super::host_assets;
use super::manifest::{
    ApprovedMount, DomainKind, KernelContract, LaunchType, UnitActivation, UnitKind,
};
use super::media::{self, SafeImageBounds};
use super::model::{
    BinaryAttachment, HostAssetInfo, HostAssetMediaKind, PendingHostApprovalPrompt,
    ServiceCallResponse,
};
use super::package::{
    PackageAvailabilityScope, PackageInstallStatus, PackageSummary, UpdateIfNotExpandedOutcome,
};
use super::process::{AppProcess, ProcessManager};
use super::service_bus::ServiceConnectionRecord;
use super::streaming::StreamingSessionRegistry;
use crate::vfs::SpaceVfsBackend;

fn ok_json(value: Value) -> ServiceCallResponse {
    ServiceCallResponse {
        result_json: value.to_string(),
        binary: None,
        pending_approval: None,
    }
}

fn ok_json_with_binary(value: Value, key: &str, payload: Vec<u8>) -> ServiceCallResponse {
    ServiceCallResponse {
        result_json: value.to_string(),
        binary: Some(BinaryAttachment {
            key: key.to_owned(),
            payload,
        }),
        pending_approval: None,
    }
}

fn ok_pending_approval(
    approval_id: String,
    contract: &str,
    operation: &str,
    details: Value,
) -> ServiceCallResponse {
    ServiceCallResponse {
        result_json: "null".to_owned(),
        binary: None,
        pending_approval: Some(PendingHostApprovalPrompt {
            approval_id,
            contract: contract.to_owned(),
            operation: operation.to_owned(),
            details_json: details.to_string(),
        }),
    }
}

fn req_str(params: &Map<String, Value>, key: &str) -> Result<String, ClientError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ClientError::invalid_input(format!("{key} must be a non-empty string")))
}

fn opt_str(params: &Map<String, Value>, key: &str) -> Result<Option<String>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(ClientError::invalid_input(format!(
            "{key} must be a string"
        ))),
    }
}

fn opt_u64(params: &Map<String, Value>, key: &str) -> Result<Option<u64>, ClientError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            ClientError::invalid_input(format!("{key} must be an unsigned integer"))
        }),
    }
}

fn opt_u32(params: &Map<String, Value>, key: &str) -> Result<Option<u32>, ClientError> {
    match opt_u64(params, key)? {
        None => Ok(None),
        Some(n) => u32::try_from(n)
            .map(Some)
            .map_err(|_| ClientError::invalid_input(format!("{key} exceeds u32 range"))),
    }
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}

fn compute_params_digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel.pending_host_approval.v1\0");
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn parse_grantable_role(raw: &str) -> Result<GrantableRole, ClientError> {
    match raw.trim() {
        "Manager" | "manager" => Ok(GrantableRole::Manager),
        "Editor" | "editor" => Ok(GrantableRole::Editor),
        "Viewer" | "viewer" => Ok(GrantableRole::Viewer),
        other => Err(ClientError::invalid_input(format!(
            "invalid grantable role '{other}'"
        ))),
    }
}

fn grantable_role_str(role: GrantableRole) -> &'static str {
    match role {
        GrantableRole::Manager => "Manager",
        GrantableRole::Editor => "Editor",
        GrantableRole::Viewer => "Viewer",
    }
}

fn grant_lifecycle_str(g: &JoinGrantState, now_secs: u64) -> &'static str {
    match g.lifecycle() {
        JoinGrantLifecycle::Revoked => "revoked",
        JoinGrantLifecycle::Exhausted => "exhausted",
        JoinGrantLifecycle::Active => {
            if g.spec()
                .expires_at_unix_secs
                .is_some_and(|exp| now_secs > exp)
            {
                "expired"
            } else {
                "active"
            }
        }
    }
}

fn package_summary_to_json(pkg: &PackageSummary) -> Value {
    let mount_reasons: Map<String, Value> = pkg
        .requested_mounts
        .iter()
        .filter_map(|m| {
            m.reason
                .as_ref()
                .map(|r| (m.mount_point.clone(), serde_json::json!(r)))
        })
        .collect();
    let cap_reasons: Map<String, Value> = pkg
        .capability_reasons
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::json!(v)))
        .collect();
    serde_json::json!({
        "appId": pkg.app_id,
        "sourceSpaceHex": pkg.source_space_hex,
        "name": pkg.name,
        "version": pkg.version,
        "entry": pkg.entry,
        "description": pkg.description,
        "iconDataUrl": pkg.icon_data_url,
        "scope": match pkg.scope {
            DomainKind::Space => "space",
            DomainKind::Home => "home",
        },
        "uiKit": pkg.ui_kit,
        "launchType": match pkg.launch_type {
            LaunchType::Singleton => "singleton",
            LaunchType::Specified => "specified",
            LaunchType::Multiton => "multiton",
        },
        "availability": match pkg.availability {
            PackageAvailabilityScope::Global => "Global",
            PackageAvailabilityScope::SpaceScoped => "SpaceScoped",
        },
        "sourcePath": pkg.source_path,
        "installStatus": match pkg.install_status {
            PackageInstallStatus::NotInstalled => "NotInstalled",
            PackageInstallStatus::Installed => "Installed",
            PackageInstallStatus::UpdateAvailable => "UpdateAvailable",
        },
        "installedHashHex": pkg.installed_hash_hex,
        "sourceHashHex": pkg.source_hash_hex,
        "permissionSetHashHex": pkg.permission_set_hash_hex,
        "httpHosts": pkg.http_hosts,
        "requestedMounts": pkg.requested_mounts.iter().map(|m| serde_json::json!({
            "mountPoint": m.mount_point,
            "spaceSubpath": m.space_subpath,
            "writable": m.writable,
        })).collect::<Vec<_>>(),
        "approvedMounts": pkg.approved_mounts.iter().map(|m| serde_json::json!({
            "mountPoint": m.mount_point,
            "spaceSubpath": m.space_subpath,
            "writable": m.writable,
        })).collect::<Vec<_>>(),
        "mountReasons": mount_reasons,
        "requestedCapabilities": pkg.requested_capabilities,
        "approvedCapabilities": pkg.approved_capabilities,
        "capabilityReasons": cap_reasons,
        "fileHandlers": pkg.file_handlers.iter().map(|h| serde_json::json!({
            "id": h.id,
            "actions": h.actions,
            "mimeTypes": h.mime_types,
            "extensions": h.extensions,
        })).collect::<Vec<_>>(),
        "services": pkg.services.iter().map(|s| serde_json::json!({
            "id": s.id,
            "entry": s.entry,
            "triggers": s.triggers,
        })).collect::<Vec<_>>(),
        "provides": pkg.provides,
        "units": pkg.units.iter().map(|u| serde_json::json!({
            "id": u.id,
            "kind": match u.kind {
                UnitKind::Surface => "Surface",
                UnitKind::Service => "Service",
                UnitKind::Oneshot => "Oneshot",
            },
            "activation": match u.activation {
                UnitActivation::Manual => "Manual",
                UnitActivation::OnDemand => "OnDemand",
            },
            "launchType": match u.launch_type {
                LaunchType::Singleton => "singleton",
                LaunchType::Specified => "specified",
                LaunchType::Multiton => "multiton",
            },
            "exported": u.exported,
            "provides": u.provides,
        })).collect::<Vec<_>>(),
    })
}

fn host_asset_to_json(info: &HostAssetInfo) -> Value {
    serde_json::json!({
        "slot": info.slot,
        "revision": info.revision,
        "fileName": info.file_name,
        "mime": info.mime,
        "kind": match info.kind {
            HostAssetMediaKind::Image => "image",
            HostAssetMediaKind::Video => "video",
        },
        "sizeBytes": info.size_bytes,
    })
}

fn parse_image_bounds(raw: Option<&Value>) -> Result<SafeImageBounds, ClientError> {
    let Some(val) = raw else {
        return Ok(SafeImageBounds::AVATAR_DEFAULT);
    };
    if val.is_null() {
        return Ok(SafeImageBounds::AVATAR_DEFAULT);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| ClientError::invalid_input("bounds must be an object"))?;
    let mut b = SafeImageBounds::AVATAR_DEFAULT;
    if let Some(n) = opt_u64(obj, "maxBytes")? {
        b.max_bytes = n;
    }
    if let Some(n) = opt_u32(obj, "maxWidth")? {
        b.max_width = n;
    }
    if let Some(n) = opt_u32(obj, "maxHeight")? {
        b.max_height = n;
    }
    if let Some(n) = opt_u64(obj, "maxTotalPixels")?.or(opt_u64(obj, "maxPixels")?) {
        b.max_total_pixels = n;
    }
    if let Some(n) = opt_u32(obj, "maxFrames")? {
        b.max_frames = n;
    }
    Ok(b.clamped())
}

fn parse_binding_scope(raw: &str) -> Result<BindingScope, ClientError> {
    match raw.trim() {
        "Global" | "global" => Ok(BindingScope::Global),
        "Space" | "space" => Ok(BindingScope::Space),
        other => Err(ClientError::invalid_input(format!(
            "invalid binding scope '{other}'"
        ))),
    }
}

fn parse_binding_match_kind(raw: &str) -> Result<BindingMatchKind, ClientError> {
    match raw.trim() {
        "Contract" | "contract" => Ok(BindingMatchKind::Contract),
        "Extension" | "extension" => Ok(BindingMatchKind::Extension),
        "MimeExact" | "mimeExact" => Ok(BindingMatchKind::MimeExact),
        "MimeFamily" | "mimeFamily" => Ok(BindingMatchKind::MimeFamily),
        other => Err(ClientError::invalid_input(format!(
            "invalid binding matchKind '{other}'"
        ))),
    }
}

fn parse_approved_mounts(raw: Option<&Value>) -> Result<Vec<ApprovedMount>, ClientError> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| ClientError::invalid_input("approvedMounts must be an array"))?;
    let mut out = Vec::new();
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| ClientError::invalid_input("approvedMounts item must be an object"))?;
        let mount_point = req_str(obj, "mountPoint")?;
        let space_subpath = opt_str(obj, "spaceSubpath")?.unwrap_or_else(|| "/".to_owned());
        let writable = obj
            .get("writable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        out.push(ApprovedMount {
            mount_point,
            space_subpath,
            writable,
        });
    }
    Ok(out)
}

fn parse_string_array(raw: Option<&Value>, label: &str) -> Result<Vec<String>, ClientError> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| ClientError::invalid_input(format!("{label} must be an array")))?;
    let mut out = Vec::new();
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ClientError::invalid_input(format!("{label} entries must be strings"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

async fn cleanup_killed_pids(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    streaming: &Arc<StreamingSessionRegistry>,
    killed_pids: &[u64],
) {
    if killed_pids.is_empty() {
        return;
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(shell_state) = get_node_shell_state(node_id) {
        shell_state.remove_pids(killed_pids).await;
    }
    if let Ok(service_bus) = get_node_service_bus(node_id) {
        if let Ok((_, pm)) = super::host::get_node_vfs(node_id) {
            service_bus.remove_pids_with_pm(killed_pids, &pm);
        } else {
            service_bus.remove_pids(killed_pids);
        }
    }
    streaming.abort_for_pids(fabric, killed_pids).await;
}

/// Handles calls to `kernel.domains.governance@1` with kernel-enforced `PendingHostApproval`.
pub(crate) async fn handle_domains_governance_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
    host_approval_id: Option<&str>,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("governance process", &e))?;
    if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks kernel.domains.governance@1 capability",
        ));
    }
    let contract = KernelContract::DomainsGovernance.as_str();
    let space_hex = opt_str(params, "spaceHex")?;

    match method {
        "listGrants" => {
            let (_, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), true)
                .map_err(|e| ClientError::from_vfs("governance listGrants", &e))?;
            let domain = space.default_domain();
            let grants = fabric
                .list_domain_grants(domain)
                .await
                .map_err(|e| ClientError::from_fabric("governance listGrants", &e))?;
            let now_secs = now_epoch_ms() / 1000;
            let list: Vec<Value> = grants
                .into_iter()
                .map(|g| {
                    let lifecycle = grant_lifecycle_str(&g, now_secs);
                    let spec = g.spec();
                    let audience = match spec.audience {
                        GrantAudience::Targeted(u) => serde_json::json!({
                            "kind": "targeted",
                            "targetUserHex": hex::encode(u.as_bytes()),
                        }),
                        GrantAudience::Open { max_uses } => serde_json::json!({
                            "kind": "open",
                            "maxUses": max_uses.map(NonZeroU32::get),
                        }),
                    };
                    serde_json::json!({
                        "grantIdHex": hex::encode(spec.grant_id.as_bytes()),
                        "domainHex": hex::encode(domain.as_bytes()),
                        "spaceHex": hex::encode(space.as_bytes()),
                        "issuerHex": hex::encode(spec.issuer.user.as_bytes()),
                        "role": grantable_role_str(spec.role),
                        "includeHistory": spec.include_history,
                        "audience": audience,
                        "expiresAtUnixSecs": spec.expires_at_unix_secs.and_then(NonZeroU64::new).map(NonZeroU64::get),
                        "uses": g.uses(),
                        "lifecycle": lifecycle,
                    })
                })
                .collect();
            Ok(ok_json(Value::Array(list)))
        }
        "createInvitation" => {
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_vfs("governance createInvitation", &e))?;
            let digest = compute_params_digest(&[b"createInvitation", space.as_bytes()]);
            let Some(appr_id) = host_approval_id else {
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        contract,
                        "createInvitation",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    contract,
                    "createInvitation",
                    serde_json::json!({
                        "spaceHex": hex::encode(space.as_bytes()),
                    }),
                ));
            };
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    contract,
                    "createInvitation",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let role = parse_grantable_role(&req_str(params, "role")?)?;
            let aud_obj = params
                .get("audience")
                .and_then(Value::as_object)
                .ok_or_else(|| ClientError::invalid_input("audience object is required"))?;
            let aud_kind = req_str(aud_obj, "kind")?;
            let kernel_audience = match aud_kind.as_str() {
                "targeted" => {
                    let target_hex = req_str(aud_obj, "targetUserHex")?;
                    GrantAudience::Targeted(UserId::from_bytes(parse_hex_32(
                        &target_hex,
                        "targetUserHex",
                    )?))
                }
                "open" => {
                    let max_uses = match opt_u32(aud_obj, "maxUses")? {
                        None => None,
                        Some(0) => {
                            return Err(ClientError::invalid_input(
                                "maxUses must be a positive integer",
                            ));
                        }
                        Some(n) => NonZeroU32::new(n),
                    };
                    GrantAudience::Open { max_uses }
                }
                other => {
                    return Err(ClientError::invalid_input(format!(
                        "invalid audience kind '{other}'"
                    )));
                }
            };
            let expires_at_unix_secs = match opt_u64(params, "expiresAtUnixSecs")? {
                None => None,
                Some(0) => {
                    return Err(ClientError::invalid_input(
                        "expiresAtUnixSecs must be a positive integer",
                    ));
                }
                Some(n) => NonZeroU64::new(n),
            };
            let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
            let hint_space_name = backend.space_name().await.ok().flatten();
            let domain = space.default_domain();
            let (inv_id, bundle) = fabric
                .create_invitation(
                    domain,
                    Some(space),
                    role,
                    kernel_audience,
                    expires_at_unix_secs,
                    hint_space_name,
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance createInvitation", &e))?;
            Ok(ok_json(serde_json::json!({
                "invitationHex": hex::encode(inv_id.as_bytes()),
                "domainHex": hex::encode(domain.as_bytes()),
                "bundleHex": bundle.to_hex(),
            })))
        }
        "revokeGrant" => {
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_vfs("governance revokeGrant", &e))?;
            let grant_id_hex = req_str(params, "grantIdHex")?;
            let grant_id_bytes = parse_hex_32(&grant_id_hex, "grantIdHex")?;
            let digest =
                compute_params_digest(&[b"revokeGrant", space.as_bytes(), &grant_id_bytes]);
            let Some(appr_id) = host_approval_id else {
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        contract,
                        "revokeGrant",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    contract,
                    "revokeGrant",
                    serde_json::json!({
                        "spaceHex": hex::encode(space.as_bytes()),
                        "grantIdHex": hex::encode(grant_id_bytes),
                    }),
                ));
            };
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    contract,
                    "revokeGrant",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let cid = fabric
                .revoke_domain_grant(
                    space.default_domain(),
                    InvitationId::from_bytes(grant_id_bytes),
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance revokeGrant", &e))?;
            Ok(ok_json(serde_json::json!({
                "status": "revoked",
                "controlHex": hex::encode(cid.as_bytes()),
            })))
        }
        "setRole" => {
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_vfs("governance setRole", &e))?;
            let user_hex = req_str(params, "userHex")?;
            let user_bytes = parse_hex_32(&user_hex, "userHex")?;
            let role = parse_grantable_role(&req_str(params, "role")?)?;
            let role_label = grantable_role_str(role);
            let digest = compute_params_digest(&[
                b"setRole",
                space.as_bytes(),
                &user_bytes,
                role_label.as_bytes(),
            ]);
            let Some(appr_id) = host_approval_id else {
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        contract,
                        "setRole",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    contract,
                    "setRole",
                    serde_json::json!({
                        "spaceHex": hex::encode(space.as_bytes()),
                        "userHex": hex::encode(user_bytes),
                        "role": role_label,
                    }),
                ));
            };
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    contract,
                    "setRole",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::SetMemberRole {
                        user: UserId::from_bytes(user_bytes),
                        role,
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance setRole", &e))?;
            Ok(ok_json(serde_json::json!({
                "status": "updated",
                "controlHex": hex::encode(cid.as_bytes()),
            })))
        }
        "removeMember" => {
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_vfs("governance removeMember", &e))?;
            let user_hex = req_str(params, "userHex")?;
            let user_bytes = parse_hex_32(&user_hex, "userHex")?;
            let digest = compute_params_digest(&[b"removeMember", space.as_bytes(), &user_bytes]);
            let Some(appr_id) = host_approval_id else {
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        contract,
                        "removeMember",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    contract,
                    "removeMember",
                    serde_json::json!({
                        "spaceHex": hex::encode(space.as_bytes()),
                        "userHex": hex::encode(user_bytes),
                    }),
                ));
            };
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    contract,
                    "removeMember",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::RemoveMember {
                        user: UserId::from_bytes(user_bytes),
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance removeMember", &e))?;
            Ok(ok_json(serde_json::json!({
                "status": "removed",
                "controlHex": hex::encode(cid.as_bytes()),
            })))
        }
        "transferOwnership" => {
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_vfs("governance transferOwnership", &e))?;
            let new_owner_hex = req_str(params, "newOwnerHex")?;
            let new_owner_bytes = parse_hex_32(&new_owner_hex, "newOwnerHex")?;
            let digest =
                compute_params_digest(&[b"transferOwnership", space.as_bytes(), &new_owner_bytes]);
            let Some(appr_id) = host_approval_id else {
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        contract,
                        "transferOwnership",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    contract,
                    "transferOwnership",
                    serde_json::json!({
                        "spaceHex": hex::encode(space.as_bytes()),
                        "newOwnerHex": hex::encode(new_owner_bytes),
                    }),
                ));
            };
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    contract,
                    "transferOwnership",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::TransferOwnership {
                        new_owner: UserId::from_bytes(new_owner_bytes),
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance transferOwnership", &e))?;
            Ok(ok_json(serde_json::json!({
                "status": "transferred",
                "controlHex": hex::encode(cid.as_bytes()),
            })))
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.domains.governance@1 method '{other}'"
        ))),
    }
}

/// Handles calls to `kernel.pkg.read@1` and `kernel.pkg.manage@1`.
#[allow(
    clippy::too_many_arguments,
    reason = "kernel package service requires node context, registries, connection, method, params, and out-of-band host approval token"
)]
pub(crate) async fn handle_pkg_call(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
    host_approval_id: Option<&str>,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref: Arc<AppProcess> = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("pkg process", &e))?;
    let manage_contract = KernelContract::PkgManage.as_str();

    match method {
        "listInstalled" => {
            let list = pm
                .list_installed_packages_for_pid(conn.pid)
                .await
                .map_err(|e| ClientError::from_vfs("pkg listInstalled", &e))?;
            Ok(ok_json(Value::Array(
                list.iter().map(package_summary_to_json).collect(),
            )))
        }
        "inspectSource" => {
            let source_path = req_str(params, "sourcePath")?;
            let source_space_hex = opt_str(params, "sourceSpaceHex")?;
            let summary = pm
                .inspect_source_package_for_pid(conn.pid, source_space_hex.as_deref(), &source_path)
                .await
                .map_err(|e| ClientError::from_vfs("pkg inspectSource", &e))?;
            Ok(ok_json(package_summary_to_json(&summary)))
        }
        "installFromSource" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let source_path = req_str(params, "sourcePath")?;
            let source_space_hex = opt_str(params, "sourceSpaceHex")?;
            let Some(appr_id) = host_approval_id else {
                let summary = pm
                    .inspect_source_package_for_pid(
                        conn.pid,
                        source_space_hex.as_deref(),
                        &source_path,
                    )
                    .await
                    .map_err(|e| ClientError::from_vfs("pkg inspectSource", &e))?;
                let hash_pin = summary.source_hash_hex.as_deref().unwrap_or("");
                let digest = compute_params_digest(&[
                    b"installFromSource",
                    source_space_hex.as_deref().unwrap_or("").as_bytes(),
                    source_path.as_bytes(),
                    hash_pin.as_bytes(),
                ]);
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        manage_contract,
                        "installFromSource",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                return Ok(ok_pending_approval(
                    issued,
                    manage_contract,
                    "installFromSource",
                    serde_json::json!({
                        "summary": package_summary_to_json(&summary),
                    }),
                ));
            };
            let expected_hash = opt_str(params, "expectedSourceHashHex")?;
            let digest = compute_params_digest(&[
                b"installFromSource",
                source_space_hex.as_deref().unwrap_or("").as_bytes(),
                source_path.as_bytes(),
                expected_hash.as_deref().unwrap_or("").as_bytes(),
            ]);
            pm.grant_store()
                .consume_kernel_write_approval(
                    appr_id,
                    conn.pid,
                    &proc_ref.subject_key(),
                    manage_contract,
                    "installFromSource",
                    digest,
                )
                .map_err(|e| ClientError::from_vfs("verify approval", &e))?;
            let approved_mounts = parse_approved_mounts(params.get("approvedMounts"))?;
            let approved_capabilities =
                parse_string_array(params.get("approvedCapabilities"), "approvedCapabilities")?;
            let availability = match opt_str(params, "availability")?.as_deref() {
                Some("Global" | "global") => PackageAvailabilityScope::Global,
                _ => PackageAvailabilityScope::SpaceScoped,
            };
            let installed_at_ms = opt_u64(params, "installedAtMs")?.unwrap_or_else(now_epoch_ms);
            let outcome = pm
                .install_from_source_for_pid(
                    conn.pid,
                    source_space_hex.as_deref(),
                    &source_path,
                    approved_mounts,
                    approved_capabilities,
                    availability,
                    installed_at_ms,
                    expected_hash.as_deref(),
                )
                .await
                .map_err(|e| ClientError::from_vfs("pkg installFromSource", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            Ok(ok_json(serde_json::json!({
                "status": "installed",
                "summary": package_summary_to_json(&outcome.summary),
                "killedPids": outcome.killed_pids,
            })))
        }
        "updateIfNotExpanded" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let source_path = req_str(params, "sourcePath")?;
            let source_space_hex = opt_str(params, "sourceSpaceHex")?;
            let installed_at_ms = opt_u64(params, "installedAtMs")?.unwrap_or_else(now_epoch_ms);
            let outcome = pm
                .update_if_not_expanded_for_pid(
                    conn.pid,
                    source_space_hex.as_deref(),
                    &source_path,
                    installed_at_ms,
                )
                .await
                .map_err(|e| ClientError::from_vfs("pkg updateIfNotExpanded", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            let (reapproval_required, summary) = match outcome.outcome {
                UpdateIfNotExpandedOutcome::Unchanged(s)
                | UpdateIfNotExpandedOutcome::Updated(s) => (false, s),
                UpdateIfNotExpandedOutcome::ReapprovalRequired(s) => (true, s),
            };
            let summary_json = package_summary_to_json(&summary);
            let pending_approval = if reapproval_required {
                let hash_pin = summary.source_hash_hex.as_deref().unwrap_or("");
                let digest = compute_params_digest(&[
                    b"installFromSource",
                    source_space_hex.as_deref().unwrap_or("").as_bytes(),
                    source_path.as_bytes(),
                    hash_pin.as_bytes(),
                ]);
                let issued = pm
                    .grant_store()
                    .issue_kernel_write_approval(
                        conn.pid,
                        proc_ref.subject_key(),
                        manage_contract,
                        "installFromSource",
                        digest,
                    )
                    .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
                Some(PendingHostApprovalPrompt {
                    approval_id: issued,
                    contract: manage_contract.to_owned(),
                    operation: "installFromSource".to_owned(),
                    details_json: serde_json::json!({ "summary": summary_json }).to_string(),
                })
            } else {
                None
            };
            Ok(ServiceCallResponse {
                result_json: serde_json::json!({
                    "reapprovalRequired": reapproval_required,
                    "summary": summary_json,
                    "killedPids": outcome.killed_pids,
                })
                .to_string(),
                binary: None,
                pending_approval,
            })
        }
        "uninstall" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let app_id = req_str(params, "appId")?;
            let source_space_hex = opt_str(params, "sourceSpaceHex")?;
            let outcome = pm
                .uninstall_package_for_pid(conn.pid, source_space_hex.as_deref(), &app_id)
                .await
                .map_err(|e| ClientError::from_vfs("pkg uninstall", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            Ok(ok_json(serde_json::json!({
                "removed": outcome.removed,
                "killedPids": outcome.killed_pids,
            })))
        }
        "bindingsList" => {
            let list = pm
                .list_bindings_for_pid(conn.pid)
                .await
                .map_err(|e| ClientError::from_vfs("bindings list", &e))?;
            let out: Vec<Value> = list
                .into_iter()
                .map(|b| {
                    serde_json::json!({
                        "scope": match b.scope {
                            BindingScope::Global => "Global",
                            BindingScope::Space => "Space",
                        },
                        "matchKind": match b.match_kind {
                            BindingMatchKind::Contract => "Contract",
                            BindingMatchKind::Extension => "Extension",
                            BindingMatchKind::MimeExact => "MimeExact",
                            BindingMatchKind::MimeFamily => "MimeFamily",
                        },
                        "key": b.key,
                        "targetPackageId": b.target_package_id,
                        "targetSourceSpaceHex": b.target_source_space_hex,
                        "targetUnitId": b.target_unit_id,
                    })
                })
                .collect();
            Ok(ok_json(Value::Array(out)))
        }
        "bindingsSet" => {
            let scope = parse_binding_scope(&req_str(params, "scope")?)?;
            let match_kind = parse_binding_match_kind(&req_str(params, "matchKind")?)?;
            let key = req_str(params, "key")?;
            let target_package_id = req_str(params, "targetPackageId")?;
            let target_source_space_hex = opt_str(params, "targetSourceSpaceHex")?;
            let target_unit_id = opt_str(params, "targetUnitId")?;
            pm.set_binding_for_pid(
                conn.pid,
                scope,
                match_kind,
                &key,
                &target_package_id,
                target_source_space_hex,
                target_unit_id,
            )
            .await
            .map_err(|e| ClientError::from_vfs("bindings set", &e))?;
            Ok(ok_json(Value::Null))
        }
        "bindingsClear" => {
            let scope = parse_binding_scope(&req_str(params, "scope")?)?;
            let match_kind = parse_binding_match_kind(&req_str(params, "matchKind")?)?;
            let key = req_str(params, "key")?;
            pm.clear_binding_for_pid(conn.pid, scope, match_kind, &key)
                .await
                .map_err(|e| ClientError::from_vfs("bindings clear", &e))?;
            Ok(ok_json(Value::Null))
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.pkg@1 method '{other}'"
        ))),
    }
}

/// Handles calls to `kernel.media@1` (stateless raster sanitizer & VFS safe image reader).
pub(crate) async fn handle_media_call(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    let bounds = parse_image_bounds(params.get("bounds"))?;
    match method {
        "sanitizeRaster" => {
            let raw = binary_payload
                .ok_or_else(|| ClientError::invalid_input("binary bytes payload is required"))?;
            let img = media::sanitize_raster(&raw, bounds)?;
            let meta = serde_json::json!({
                "mime": img.mime.as_str(),
                "digest": img.digest.to_canonical_string(),
                "width": img.width,
                "height": img.height,
                "sizeBytes": img.size_bytes,
                "frames": img.frames,
                "animated": img.animated,
                "creatorUserHex": img.creator_user_hex,
            });
            Ok(ok_json_with_binary(meta, "bytes", img.bytes))
        }
        "readSafeImage" => {
            let path = req_str(params, "path")?;
            let img = media::read_safe_image(pm, conn.pid, &path, bounds).await?;
            let meta = serde_json::json!({
                "mime": img.mime.as_str(),
                "digest": img.digest.to_canonical_string(),
                "width": img.width,
                "height": img.height,
                "sizeBytes": img.size_bytes,
                "frames": img.frames,
                "animated": img.animated,
                "creatorUserHex": img.creator_user_hex,
            });
            Ok(ok_json_with_binary(meta, "bytes", img.bytes))
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.media@1 method '{other}'"
        ))),
    }
}

/// Handles calls to `kernel.host.assets.read@1` and `kernel.host.assets.write@1`.
pub(crate) async fn handle_host_assets_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "getMeta" => {
            let slot = req_str(params, "slot")?;
            let meta = host_assets::get_host_asset_meta(fabric, pm, conn.pid, &slot).await?;
            Ok(ok_json(serde_json::json!({
                "asset": meta.as_ref().map(host_asset_to_json),
            })))
        }
        "readRange" => {
            let slot = req_str(params, "slot")?;
            let offset = opt_u64(params, "offset")?.unwrap_or(0);
            let len = opt_u64(params, "len")?.unwrap_or(1024 * 1024);
            let chunk =
                host_assets::read_host_asset_range(fabric, pm, conn.pid, &slot, offset, len)
                    .await?;
            Ok(ok_json_with_binary(
                serde_json::json!({
                    "totalSize": chunk.total_size,
                    "eof": chunk.eof,
                }),
                "data",
                chunk.data,
            ))
        }
        "setBytes" => {
            let slot = req_str(params, "slot")?;
            let file_name = req_str(params, "fileName")?;
            let bytes = binary_payload
                .ok_or_else(|| ClientError::invalid_input("binary bytes payload is required"))?;
            let saved =
                host_assets::set_host_asset_bytes(fabric, pm, conn.pid, &slot, &file_name, &bytes)
                    .await?;
            Ok(ok_json(serde_json::json!({
                "asset": host_asset_to_json(&saved),
            })))
        }
        "commitFromVfs" => {
            let slot = req_str(params, "slot")?;
            let path = req_str(params, "path")?;
            let saved =
                host_assets::commit_host_asset_from_vfs_path(fabric, pm, conn.pid, &slot, &path)
                    .await?;
            Ok(ok_json(serde_json::json!({
                "asset": host_asset_to_json(&saved),
            })))
        }
        "clear" => {
            let slot = req_str(params, "slot")?;
            host_assets::clear_host_asset(fabric, pm, conn.pid, &slot).await?;
            Ok(ok_json(Value::Null))
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.host.assets@1 method '{other}'"
        ))),
    }
}

/// Handles calls to `kernel.portal.security.{space,account}@1`.
pub(crate) async fn handle_portal_security_call(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    contract: KernelContract,
    method: &str,
    params: &Map<String, Value>,
) -> Result<ServiceCallResponse, ClientError> {
    if method != "check" {
        return Err(ClientError::not_found(format!(
            "unknown {} method '{method}'",
            contract.as_str()
        )));
    }
    let action = req_str(params, "action")?;
    let proc_ref = pm
        .ensure_security_action(conn.pid, contract)
        .map_err(|e| ClientError::from_vfs("security action", &e))?;
    let digest = compute_params_digest(&[
        b"securityAction",
        contract.as_str().as_bytes(),
        action.as_bytes(),
    ]);
    let approval_id = pm
        .grant_store()
        .issue_kernel_write_approval(
            conn.pid,
            proc_ref.subject_key(),
            contract.as_str(),
            "check",
            digest,
        )
        .map_err(|e| ClientError::from_vfs("issue approval", &e))?;
    Ok(ServiceCallResponse {
        result_json: serde_json::json!({ "authorized": true }).to_string(),
        binary: None,
        pending_approval: Some(PendingHostApprovalPrompt {
            approval_id,
            contract: contract.as_str().to_owned(),
            operation: "check".to_owned(),
            details_json: serde_json::json!({ "action": action }).to_string(),
        }),
    })
}

/// Handles calls to `kernel.spaces.read@1`.
pub(crate) async fn handle_spaces_read_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
) -> Result<ServiceCallResponse, ClientError> {
    if method != "list" {
        return Err(ClientError::not_found(format!(
            "unknown kernel.spaces.read@1 method '{method}'"
        )));
    }
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("spaces.read process", &e))?;
    if !proc_ref.has_kernel_contract(KernelContract::SpacesRead) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks kernel.spaces.read@1 capability",
        ));
    }
    let local_user = fabric
        .local_user()
        .await
        .map_err(|e| ClientError::from_fabric("spaces.read user", &e))?;
    let personal = SpaceId::personal(local_user);
    let domains = fabric
        .list_domains()
        .await
        .map_err(|e| ClientError::from_fabric("spaces.read list", &e))?;
    let mut out = Vec::new();
    for domain in domains {
        let Ok(Some(info)) = fabric.domain_info(domain).await else {
            continue;
        };
        if info.parent_domain.is_some() {
            continue;
        }
        let space = SpaceId::from_bytes(*domain.as_bytes());
        let name = if space == personal {
            "Personal".to_owned()
        } else {
            SpaceVfsBackend::for_space(Arc::clone(fabric), space)
                .space_name()
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| hex::encode(&space.as_bytes()[..4]))
        };
        out.push(serde_json::json!({
            "spaceHex": hex::encode(space.as_bytes()),
            "domainHex": hex::encode(domain.as_bytes()),
            "name": name,
            "isPersonal": space == personal,
            "cryptoReady": info.crypto_ready,
            "memberCount": info.members.len(),
        }));
    }
    Ok(ok_json(Value::Array(out)))
}

/// Handles calls to `kernel.wm@1`.
pub(crate) async fn handle_wm_call(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params: &Map<String, Value>,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_vfs("wm process", &e))?;
    if !proc_ref.has_kernel_contract(KernelContract::Wm) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks kernel.wm@1 capability",
        ));
    }
    match method {
        "procKill" => {
            let target_pid = opt_u64(params, "targetPid")?
                .ok_or_else(|| ClientError::invalid_input("targetPid is required"))?;
            let killed = pm
                .kill_process(target_pid)
                .map_err(|e| ClientError::from_vfs("wm procKill", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &killed).await;
            Ok(ok_json(serde_json::json!({ "killedPids": killed })))
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.wm@1 method '{other}'"
        ))),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use space_vfs::{MemoryBackend, VfsBackend, VfsPath};

    use super::*;
    use crate::SpaceOs;
    use crate::runtime_services::instances::LaunchOrigin;
    use crate::runtime_services::manifest::{CAP_SRV_CONNECT, CONTRACT_SURFACE_WM, KernelContract};
    use crate::runtime_services::process::TargetKind;
    use crate::runtime_services::service_bus::{ServiceEndpoint, ServiceKind};
    use crate::runtime_services::sys_tree::SysTree;

    const TEST_ICON_WEBP: &[u8] = &[
        82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0,
        7, 208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
    ];

    async fn boot_kernel_services_harness() -> (
        UserIdentity,
        SpaceId,
        Arc<dyn FabricFacade>,
        Arc<ProcessManager>,
        u64,
        u64,
    ) {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(42, 1_760_000_000_000));
        let user = UserIdentity::from_seed([42; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [142; 32]);
        let ep = EndpointId::from_bytes([42; 32]);
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(ep),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([242; 32])),
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        local
            .apply_user_control(UserControlRecordV1::sign(
                &user,
                0,
                UserControlOp::AuthorizeDevice {
                    device: device.device_id(),
                    hpke_pubkey: device.hpke_public_key(),
                },
            ))
            .await
            .expect("auth own device");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let _tasks = fabric.spawn_handlers();
        let facade: Arc<dyn FabricFacade> = Arc::clone(&fabric) as Arc<dyn FabricFacade>;

        let personal = SpaceId::personal(user.user_id());
        let os = SpaceOs::new(Arc::clone(&facade));
        let _personal_h = os
            .create_space(
                personal.default_domain(),
                "Personal",
                "/personal",
                BTreeMap::new(),
                [1; 32],
            )
            .await
            .expect("create personal");
        let space = SpaceId::from_bytes([0x77; 32]);
        let _space_h = os
            .create_space(
                space.default_domain(),
                "Team Space",
                "/space",
                BTreeMap::new(),
                [2; 32],
            )
            .await
            .expect("create space");

        let sys_mem = Arc::new(MemoryBackend::new());
        sys_mem
            .mkdir(&VfsPath::parse("/apps").expect("p"))
            .await
            .expect("mkdir");
        for (app_id, scope, provides, caps) in [
            (
                "org.example.wm",
                "home",
                vec![CONTRACT_SURFACE_WM],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": [KernelContract::Wm.as_str()] },
                    "reason": { "en": "WM" }
                })],
            ),
            (
                "org.example.gov",
                "space",
                vec![],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": [
                        KernelContract::DomainsGovernance.as_str(),
                        KernelContract::HostAssetsRead.as_str(),
                        KernelContract::HostAssetsWrite.as_str(),
                    ] },
                    "reason": { "en": "Govern" }
                })],
            ),
            (
                "org.example.wildcard",
                "space",
                vec![],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": ["*"] },
                    "reason": { "en": "Userland wildcard only" }
                })],
            ),
        ] {
            sys_mem
                .mkdir(&VfsPath::parse(&format!("/apps/{app_id}")).expect("p"))
                .await
                .expect("mkdir");
            sys_mem
                .mkdir(&VfsPath::parse(&format!("/apps/{app_id}/assets")).expect("p"))
                .await
                .expect("mkdir");
            sys_mem
                .write(
                    &VfsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("p"),
                    TEST_ICON_WEBP,
                )
                .await
                .expect("icon");
            sys_mem
                .write(
                    &VfsPath::parse(&format!("/apps/{app_id}/index.html")).expect("p"),
                    b"<!doctype html><html></html>",
                )
                .await
                .expect("index");
            sys_mem
                .write(
                    &VfsPath::parse(&format!("/apps/{app_id}/package.json")).expect("p"),
                    serde_json::json!({
                        "name": app_id,
                        "version": "1.0.0",
                        "spaceApp": {
                            "schemaVersion": 1,
                            "scope": scope,
                            "displayName": { "en": app_id },
                            "icon": "assets/icon.webp",
                            "entry": "index.html",
                            "provides": provides,
                            "capabilities": caps,
                        }
                    })
                    .to_string()
                    .as_bytes(),
                )
                .await
                .expect("manifest");
        }

        let pm = Arc::new(ProcessManager::with_sys_tree(
            Arc::clone(&facade),
            Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
        ));
        let wm = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn wm");
        let (gov_launched, _) = pm
            .spawn_instance_in_domain(
                wm.pid,
                Some(space),
                None,
                "org.example.gov",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn gov");
        let (wild_launched, _) = pm
            .spawn_instance_in_domain(
                wm.pid,
                Some(space),
                None,
                "org.example.wildcard",
                LaunchOrigin::Launcher,
                None,
                None,
                None,
            )
            .await
            .expect("spawn wild");
        (
            user,
            space,
            facade,
            pm,
            gov_launched.expect("gov").pid,
            wild_launched.expect("wild").pid,
        )
    }

    #[tokio::test]
    async fn kernel_governance_enforces_pending_host_approval_and_blocks_wildcard_or_replay() {
        let (_user, space, fabric, pm, gov_pid, wild_pid) = boot_kernel_services_harness().await;

        // 1. Wildcard `srv:connect(["*"])` MUST NEVER satisfy any closed `kernel.*` contract!
        let wild_proc = pm.process(wild_pid).expect("wild");
        assert!(
            !wild_proc.has_kernel_contract(KernelContract::DomainsGovernance),
            "wildcard must never grant kernel.domains.governance@1"
        );
        assert!(
            !wild_proc.has_kernel_contract(KernelContract::PkgManage),
            "wildcard must never grant kernel.pkg.manage@1"
        );
        let wild_conn = ServiceConnectionRecord {
            connection_id: "srv-wild".to_owned(),
            pid: wild_pid,
            space,
            app_id: "org.example.wildcard".to_owned(),
            endpoint: ServiceEndpoint::Kernel(ServiceKind::DomainsGovernance),
        };
        let denied = handle_domains_governance_call(
            &fabric,
            &pm,
            &wild_conn,
            "createInvitation",
            &Map::new(),
            None,
        )
        .await
        .expect_err("wildcard caller must be rejected before issuing any approval");
        assert_eq!(denied.code, ClientErrorCode::PermissionDenied);

        // 2. Authorized caller calling `createInvitation` WITHOUT out-of-band `host_approval_id`
        //    gets an out-of-band `PendingHostApprovalPrompt` (never leaked in `result_json`) and
        //    ZERO invitation is created yet.
        let gov_conn = ServiceConnectionRecord {
            connection_id: "srv-gov".to_owned(),
            pid: gov_pid,
            space,
            app_id: "org.example.gov".to_owned(),
            endpoint: ServiceEndpoint::Kernel(ServiceKind::DomainsGovernance),
        };
        let prep_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &Map::new(),
            None,
        )
        .await
        .expect("prepare createInvitation");
        assert_eq!(
            prep_resp.result_json, "null",
            "approval token must never leak in result_json"
        );
        let appr_id = prep_resp
            .pending_approval
            .expect("pending_approval")
            .approval_id;
        let grants_before = fabric
            .list_domain_grants(space.default_domain())
            .await
            .expect("list grants");
        assert!(
            grants_before.is_empty(),
            "prepare must NOT create any grant"
        );

        // 2b. Attempting to smuggle `approvalId` inside untrusted JSON `params` while
        //     `host_approval_id` is `None` MUST NEVER commit!
        let mut smuggled_params = Map::new();
        smuggled_params.insert("approvalId".to_owned(), Value::String(appr_id.clone()));
        smuggled_params.insert("role".to_owned(), Value::String("Editor".to_owned()));
        smuggled_params.insert(
            "audience".to_owned(),
            serde_json::json!({ "kind": "open", "maxUses": 1 }),
        );
        let smuggled_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &smuggled_params,
            None,
        )
        .await
        .expect("smuggled json approvalId must stay in pending state");
        assert!(smuggled_resp.pending_approval.is_some());
        assert!(
            fabric
                .list_domain_grants(space.default_domain())
                .await
                .expect("list grants")
                .is_empty(),
            "smuggled json approvalId must never commit any grant"
        );

        // 3. Forged out-of-band `host_approval_id` is rejected.
        let mut commit_params = Map::new();
        commit_params.insert("role".to_owned(), Value::String("Editor".to_owned()));
        commit_params.insert(
            "audience".to_owned(),
            serde_json::json!({ "kind": "open", "maxUses": 1 }),
        );
        let forged_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_params,
            Some("appr_forged"),
        )
        .await
        .expect_err("forged approvalId must fail closed");
        assert_eq!(forged_err.code, ClientErrorCode::PermissionDenied);

        // 4. Valid out-of-band `host_approval_id` commits the invitation once and returns bundleHex.
        let created_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_params,
            Some(&appr_id),
        )
        .await
        .expect("commit createInvitation");
        assert!(created_resp.pending_approval.is_none());
        let created_json: Value = serde_json::from_str(&created_resp.result_json).expect("json");
        let inv_hex = created_json["invitationHex"]
            .as_str()
            .expect("invitationHex")
            .to_owned();
        assert!(
            !created_json["bundleHex"]
                .as_str()
                .expect("bundle")
                .is_empty()
        );

        // 5. Replaying the same consumed `host_approval_id` MUST fail closed!
        let replay_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_params,
            Some(&appr_id),
        )
        .await
        .expect_err("replayed approvalId must fail closed");
        assert_eq!(replay_err.code, ClientErrorCode::PermissionDenied);

        // 6. Parameter tampering on `revokeGrant` (`params_digest` mismatch) MUST fail closed!
        let mut rev_prep = Map::new();
        rev_prep.insert("grantIdHex".to_owned(), Value::String(inv_hex.clone()));
        let rev_prep_resp =
            handle_domains_governance_call(&fabric, &pm, &gov_conn, "revokeGrant", &rev_prep, None)
                .await
                .expect("prepare revokeGrant");
        let rev_appr = rev_prep_resp
            .pending_approval
            .expect("rev approval")
            .approval_id;

        let mut tampered_rev = Map::new();
        tampered_rev.insert("grantIdHex".to_owned(), Value::String("aa".repeat(32)));
        let tamper_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "revokeGrant",
            &tampered_rev,
            Some(&rev_appr),
        )
        .await
        .expect_err("tampered grantIdHex must fail closed");
        assert_eq!(tamper_err.code, ClientErrorCode::PermissionDenied);

        // 7. `kernel.media@1` sanitizes valid raster and rejects SVG!
        let media_conn = ServiceConnectionRecord {
            connection_id: "srv-media".to_owned(),
            pid: wild_pid,
            space,
            app_id: "org.example.wildcard".to_owned(),
            endpoint: ServiceEndpoint::Kernel(ServiceKind::Media),
        };
        let sanitized = handle_media_call(
            &pm,
            &media_conn,
            "sanitizeRaster",
            &Map::new(),
            Some(TEST_ICON_WEBP.to_vec()),
        )
        .await
        .expect("sanitize valid webp");
        assert!(sanitized.binary.is_some());
        let svg_err = handle_media_call(
            &pm,
            &media_conn,
            "sanitizeRaster",
            &Map::new(),
            Some(b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec()),
        )
        .await
        .expect_err("media.sanitizeRaster must reject svg");
        assert_eq!(svg_err.code, ClientErrorCode::InvalidInput);

        // 8. `kernel.host.assets.*@1` roundtrip (`setBytes` -> `getMeta` -> `readRange` -> `clear`).
        let asset_conn = ServiceConnectionRecord {
            connection_id: "srv-asset".to_owned(),
            pid: gov_pid,
            space,
            app_id: "org.example.gov".to_owned(),
            endpoint: ServiceEndpoint::Kernel(ServiceKind::HostAssets),
        };
        let mut set_p = Map::new();
        set_p.insert(
            "slot".to_owned(),
            Value::String("workbench.backdrop".to_owned()),
        );
        set_p.insert("fileName".to_owned(), Value::String("bg.webp".to_owned()));
        let set_resp = handle_host_assets_call(
            &fabric,
            &pm,
            &asset_conn,
            "setBytes",
            &set_p,
            Some(TEST_ICON_WEBP.to_vec()),
        )
        .await
        .expect("setBytes");
        let set_json: Value = serde_json::from_str(&set_resp.result_json).expect("json");
        assert_eq!(set_json["asset"]["slot"], "workbench.backdrop");

        let mut range_p = Map::new();
        range_p.insert(
            "slot".to_owned(),
            Value::String("workbench.backdrop".to_owned()),
        );
        range_p.insert("offset".to_owned(), serde_json::json!(0));
        range_p.insert("len".to_owned(), serde_json::json!(1024));
        let range_resp =
            handle_host_assets_call(&fabric, &pm, &asset_conn, "readRange", &range_p, None)
                .await
                .expect("readRange");
        assert_eq!(range_resp.binary.expect("binary").payload, TEST_ICON_WEBP);

        let mut clear_p = Map::new();
        clear_p.insert(
            "slot".to_owned(),
            Value::String("workbench.backdrop".to_owned()),
        );
        let _ = handle_host_assets_call(&fabric, &pm, &asset_conn, "clear", &clear_p, None)
            .await
            .expect("clear");
    }
}
