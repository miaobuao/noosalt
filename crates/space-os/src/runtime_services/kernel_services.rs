//! Closed `kernel.*` service endpoints hosted on the unified `/srv` bus.
//!
//! All `kernel.*` parameters deserialize directly from JSON into narrowed,
//! `#[serde(deny_unknown_fields)]` request types at the boundary (never through
//! untyped `Map<String, Value>`), and responses serialize directly from domain
//! and typed `#[derive(Serialize)]` structs.
//!
//! High-risk kernel writes require a kernel-issued single-use
//! `PendingHostApproval` token bound to `(pid, subject, contract, operation, params_digest)`,
//! supplied exclusively via the out-of-band `host_approval_id` parameter so untrusted
//! JSON callers can never observe or forge native host confirmation.

use std::num::{NonZeroU32, NonZeroU64};
use std::ops::Deref;
use std::sync::Arc;

use peer_fabric::{
    AccessDomainId, DomainControlOp, FabricDataPlane, FabricFacade, GrantAudience, GrantableRole,
    InvitationId, JoinGrantLifecycle, JoinGrantState, ObjectId, SpaceId, UserId,
};
use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::accounts::now_epoch_ms;
use super::bindings::{BindingMatchKind, BindingScope};
use super::error::{ClientError, ClientErrorCode};
use super::host::get_node_service_bus;
#[cfg(not(target_arch = "wasm32"))]
use super::host::get_node_shell_state;
use super::host_assets;
use super::manifest::KernelContract;
use super::media::{self, SafeImageBounds};
use super::model::{
    BinaryAttachment, HostAssetInfo, PendingHostApprovalPrompt, ServiceCallResponse,
    SpaceBindingInfo, SpaceMountBindingInput,
};
use super::package::{PackageSummary, UpdateIfNotExpandedOutcome};
use super::process::{AppProcess, ProcessManager};
use super::service_bus::ServiceConnectionRecord;
use super::streaming::StreamingSessionRegistry;

// =============================================================================
// Shared Narrowed Wire Primitives (reused by `service_bus.rs` kernel handlers)
// =============================================================================

pub(crate) fn decode_params<T: DeserializeOwned>(params_json: &str) -> Result<T, ClientError> {
    let trimmed = params_json.trim();
    let src = if trimmed.is_empty() { "{}" } else { trimmed };
    serde_json::from_str(src)
        .map_err(|e| ClientError::invalid_input(format!("invalid service params: {e}")))
}

pub(crate) fn ok_typed<T: Serialize>(value: &T) -> Result<ServiceCallResponse, ClientError> {
    let result_json = serde_json::to_string(value)
        .map_err(|e| ClientError::internal(format!("encode service response: {e}")))?;
    Ok(ServiceCallResponse {
        result_json,
        binary: None,
        pending_approval: None,
    })
}

pub(crate) fn ok_typed_with_binary<T: Serialize>(
    value: &T,
    key: &str,
    payload: Vec<u8>,
) -> Result<ServiceCallResponse, ClientError> {
    let result_json = serde_json::to_string(value)
        .map_err(|e| ClientError::internal(format!("encode service response: {e}")))?;
    Ok(ServiceCallResponse {
        result_json,
        binary: Some(BinaryAttachment {
            key: key.to_owned(),
            payload,
        }),
        pending_approval: None,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyParams {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NonEmptyStr(String);

impl NonEmptyStr {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for NonEmptyStr {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'de> Deserialize<'de> for NonEmptyStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(de::Error::custom("must be a non-empty string"));
        }
        Ok(Self(trimmed.to_owned()))
    }
}

pub(crate) fn de_opt_non_empty<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

pub(crate) fn de_null_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) fn de_bool_default_true<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Hex32(pub [u8; 32]);

impl Hex32 {
    pub(crate) fn parse(raw: &str, label: &str) -> Result<Self, ClientError> {
        SpaceId::from_hex(raw)
            .map(|id| Self(*id.as_bytes()))
            .map_err(|_| {
                ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)"))
            })
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw, "hex identifier").map_err(|e| de::Error::custom(e.message))
    }
}

macro_rules! hex_id_wire {
    ($wire:ident, $inner:ty) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) struct $wire(pub $inner);

        impl $wire {
            pub(crate) fn into_inner(self) -> $inner {
                self.0
            }
        }

        impl From<Hex32> for $wire {
            fn from(h: Hex32) -> Self {
                Self(<$inner>::from_bytes(h.0))
            }
        }

        impl std::fmt::Display for $wire {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&hex::encode(self.0.as_bytes()))
            }
        }

        impl Serialize for $wire {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                Hex32(*self.0.as_bytes()).serialize(serializer)
            }
        }

        impl<'de> Deserialize<'de> for $wire {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Hex32::deserialize(deserializer).map(Self::from)
            }
        }
    };
}

hex_id_wire!(SpaceHex, SpaceId);
hex_id_wire!(DomainHex, AccessDomainId);
hex_id_wire!(ObjectHex, ObjectId);
hex_id_wire!(UserHex, UserId);
hex_id_wire!(InvitationHex, InvitationId);

pub(crate) fn de_opt_hex<'de, D: Deserializer<'de>, T: From<Hex32>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    match de_opt_non_empty(deserializer)? {
        None => Ok(None),
        Some(raw) => Hex32::parse(&raw, "hex identifier")
            .map(|h| Some(T::from(h)))
            .map_err(|e| de::Error::custom(e.message)),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum WireGrantableRole {
    #[serde(alias = "manager")]
    Manager,
    #[default]
    #[serde(alias = "editor")]
    Editor,
    #[serde(alias = "viewer")]
    Viewer,
}

impl From<WireGrantableRole> for GrantableRole {
    fn from(v: WireGrantableRole) -> Self {
        match v {
            WireGrantableRole::Manager => Self::Manager,
            WireGrantableRole::Editor => Self::Editor,
            WireGrantableRole::Viewer => Self::Viewer,
        }
    }
}

impl From<GrantableRole> for WireGrantableRole {
    fn from(v: GrantableRole) -> Self {
        match v {
            GrantableRole::Manager => Self::Manager,
            GrantableRole::Editor => Self::Editor,
            GrantableRole::Viewer => Self::Viewer,
        }
    }
}

impl WireGrantableRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Manager => "Manager",
            Self::Editor => "Editor",
            Self::Viewer => "Viewer",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum WireGrantAudience {
    Targeted {
        #[serde(rename = "targetUserHex")]
        target_user: UserHex,
    },
    Open {
        #[serde(default, rename = "maxUses")]
        max_uses: Option<NonZeroU32>,
    },
}

impl From<WireGrantAudience> for GrantAudience {
    fn from(v: WireGrantAudience) -> Self {
        match v {
            WireGrantAudience::Targeted { target_user } => Self::Targeted(target_user.into_inner()),
            WireGrantAudience::Open { max_uses } => Self::Open { max_uses },
        }
    }
}

impl From<GrantAudience> for WireGrantAudience {
    fn from(v: GrantAudience) -> Self {
        match v {
            GrantAudience::Targeted(u) => Self::Targeted {
                target_user: UserHex(u),
            },
            GrantAudience::Open { max_uses } => Self::Open { max_uses },
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum WireGrantLifecycle {
    Active,
    Expired,
    Revoked,
    Exhausted,
}

impl WireGrantLifecycle {
    fn from_grant(g: &JoinGrantState, now_secs: u64) -> Self {
        match g.lifecycle() {
            JoinGrantLifecycle::Revoked => Self::Revoked,
            JoinGrantLifecycle::Exhausted => Self::Exhausted,
            JoinGrantLifecycle::Active => {
                if g.spec()
                    .expires_at_unix_secs
                    .is_some_and(|exp| now_secs > exp)
                {
                    Self::Expired
                } else {
                    Self::Active
                }
            }
        }
    }
}

// =============================================================================
// Approval Gate & Shared Cleanup Helpers
// =============================================================================

fn compute_params_digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel.pending_host_approval.v1\0");
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn issue_approval_prompt<D: Serialize>(
    pm: &ProcessManager,
    conn: &ServiceConnectionRecord,
    proc_ref: &AppProcess,
    contract: KernelContract,
    operation: &str,
    digest: [u8; 32],
    details: &D,
) -> Result<PendingHostApprovalPrompt, ClientError> {
    let contract_str = contract.as_str();
    let approval_id = pm
        .grant_store()
        .issue_kernel_write_approval(
            conn.pid,
            proc_ref.subject_key(),
            contract_str,
            operation,
            digest,
        )
        .map_err(|e| ClientError::from_fs("issue approval", &e))?;
    let details_json = serde_json::to_string(details)
        .map_err(|e| ClientError::internal(format!("encode pending approval details: {e}")))?;
    Ok(PendingHostApprovalPrompt {
        approval_id,
        contract: contract_str.to_owned(),
        operation: operation.to_owned(),
        details_json,
    })
}

/// Enforces single-use out-of-band host approval for high-risk kernel write operations.
/// Returns `Ok(Some(pending_response))` when `host_approval_id` is absent (issuing a fresh
/// token), or `Ok(None)` after verifying and consuming a valid token.
#[allow(
    clippy::too_many_arguments,
    reason = "single approval gate binds pid, subject, contract, operation, digest, token, and prompt details together"
)]
fn gate_kernel_approval<D: Serialize>(
    pm: &ProcessManager,
    conn: &ServiceConnectionRecord,
    proc_ref: &AppProcess,
    contract: KernelContract,
    operation: &str,
    digest: [u8; 32],
    host_approval_id: Option<&str>,
    details: &D,
) -> Result<Option<ServiceCallResponse>, ClientError> {
    let Some(appr_id) = host_approval_id else {
        let prompt =
            issue_approval_prompt(pm, conn, proc_ref, contract, operation, digest, details)?;
        return Ok(Some(ServiceCallResponse {
            result_json: "null".to_owned(),
            binary: None,
            pending_approval: Some(prompt),
        }));
    };
    pm.grant_store()
        .consume_kernel_write_approval(
            appr_id,
            conn.pid,
            &proc_ref.subject_key(),
            contract.as_str(),
            operation,
            digest,
        )
        .map_err(|e| ClientError::from_fs("verify approval", &e))?;
    Ok(None)
}

pub(crate) async fn cleanup_killed_pids(
    node_id: u64,
    fabric: &dyn FabricDataPlane,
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
        let dropped = if let Ok((_, pm)) = super::host::get_node_fs(node_id) {
            service_bus.remove_pids_with_pm(killed_pids, &pm)
        } else {
            service_bus.remove_pids(killed_pids)
        };
        super::service_bus::release_bus_resources(fabric, dropped).await;
    }
    if let Ok(watches) = super::host::get_node_fs_watches(node_id) {
        watches.remove_pids(killed_pids);
    }
    streaming.abort_for_pids(fabric, killed_pids).await;
}

// =============================================================================
// `kernel.domains.governance@1`
// =============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SpaceOptParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    pub(crate) space_hex: Option<SpaceHex>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateInvitationParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    #[serde(default)]
    role: Option<WireGrantableRole>,
    #[serde(default)]
    audience: Option<WireGrantAudience>,
    #[serde(default)]
    expires_at_unix_secs: Option<NonZeroU64>,
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    hint_space_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeGrantParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    grant_id_hex: InvitationHex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetRoleParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    user_hex: UserHex,
    role: WireGrantableRole,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemoveMemberParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    user_hex: UserHex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransferOwnershipParams {
    #[serde(default, deserialize_with = "de_opt_hex")]
    space_hex: Option<SpaceHex>,
    new_owner_hex: UserHex,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainGrantWire {
    grant_id_hex: InvitationHex,
    domain_hex: DomainHex,
    space_hex: SpaceHex,
    issuer_hex: UserHex,
    role: WireGrantableRole,
    audience: WireGrantAudience,
    expires_at_unix_secs: Option<u64>,
    uses: u32,
    lifecycle: WireGrantLifecycle,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct GovernanceApprovalDetails {
    space_hex: Option<SpaceHex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_id_hex: Option<InvitationHex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_hex: Option<UserHex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<WireGrantableRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_owner_hex: Option<UserHex>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedInvitationWire {
    invitation_hex: InvitationHex,
    domain_hex: DomainHex,
    bundle_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlStatusWire {
    status: &'static str,
    control_hex: Hex32,
}

/// Handles calls to `kernel.domains.governance@1` with kernel-enforced `PendingHostApproval`.
pub(crate) async fn handle_domains_governance_call(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    host_approval_id: Option<&str>,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_fs("governance process", &e))?;
    if !proc_ref.has_kernel_contract(KernelContract::DomainsGovernance) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks kernel.domains.governance@1 capability",
        ));
    }

    match method {
        "listGrants" => {
            let p: SpaceOptParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (_, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), true)
                .map_err(|e| ClientError::from_fs("governance listGrants", &e))?;
            let domain = space.default_domain();
            let grants = fabric
                .list_domain_grants(domain)
                .await
                .map_err(|e| ClientError::from_fabric("governance listGrants", &e))?;
            let now_secs = now_epoch_ms() / 1000;
            let list: Vec<DomainGrantWire> = grants
                .into_iter()
                .map(|g| {
                    let lifecycle = WireGrantLifecycle::from_grant(&g, now_secs);
                    let spec = g.spec();
                    DomainGrantWire {
                        grant_id_hex: InvitationHex(spec.grant_id),
                        domain_hex: DomainHex(domain),
                        space_hex: SpaceHex(space),
                        issuer_hex: UserHex(spec.issuer.user),
                        role: spec.role.into(),
                        audience: spec.audience.into(),
                        expires_at_unix_secs: spec
                            .expires_at_unix_secs
                            .and_then(NonZeroU64::new)
                            .map(NonZeroU64::get),
                        uses: g.uses(),
                        lifecycle,
                    }
                })
                .collect();
            ok_typed(&list)
        }
        "createInvitation" => {
            let p: CreateInvitationParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_fs("governance createInvitation", &e))?;
            let role = p
                .role
                .ok_or_else(|| ClientError::invalid_input("role is required"))?;
            let audience = p
                .audience
                .ok_or_else(|| ClientError::invalid_input("audience is required"))?;
            if let Some(ref hint) = p.hint_space_name
                && hint.len() > 256
            {
                return Err(ClientError::invalid_input(
                    "hintSpaceName exceeds 256 bytes",
                ));
            }
            let (aud_kind, aud_arg_bytes): (&[u8], Vec<u8>) = match audience {
                WireGrantAudience::Targeted { target_user } => {
                    (b"targeted", target_user.0.as_bytes().to_vec())
                }
                WireGrantAudience::Open { max_uses } => (
                    b"open",
                    max_uses
                        .map_or(0u32, NonZeroU32::get)
                        .to_le_bytes()
                        .to_vec(),
                ),
            };
            let exp_tag: &[u8] = if p.expires_at_unix_secs.is_some() {
                b"exp:1"
            } else {
                b"exp:0"
            };
            let exp_bytes = p
                .expires_at_unix_secs
                .map_or(0u64, NonZeroU64::get)
                .to_le_bytes();
            let hint_tag: &[u8] = if p.hint_space_name.is_some() {
                b"hint:1"
            } else {
                b"hint:0"
            };
            let hint_bytes = p.hint_space_name.as_deref().unwrap_or("").as_bytes();
            let digest = compute_params_digest(&[
                b"createInvitation",
                space.as_bytes(),
                role.as_str().as_bytes(),
                aud_kind,
                &aud_arg_bytes,
                exp_tag,
                &exp_bytes,
                hint_tag,
                hint_bytes,
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::DomainsGovernance,
                "createInvitation",
                digest,
                host_approval_id,
                &GovernanceApprovalDetails {
                    space_hex: Some(SpaceHex(space)),
                    role: Some(role),
                    ..Default::default()
                },
            )? {
                return Ok(pending);
            }
            let domain = space.default_domain();
            let (inv_id, bundle) = fabric
                .create_invitation(
                    domain,
                    Some(space),
                    role.into(),
                    audience.into(),
                    p.expires_at_unix_secs,
                    p.hint_space_name,
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance createInvitation", &e))?;
            ok_typed(&CreatedInvitationWire {
                invitation_hex: InvitationHex(inv_id),
                domain_hex: DomainHex(domain),
                bundle_hex: bundle.to_hex(),
            })
        }
        "revokeGrant" => {
            let p: RevokeGrantParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_fs("governance revokeGrant", &e))?;
            let grant_id = p.grant_id_hex.into_inner();
            let digest =
                compute_params_digest(&[b"revokeGrant", space.as_bytes(), grant_id.as_bytes()]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::DomainsGovernance,
                "revokeGrant",
                digest,
                host_approval_id,
                &GovernanceApprovalDetails {
                    space_hex: Some(SpaceHex(space)),
                    grant_id_hex: Some(p.grant_id_hex),
                    ..Default::default()
                },
            )? {
                return Ok(pending);
            }
            let cid = fabric
                .revoke_domain_grant(space.default_domain(), grant_id)
                .await
                .map_err(|e| ClientError::from_fabric("governance revokeGrant", &e))?;
            ok_typed(&ControlStatusWire {
                status: "revoked",
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        "setRole" => {
            let p: SetRoleParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_fs("governance setRole", &e))?;
            let user = p.user_hex.into_inner();
            let digest = compute_params_digest(&[
                b"setRole",
                space.as_bytes(),
                user.as_bytes(),
                p.role.as_str().as_bytes(),
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::DomainsGovernance,
                "setRole",
                digest,
                host_approval_id,
                &GovernanceApprovalDetails {
                    space_hex: Some(SpaceHex(space)),
                    user_hex: Some(p.user_hex),
                    role: Some(p.role),
                    ..Default::default()
                },
            )? {
                return Ok(pending);
            }
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::SetMemberRole {
                        user,
                        role: p.role.into(),
                    },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance setRole", &e))?;
            ok_typed(&ControlStatusWire {
                status: "updated",
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        "removeMember" => {
            let p: RemoveMemberParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_fs("governance removeMember", &e))?;
            let user = p.user_hex.into_inner();
            let digest =
                compute_params_digest(&[b"removeMember", space.as_bytes(), user.as_bytes()]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::DomainsGovernance,
                "removeMember",
                digest,
                host_approval_id,
                &GovernanceApprovalDetails {
                    space_hex: Some(SpaceHex(space)),
                    user_hex: Some(p.user_hex),
                    ..Default::default()
                },
            )? {
                return Ok(pending);
            }
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::RemoveMember { user },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance removeMember", &e))?;
            ok_typed(&ControlStatusWire {
                status: "removed",
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        "transferOwnership" => {
            let p: TransferOwnershipParams = decode_params(params_json)?;
            let space_hex = p.space_hex.map(|s| s.to_string());
            let (proc_ref, space) = pm
                .ensure_governable_space(conn.pid, space_hex.as_deref(), false)
                .map_err(|e| ClientError::from_fs("governance transferOwnership", &e))?;
            let new_owner = p.new_owner_hex.into_inner();
            let digest = compute_params_digest(&[
                b"transferOwnership",
                space.as_bytes(),
                new_owner.as_bytes(),
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::DomainsGovernance,
                "transferOwnership",
                digest,
                host_approval_id,
                &GovernanceApprovalDetails {
                    space_hex: Some(SpaceHex(space)),
                    new_owner_hex: Some(p.new_owner_hex),
                    ..Default::default()
                },
            )? {
                return Ok(pending);
            }
            let cid = fabric
                .apply_domain_control(
                    space.default_domain(),
                    DomainControlOp::TransferOwnership { new_owner },
                )
                .await
                .map_err(|e| ClientError::from_fabric("governance transferOwnership", &e))?;
            ok_typed(&ControlStatusWire {
                status: "transferred",
                control_hex: Hex32(*cid.as_bytes()),
            })
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.domains.governance@1 method '{other}'"
        ))),
    }
}

// =============================================================================
// `kernel.pkg.{read,manage}@1`
// =============================================================================

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum WireSpaceBinding {
    All,
    Selected {
        #[serde(default, rename = "spaceHexes", deserialize_with = "de_null_default")]
        space_hexes: Vec<SpaceHex>,
    },
}

impl From<WireSpaceBinding> for SpaceBindingInfo {
    fn from(b: WireSpaceBinding) -> Self {
        match b {
            WireSpaceBinding::All => Self::All,
            WireSpaceBinding::Selected { space_hexes } => Self::Selected {
                space_hexes: space_hexes.into_iter().map(|s| s.to_string()).collect(),
            },
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireSpaceMountBinding {
    capability_key: NonEmptyStr,
    binding: WireSpaceBinding,
}

impl From<WireSpaceMountBinding> for SpaceMountBindingInput {
    fn from(m: WireSpaceMountBinding) -> Self {
        Self {
            capability_key: m.capability_key.into_inner(),
            binding: m.binding.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourcePackageParams {
    source_path: NonEmptyStr,
    #[serde(default, deserialize_with = "de_opt_hex")]
    source_space_hex: Option<SpaceHex>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallCommitParams {
    source_path: NonEmptyStr,
    #[serde(default, deserialize_with = "de_opt_hex")]
    source_space_hex: Option<SpaceHex>,
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    expected_source_hash_hex: Option<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    approved_capabilities: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    space_bindings: Vec<WireSpaceMountBinding>,
    #[serde(default)]
    installed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdatePackageParams {
    source_path: NonEmptyStr,
    #[serde(default, deserialize_with = "de_opt_hex")]
    source_space_hex: Option<SpaceHex>,
    #[serde(default)]
    installed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UninstallParams {
    app_id: NonEmptyStr,
    #[serde(default, deserialize_with = "de_opt_hex")]
    source_space_hex: Option<SpaceHex>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindingsSetParams {
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: NonEmptyStr,
    target_package_id: NonEmptyStr,
    #[serde(default, deserialize_with = "de_opt_hex")]
    target_source_space_hex: Option<SpaceHex>,
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    target_unit_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindingsClearParams {
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: NonEmptyStr,
}

#[derive(Serialize)]
struct SummaryEnvelope<'a> {
    summary: &'a PackageSummary,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstalledOutcomeWire<'a> {
    status: &'static str,
    summary: &'a PackageSummary,
    killed_pids: &'a [u64],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateOutcomeWire<'a> {
    reapproval_required: bool,
    summary: &'a PackageSummary,
    killed_pids: &'a [u64],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UninstallOutcomeWire<'a> {
    removed: bool,
    killed_pids: &'a [u64],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UninstallApprovalDetails<'a> {
    app_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_space_hex: Option<SpaceHex>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BindingsSetApprovalDetails<'a> {
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &'a str,
    target_package_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_source_space_hex: Option<SpaceHex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_unit_id: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BindingsClearApprovalDetails<'a> {
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &'a str,
}

const fn binding_scope_tag(scope: BindingScope) -> &'static [u8] {
    match scope {
        BindingScope::Global => b"global",
        BindingScope::Space => b"space",
    }
}

const fn binding_match_kind_tag(kind: BindingMatchKind) -> &'static [u8] {
    match kind {
        BindingMatchKind::Contract => b"contract",
        BindingMatchKind::Extension => b"extension",
        BindingMatchKind::MimeExact => b"mimeExact",
        BindingMatchKind::MimeFamily => b"mimeFamily",
    }
}

/// Handles calls to `kernel.pkg.read@1` and `kernel.pkg.manage@1`.
#[allow(
    clippy::too_many_arguments,
    reason = "kernel package service requires node context, registries, connection, method, params, and out-of-band host approval token"
)]
pub(crate) async fn handle_pkg_call(
    node_id: u64,
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    host_approval_id: Option<&str>,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref: Arc<AppProcess> = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_fs("pkg process", &e))?;

    match method {
        "inspectSource" => {
            let p: SourcePackageParams = decode_params(params_json)?;
            let src_space = p.source_space_hex.map(|s| s.to_string());
            let summary = pm
                .inspect_source_package_for_pid(conn.pid, src_space.as_deref(), &p.source_path)
                .await
                .map_err(|e| ClientError::from_fs("pkg inspectSource", &e))?;
            ok_typed(&summary)
        }
        "installFromSource" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let Some(appr_id) = host_approval_id else {
                let p: SourcePackageParams = decode_params(params_json)?;
                let src_space = p.source_space_hex.map(|s| s.to_string());
                let summary = pm
                    .inspect_source_package_for_pid(conn.pid, src_space.as_deref(), &p.source_path)
                    .await
                    .map_err(|e| ClientError::from_fs("pkg inspectSource", &e))?;
                let hash_pin = summary.source_hash_hex.as_deref().unwrap_or("");
                let digest = compute_params_digest(&[
                    b"installFromSource",
                    src_space.as_deref().unwrap_or("").as_bytes(),
                    p.source_path.as_bytes(),
                    hash_pin.as_bytes(),
                ]);
                if let Some(pending) = gate_kernel_approval(
                    pm,
                    conn,
                    &proc_ref,
                    KernelContract::PkgManage,
                    "installFromSource",
                    digest,
                    None,
                    &SummaryEnvelope { summary: &summary },
                )? {
                    return Ok(pending);
                }
                return Err(ClientError::internal("approval gate did not issue token"));
            };
            let p: InstallCommitParams = decode_params(params_json)?;
            let src_space = p.source_space_hex.map(|s| s.to_string());
            let digest = compute_params_digest(&[
                b"installFromSource",
                src_space.as_deref().unwrap_or("").as_bytes(),
                p.source_path.as_bytes(),
                p.expected_source_hash_hex
                    .as_deref()
                    .unwrap_or("")
                    .as_bytes(),
            ]);
            let _ = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::PkgManage,
                "installFromSource",
                digest,
                Some(appr_id),
                &(),
            )?;
            let space_bindings: Vec<SpaceMountBindingInput> =
                p.space_bindings.into_iter().map(Into::into).collect();
            let installed_at_ms = p.installed_at_ms.unwrap_or_else(now_epoch_ms);
            let outcome = pm
                .install_from_source_for_pid(
                    conn.pid,
                    src_space.as_deref(),
                    &p.source_path,
                    p.approved_capabilities,
                    space_bindings,
                    installed_at_ms,
                    p.expected_source_hash_hex.as_deref(),
                )
                .await
                .map_err(|e| ClientError::from_fs("pkg installFromSource", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            ok_typed(&InstalledOutcomeWire {
                status: "installed",
                summary: &outcome.summary,
                killed_pids: &outcome.killed_pids,
            })
        }
        "updateIfNotExpanded" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let p: UpdatePackageParams = decode_params(params_json)?;
            let src_space = p.source_space_hex.map(|s| s.to_string());
            let installed_at_ms = p.installed_at_ms.unwrap_or_else(now_epoch_ms);
            let outcome = pm
                .update_if_not_expanded_for_pid(
                    conn.pid,
                    src_space.as_deref(),
                    &p.source_path,
                    installed_at_ms,
                )
                .await
                .map_err(|e| ClientError::from_fs("pkg updateIfNotExpanded", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            let (reapproval_required, summary) = match outcome.outcome {
                UpdateIfNotExpandedOutcome::Unchanged(s)
                | UpdateIfNotExpandedOutcome::Updated(s) => (false, s),
                UpdateIfNotExpandedOutcome::ReapprovalRequired(s) => (true, s),
            };
            let pending_approval = if reapproval_required {
                let hash_pin = summary.source_hash_hex.as_deref().unwrap_or("");
                let digest = compute_params_digest(&[
                    b"installFromSource",
                    src_space.as_deref().unwrap_or("").as_bytes(),
                    p.source_path.as_bytes(),
                    hash_pin.as_bytes(),
                ]);
                Some(issue_approval_prompt(
                    pm,
                    conn,
                    &proc_ref,
                    KernelContract::PkgManage,
                    "installFromSource",
                    digest,
                    &SummaryEnvelope { summary: &summary },
                )?)
            } else {
                None
            };
            let result_json = serde_json::to_string(&UpdateOutcomeWire {
                reapproval_required,
                summary: &summary,
                killed_pids: &outcome.killed_pids,
            })
            .map_err(|e| ClientError::internal(format!("encode update response: {e}")))?;
            Ok(ServiceCallResponse {
                result_json,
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
            let p: UninstallParams = decode_params(params_json)?;
            let src_space = p.source_space_hex.map(|s| s.to_string());
            let digest = compute_params_digest(&[
                b"uninstall",
                src_space.as_deref().unwrap_or("").as_bytes(),
                p.app_id.as_bytes(),
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::PkgManage,
                "uninstall",
                digest,
                host_approval_id,
                &UninstallApprovalDetails {
                    app_id: p.app_id.as_str(),
                    source_space_hex: p.source_space_hex,
                },
            )? {
                return Ok(pending);
            }
            let outcome = pm
                .uninstall_package_for_pid(conn.pid, src_space.as_deref(), &p.app_id)
                .await
                .map_err(|e| ClientError::from_fs("pkg uninstall", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &outcome.killed_pids).await;
            ok_typed(&UninstallOutcomeWire {
                removed: outcome.removed,
                killed_pids: &outcome.killed_pids,
            })
        }
        "bindingsList" => {
            let _: EmptyParams = decode_params(params_json)?;
            let list = pm
                .list_bindings_for_pid(conn.pid)
                .await
                .map_err(|e| ClientError::from_fs("bindings list", &e))?;
            ok_typed(&list)
        }
        "bindingsSet" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let p: BindingsSetParams = decode_params(params_json)?;
            let target_src_str = p.target_source_space_hex.map(|s| s.to_string());
            let digest = compute_params_digest(&[
                b"bindingsSet",
                binding_scope_tag(p.scope),
                binding_match_kind_tag(p.match_kind),
                p.key.as_bytes(),
                p.target_package_id.as_bytes(),
                target_src_str.as_deref().unwrap_or("").as_bytes(),
                p.target_unit_id.as_deref().unwrap_or("").as_bytes(),
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::PkgManage,
                "bindingsSet",
                digest,
                host_approval_id,
                &BindingsSetApprovalDetails {
                    scope: p.scope,
                    match_kind: p.match_kind,
                    key: p.key.as_str(),
                    target_package_id: p.target_package_id.as_str(),
                    target_source_space_hex: p.target_source_space_hex,
                    target_unit_id: p.target_unit_id.as_deref(),
                },
            )? {
                return Ok(pending);
            }
            pm.set_binding_for_pid(
                conn.pid,
                p.scope,
                p.match_kind,
                &p.key,
                &p.target_package_id,
                target_src_str,
                p.target_unit_id,
            )
            .await
            .map_err(|e| ClientError::from_fs("bindings set", &e))?;
            pm.notify_sys_topic(crate::runtime_services::sys_views::SysWatchTopic::Packages);
            ok_typed(&())
        }
        "bindingsClear" => {
            if !proc_ref.has_kernel_contract(KernelContract::PkgManage) {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "process lacks kernel.pkg.manage@1 capability",
                ));
            }
            let p: BindingsClearParams = decode_params(params_json)?;
            let digest = compute_params_digest(&[
                b"bindingsClear",
                binding_scope_tag(p.scope),
                binding_match_kind_tag(p.match_kind),
                p.key.as_bytes(),
            ]);
            if let Some(pending) = gate_kernel_approval(
                pm,
                conn,
                &proc_ref,
                KernelContract::PkgManage,
                "bindingsClear",
                digest,
                host_approval_id,
                &BindingsClearApprovalDetails {
                    scope: p.scope,
                    match_kind: p.match_kind,
                    key: p.key.as_str(),
                },
            )? {
                return Ok(pending);
            }
            pm.clear_binding_for_pid(conn.pid, p.scope, p.match_kind, &p.key)
                .await
                .map_err(|e| ClientError::from_fs("bindings clear", &e))?;
            pm.notify_sys_topic(crate::runtime_services::sys_views::SysWatchTopic::Packages);
            ok_typed(&())
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.pkg@1 method '{other}'"
        ))),
    }
}

// =============================================================================
// `kernel.media@1`
// =============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SanitizeRasterParams {
    #[serde(default, deserialize_with = "de_null_default")]
    bounds: SafeImageBounds,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadSafeImageParams {
    path: NonEmptyStr,
    #[serde(default, deserialize_with = "de_null_default")]
    bounds: SafeImageBounds,
}

/// Handles calls to `kernel.media@1` (stateless raster sanitizer & FS safe image reader).
pub(crate) async fn handle_media_call(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "sanitizeRaster" => {
            let p: SanitizeRasterParams = decode_params(params_json)?;
            let raw = binary_payload
                .ok_or_else(|| ClientError::invalid_input("binary bytes payload is required"))?;
            let mut img = media::sanitize_raster(&raw, p.bounds.clamped())?;
            let bytes = std::mem::take(&mut img.bytes);
            ok_typed_with_binary(&img, "bytes", bytes)
        }
        "readSafeImage" => {
            let p: ReadSafeImageParams = decode_params(params_json)?;
            let mut img = media::read_safe_image(pm, conn.pid, &p.path, p.bounds.clamped()).await?;
            let bytes = std::mem::take(&mut img.bytes);
            ok_typed_with_binary(&img, "bytes", bytes)
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.media@1 method '{other}'"
        ))),
    }
}

// =============================================================================
// `kernel.host.assets.{read,write}@1`
// =============================================================================

fn default_asset_read_len() -> u64 {
    1024 * 1024
}

fn de_asset_read_len<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    Ok(Option::<u64>::deserialize(deserializer)?.unwrap_or_else(default_asset_read_len))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssetSlotParams {
    slot: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssetReadRangeParams {
    slot: NonEmptyStr,
    #[serde(default, deserialize_with = "de_null_default")]
    offset: u64,
    #[serde(
        default = "default_asset_read_len",
        deserialize_with = "de_asset_read_len"
    )]
    len: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssetSetBytesParams {
    slot: NonEmptyStr,
    file_name: NonEmptyStr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssetCommitFromFsParams {
    slot: NonEmptyStr,
    path: NonEmptyStr,
}

#[derive(Serialize)]
struct AssetEnvelope<'a> {
    asset: Option<&'a HostAssetInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssetRangeMetaWire {
    total_size: u64,
    eof: bool,
}

/// Handles calls to `kernel.host.assets.read@1` and `kernel.host.assets.write@1`.
pub(crate) async fn handle_host_assets_call(
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
    binary_payload: Option<Vec<u8>>,
) -> Result<ServiceCallResponse, ClientError> {
    match method {
        "getMeta" => {
            let p: AssetSlotParams = decode_params(params_json)?;
            let meta = host_assets::get_host_asset_meta(fabric, pm, conn.pid, &p.slot).await?;
            ok_typed(&AssetEnvelope {
                asset: meta.as_ref(),
            })
        }
        "readRange" => {
            let p: AssetReadRangeParams = decode_params(params_json)?;
            let chunk =
                host_assets::read_host_asset_range(fabric, pm, conn.pid, &p.slot, p.offset, p.len)
                    .await?;
            ok_typed_with_binary(
                &AssetRangeMetaWire {
                    total_size: chunk.total_size,
                    eof: chunk.eof,
                },
                "data",
                chunk.data,
            )
        }
        "setBytes" => {
            let p: AssetSetBytesParams = decode_params(params_json)?;
            let bytes = binary_payload
                .ok_or_else(|| ClientError::invalid_input("binary bytes payload is required"))?;
            let saved = host_assets::set_host_asset_bytes(
                fabric,
                pm,
                conn.pid,
                &p.slot,
                &p.file_name,
                &bytes,
            )
            .await?;
            ok_typed(&AssetEnvelope {
                asset: Some(&saved),
            })
        }
        "commitFromFs" => {
            let p: AssetCommitFromFsParams = decode_params(params_json)?;
            let saved =
                host_assets::commit_host_asset_from_fs_path(fabric, pm, conn.pid, &p.slot, &p.path)
                    .await?;
            ok_typed(&AssetEnvelope {
                asset: Some(&saved),
            })
        }
        "clear" => {
            let p: AssetSlotParams = decode_params(params_json)?;
            host_assets::clear_host_asset(fabric, pm, conn.pid, &p.slot).await?;
            ok_typed(&())
        }
        other => Err(ClientError::not_found(format!(
            "unknown kernel.host.assets@1 method '{other}'"
        ))),
    }
}

// =============================================================================
// `kernel.portal.security.{space,account}@1`, `kernel.wm@1`
// =============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalSecurityCheckParams {
    action: NonEmptyStr,
}

#[derive(Serialize)]
struct AuthorizedWire {
    authorized: bool,
}

/// Handles calls to `kernel.portal.security.{space,account}@1`.
/// Verifies caller capability and validates that the requested action belongs to the contract
/// without issuing unused `PendingHostApproval` tickets.
pub(crate) async fn handle_portal_security_call(
    pm: &Arc<ProcessManager>,
    conn: &ServiceConnectionRecord,
    contract: KernelContract,
    method: &str,
    params_json: &str,
) -> Result<ServiceCallResponse, ClientError> {
    if method != "check" {
        return Err(ClientError::not_found(format!(
            "unknown {} method '{method}'",
            contract.as_str()
        )));
    }
    let p: PortalSecurityCheckParams = decode_params(params_json)?;
    let _proc_ref = pm
        .ensure_security_action(conn.pid, contract)
        .map_err(|e| ClientError::from_fs("security action", &e))?;
    let valid_action = match contract {
        KernelContract::PortalSecuritySpace => {
            matches!(
                p.action.as_str(),
                "create_space" | "join_space" | "remove_space"
            )
        }
        KernelContract::PortalSecurityAccount => matches!(
            p.action.as_str(),
            "accounts"
                | "devices_pairing"
                | "export_recovery"
                | "rename_account"
                | "remove_account"
                | "safe_mode"
                | "blind_dedicated_nodes"
                | "blind_access_tokens"
                | "push_custom_agent"
                | "push_issue_invite"
        ),
        _ => false,
    };
    if !valid_action {
        return Err(ClientError::invalid_input(format!(
            "action '{}' is not valid for {}",
            p.action.as_str(),
            contract.as_str()
        )));
    }
    ok_typed(&AuthorizedWire { authorized: true })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcKillParams {
    target_pid: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KilledPidsWire<'a> {
    killed_pids: &'a [u64],
}

/// Handles calls to `kernel.wm@1`.
pub(crate) async fn handle_wm_call(
    node_id: u64,
    fabric: &dyn FabricDataPlane,
    pm: &Arc<ProcessManager>,
    streaming: &Arc<StreamingSessionRegistry>,
    conn: &ServiceConnectionRecord,
    method: &str,
    params_json: &str,
) -> Result<ServiceCallResponse, ClientError> {
    let proc_ref = pm
        .process(conn.pid)
        .map_err(|e| ClientError::from_fs("wm process", &e))?;
    if !proc_ref.has_kernel_contract(KernelContract::Wm) {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "process lacks kernel.wm@1 capability",
        ));
    }
    match method {
        "procKill" => {
            let p: ProcKillParams = decode_params(params_json)?;
            let killed = pm
                .kill_process(p.target_pid)
                .map_err(|e| ClientError::from_fs("wm procKill", &e))?;
            cleanup_killed_pids(node_id, fabric, streaming, &killed).await;
            ok_typed(&KilledPidsWire {
                killed_pids: &killed,
            })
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
    use serde_json::Value;
    use space_fs::{FsBackend, FsPath, MemoryBackend};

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
            .apply_user_control(UserControlRecordV1::sign_genesis(
                &user,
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
        let os = SpaceOs::new(Arc::clone(&facade) as Arc<dyn FabricDataPlane>);
        let _personal_h = os
            .create_space(
                personal.default_domain(),
                "/personal",
                BTreeMap::new(),
                [1; 32],
            )
            .await
            .expect("create personal");
        let space = SpaceId::from_bytes([0x77; 32]);
        let _space_h = os
            .create_space(space.default_domain(), "/space", BTreeMap::new(), [2; 32])
            .await
            .expect("create space");

        let sys_mem = Arc::new(MemoryBackend::new());
        sys_mem
            .mkdir(&FsPath::parse("/apps").expect("p"))
            .await
            .expect("mkdir");
        for (app_id, provides, caps) in [
            (
                "org.example.wm",
                vec![CONTRACT_SURFACE_WM],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": [KernelContract::Wm.as_str()] },
                    "reason": { "en": "WM" }
                })],
            ),
            (
                "org.example.gov",
                vec![],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": [
                        KernelContract::SpacesRead.as_str(),
                        KernelContract::DomainsGovernance.as_str(),
                        KernelContract::HostAssetsRead.as_str(),
                        KernelContract::HostAssetsWrite.as_str(),
                    ] },
                    "reason": { "en": "Govern" }
                })],
            ),
            (
                "org.example.wildcard",
                vec![],
                vec![serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": ["*"] },
                    "reason": { "en": "Userland wildcard only" }
                })],
            ),
        ] {
            sys_mem
                .mkdir(&FsPath::parse(&format!("/apps/{app_id}")).expect("p"))
                .await
                .expect("mkdir");
            sys_mem
                .mkdir(&FsPath::parse(&format!("/apps/{app_id}/assets")).expect("p"))
                .await
                .expect("mkdir");
            sys_mem
                .write(
                    &FsPath::parse(&format!("/apps/{app_id}/assets/icon.webp")).expect("p"),
                    TEST_ICON_WEBP,
                )
                .await
                .expect("icon");
            sys_mem
                .write(
                    &FsPath::parse(&format!("/apps/{app_id}/index.html")).expect("p"),
                    b"<!doctype html><html></html>",
                )
                .await
                .expect("index");
            sys_mem
                .write(
                    &FsPath::parse(&format!("/apps/{app_id}/package.json")).expect("p"),
                    serde_json::json!({
                        "name": app_id,
                        "version": "1.0.0",
                        "spaceApp": {
                            "schemaVersion": 1,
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

        let pm = Arc::new(ProcessManager::with_runtime(
            Arc::clone(&facade),
            Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
            Arc::new(crate::runtime_services::host::StagedSpaceRegistry::default()),
            None,
            "/tmp/kernel-services-test".to_owned(),
        ));
        let wm = pm
            .spawn_workbench(TargetKind::SessionGraphical)
            .await
            .expect("spawn wm");
        let (gov_launched, _) = pm
            .spawn_instance(
                wm.pid,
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
            .spawn_instance(
                wm.pid,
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

    #[test]
    fn typed_wire_codec_rejects_unknown_fields_bad_enums_and_zero_bounds() {
        assert_eq!(
            decode_params::<InstallCommitParams>(
                r#"{"sourcePath":"org.a","spaceBindings":[{"capabilityKey":"fs:mount:ro:/","binding":{"kind":"bogus"}}]}"#
            )
            .expect_err("invalid space binding kind must fail closed")
            .code,
            ClientErrorCode::InvalidInput
        );
        assert_eq!(
            decode_params::<CreateInvitationParams>(
                r#"{"role":"Editor","audience":{"kind":"open","maxUses":0}}"#
            )
            .expect_err("maxUses: 0 must be rejected by NonZeroU32")
            .code,
            ClientErrorCode::InvalidInput
        );
        assert_eq!(
            decode_params::<CreateInvitationParams>(
                r#"{"role":"Editor","audience":{"kind":"open"},"expiresAtUnixSecs":0}"#
            )
            .expect_err("expiresAtUnixSecs: 0 must be rejected by NonZeroU64")
            .code,
            ClientErrorCode::InvalidInput
        );
        assert_eq!(
            decode_params::<AssetSlotParams>(r#"{"slot":"   "}"#)
                .expect_err("whitespace slot must be rejected by NonEmptyStr")
                .code,
            ClientErrorCode::InvalidInput
        );
        assert_eq!(
            decode_params::<RevokeGrantParams>(r#"{"grantIdHex":"not-a-hex-id"}"#)
                .expect_err("invalid hex must be rejected by InvitationHex")
                .code,
            ClientErrorCode::InvalidInput
        );
        assert_eq!(
            decode_params::<EmptyParams>(r#"{"unexpected":1}"#)
                .expect_err("unknown field must be rejected by deny_unknown_fields")
                .code,
            ClientErrorCode::InvalidInput
        );
    }

    #[tokio::test]
    async fn kernel_governance_enforces_pending_host_approval_and_blocks_wildcard_or_replay() {
        let (_user, space, fabric, pm, gov_pid, wild_pid) = boot_kernel_services_harness().await;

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
            endpoint: ServiceEndpoint::Kernel(ServiceKind::DomainsGovernance),
        };
        let denied = handle_domains_governance_call(
            &fabric,
            &pm,
            &wild_conn,
            "createInvitation",
            "{}",
            None,
        )
        .await
        .expect_err("wildcard caller must be rejected before issuing any approval");
        assert_eq!(denied.code, ClientErrorCode::PermissionDenied);

        let space_hex = hex::encode(space.as_bytes());
        let prep_params = serde_json::json!({
            "spaceHex": space_hex,
            "role": "Editor",
            "audience": { "kind": "open", "maxUses": 1 }
        })
        .to_string();
        let gov_conn = ServiceConnectionRecord {
            connection_id: "srv-gov".to_owned(),
            pid: gov_pid,
            endpoint: ServiceEndpoint::Kernel(ServiceKind::DomainsGovernance),
        };
        let prep_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &prep_params,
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
        assert!(
            fabric
                .list_domain_grants(space.default_domain())
                .await
                .expect("list grants")
                .is_empty(),
            "prepare must NOT create any grant"
        );

        let smuggled_json = serde_json::json!({
            "spaceHex": space_hex,
            "approvalId": appr_id,
            "role": "Editor",
            "audience": { "kind": "open", "maxUses": 1 },
        })
        .to_string();
        let smuggled_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &smuggled_json,
            None,
        )
        .await
        .expect_err("smuggled approvalId field must be rejected by deny_unknown_fields");
        assert_eq!(smuggled_err.code, ClientErrorCode::InvalidInput);
        assert!(
            fabric
                .list_domain_grants(space.default_domain())
                .await
                .expect("list grants")
                .is_empty(),
            "smuggled json approvalId must never commit any grant"
        );

        // Tampering with role/audience after approval preparation MUST fail closed (digest mismatch).
        let escalated_json = serde_json::json!({
            "spaceHex": space_hex,
            "role": "Manager",
            "audience": { "kind": "open" }
        })
        .to_string();
        let tampered_role_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &escalated_json,
            Some(&appr_id),
        )
        .await
        .expect_err("tampered role/audience must be rejected by digest binding");
        assert_eq!(tampered_role_err.code, ClientErrorCode::PermissionDenied);

        // Re-prepare clean approval ticket because failed verification consumes the single-use ticket.
        let prep_resp2 = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &prep_params,
            None,
        )
        .await
        .expect("re-prepare createInvitation");
        let appr_id = prep_resp2
            .pending_approval
            .expect("pending_approval 2")
            .approval_id;

        let commit_json = prep_params;
        let forged_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_json,
            Some("appr_forged"),
        )
        .await
        .expect_err("forged approvalId must fail closed");
        assert_eq!(forged_err.code, ClientErrorCode::PermissionDenied);

        let created_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_json,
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

        let replay_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "createInvitation",
            &commit_json,
            Some(&appr_id),
        )
        .await
        .expect_err("replayed approvalId must fail closed");
        assert_eq!(replay_err.code, ClientErrorCode::PermissionDenied);

        let rev_prep_json = serde_json::json!({
            "spaceHex": space_hex,
            "grantIdHex": inv_hex
        })
        .to_string();
        let rev_prep_resp = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "revokeGrant",
            &rev_prep_json,
            None,
        )
        .await
        .expect("prepare revokeGrant");
        let rev_appr = rev_prep_resp
            .pending_approval
            .expect("rev approval")
            .approval_id;

        let tampered_rev_json = serde_json::json!({
            "spaceHex": space_hex,
            "grantIdHex": "aa".repeat(32)
        })
        .to_string();
        let tamper_err = handle_domains_governance_call(
            &fabric,
            &pm,
            &gov_conn,
            "revokeGrant",
            &tampered_rev_json,
            Some(&rev_appr),
        )
        .await
        .expect_err("tampered grantIdHex must fail closed");
        assert_eq!(tamper_err.code, ClientErrorCode::PermissionDenied);

        let media_conn = ServiceConnectionRecord {
            connection_id: "srv-media".to_owned(),
            pid: wild_pid,
            endpoint: ServiceEndpoint::Kernel(ServiceKind::Media),
        };
        let sanitized = handle_media_call(
            &pm,
            &media_conn,
            "sanitizeRaster",
            "{}",
            Some(TEST_ICON_WEBP.to_vec()),
        )
        .await
        .expect("sanitize valid webp");
        assert!(sanitized.binary.is_some());
        let svg_err = handle_media_call(
            &pm,
            &media_conn,
            "sanitizeRaster",
            "{}",
            Some(b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec()),
        )
        .await
        .expect_err("media.sanitizeRaster must reject svg");
        assert_eq!(svg_err.code, ClientErrorCode::InvalidInput);

        let asset_conn = ServiceConnectionRecord {
            connection_id: "srv-asset".to_owned(),
            pid: gov_pid,
            endpoint: ServiceEndpoint::Kernel(ServiceKind::HostAssets),
        };
        let set_resp = handle_host_assets_call(
            fabric.as_ref(),
            &pm,
            &asset_conn,
            "setBytes",
            r#"{"slot":"workbench.backdrop","fileName":"bg.webp"}"#,
            Some(TEST_ICON_WEBP.to_vec()),
        )
        .await
        .expect("setBytes");
        let set_json: Value = serde_json::from_str(&set_resp.result_json).expect("json");
        assert_eq!(set_json["asset"]["slot"], "workbench.backdrop");

        let range_resp = handle_host_assets_call(
            fabric.as_ref(),
            &pm,
            &asset_conn,
            "readRange",
            r#"{"slot":"workbench.backdrop","offset":0,"len":1024}"#,
            None,
        )
        .await
        .expect("readRange");
        assert_eq!(range_resp.binary.expect("binary").payload, TEST_ICON_WEBP);

        let _ = handle_host_assets_call(
            fabric.as_ref(),
            &pm,
            &asset_conn,
            "clear",
            r#"{"slot":"workbench.backdrop"}"#,
            None,
        )
        .await
        .expect("clear");

        let gov_proc = pm.process(gov_pid).expect("gov");
        let spaces_bytes = gov_proc
            .namespace
            .read(&FsPath::parse("/sys/spaces").expect("path"))
            .await
            .expect("gov process reads /sys/spaces");
        let spaces_doc: Value = serde_json::from_slice(&spaces_bytes).expect("json");
        assert_eq!(spaces_doc["schemaVersion"], 1);
        let arr = spaces_doc["spaces"].as_array().expect("spaces array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["isPersonal"], true);
        assert_eq!(arr[0]["role"], "Owner");
        assert_eq!(arr[0]["canWrite"], true);
        assert_eq!(arr[1]["spaceHex"], space_hex);
        assert_eq!(arr[1]["isPersonal"], false);
        assert_eq!(arr[1]["canWrite"], true);
        assert!(arr[1].get("name").is_none());
        assert!(arr[1].get("iconDataUrl").is_none());

        let wild_spaces_err = wild_proc
            .namespace
            .read(&FsPath::parse("/sys/spaces").expect("path"))
            .await
            .expect_err("wildcard caller must not see /sys/spaces");
        assert_eq!(wild_spaces_err, space_fs::FsError::NotFound);
    }
}
