use peer_fabric::{DomainInfoSnapshot, EphemeralClass, EphemeralMessage, Role, SpaceId};
use serde::Serialize;
use serde_json::{Map, Value};

use super::{MAX_SRV_BINARY_BYTES, MAX_SRV_JSON_BYTES};
use crate::runtime_services::accounts::now_epoch_ms;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::grants::HandleResourceKind;
use crate::runtime_services::kernel_services::{DomainHex, UserHex};
use crate::runtime_services::manifest::{SRV_DOMAINS, SRV_PUBSUB, UnitKind};
use crate::runtime_services::model::{InboundHandleScopeKind, ServiceCallerIdentity, UnitKindInfo};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceKind {
    Domains,
    DomainsGovernance,
    Pubsub,
    Pkg,
    Spaces,
    HostAssets,
    Media,
    Wm,
    PortalSecuritySpace,
    PortalSecurityAccount,
}

impl ServiceKind {
    pub(super) fn from_id(service_id: &str) -> Option<Self> {
        match service_id {
            SRV_DOMAINS
            | "kernel.domains.children.read@1"
            | "kernel.domains.children.manage@1"
            | "kernel.domains.read@1"
            | "kernel.domains.all.read@1" => Some(Self::Domains),
            "kernel.domains.governance@1" => Some(Self::DomainsGovernance),
            SRV_PUBSUB | "kernel.pubsub.watch@1" | "kernel.pubsub.ephemeral@1" => {
                Some(Self::Pubsub)
            }
            "kernel.pkg.read@1" | "kernel.pkg.manage@1" => Some(Self::Pkg),
            "kernel.spaces.read@1" => Some(Self::Spaces),
            "kernel.host.assets.read@1" | "kernel.host.assets.write@1" => Some(Self::HostAssets),
            "kernel.media@1" => Some(Self::Media),
            "kernel.wm@1" => Some(Self::Wm),
            "kernel.portal.security.space@1" => Some(Self::PortalSecuritySpace),
            "kernel.portal.security.account@1" => Some(Self::PortalSecurityAccount),
            _ => None,
        }
    }

    pub(crate) const fn requires_process_space(self) -> bool {
        matches!(self, Self::Domains | Self::Pubsub)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceEndpoint {
    Kernel(ServiceKind),
    Userland,
}

#[derive(Clone, Debug)]
pub(crate) struct ServiceConnectionRecord {
    pub connection_id: String,
    pub pid: u64,
    pub space: SpaceId,
    pub app_id: String,
    pub endpoint: ServiceEndpoint,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum InboundHandleScopeWire {
    Call,
    Connection,
}

impl From<InboundHandleScopeKind> for InboundHandleScopeWire {
    fn from(scope: InboundHandleScopeKind) -> Self {
        match scope {
            InboundHandleScopeKind::Call => Self::Call,
            InboundHandleScopeKind::Connection => Self::Connection,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MountedCallHandleWire {
    pub(super) handle_id: String,
    pub(super) path: String,
    pub(super) display_name: String,
    pub(super) kind: HandleResourceKind,
    pub(super) writable: bool,
    pub(super) scope: InboundHandleScopeWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReplyHandleWire {
    pub(super) handle_id: String,
    pub(super) path: String,
    pub(super) display_name: String,
    pub(super) kind: HandleResourceKind,
    pub(super) writable: bool,
}

#[derive(Clone, Copy, Serialize)]
pub(super) enum EphemeralClassWire {
    Presence,
    EditDelta,
}

impl From<EphemeralClass> for EphemeralClassWire {
    fn from(class: EphemeralClass) -> Self {
        match class {
            EphemeralClass::Presence => Self::Presence,
            EphemeralClass::EditDelta => Self::EditDelta,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind")]
pub(super) enum ServiceBusEventWire<'a> {
    #[serde(rename = "srv.connected", rename_all = "camelCase")]
    SrvConnected {
        contract: &'a str,
        caller: &'a ServiceCallerIdentity,
    },
    #[serde(rename = "srv.call", rename_all = "camelCase")]
    SrvCall {
        call_id: &'a str,
        method: &'a str,
        params: &'a Map<String, Value>,
        caller: &'a ServiceCallerIdentity,
        handles: &'a [MountedCallHandleWire],
        call_depth: u8,
    },
    #[serde(rename = "srv.chunk", rename_all = "camelCase")]
    SrvChunk { call_id: &'a str, data: &'a Value },
    #[serde(rename = "srv.reply", rename_all = "camelCase")]
    SrvReply {
        call_id: &'a str,
        data: &'a Value,
        handles: &'a [ReplyHandleWire],
    },
    #[serde(rename = "srv.error", rename_all = "camelCase")]
    SrvError {
        call_id: &'a str,
        error_code: ClientErrorCode,
        message: &'a str,
    },
    #[serde(rename = "srv.cancel", rename_all = "camelCase")]
    SrvCancel { call_id: &'a str, reason: &'a str },
    #[serde(rename = "srv.emit", rename_all = "camelCase")]
    SrvEmit { event: &'a str, data: &'a Value },
    #[serde(rename = "srv.disconnected", rename_all = "camelCase")]
    SrvDisconnected { reason: &'a str },
    #[serde(rename = "recordAccepted", rename_all = "camelCase")]
    RecordAccepted {
        domain_hex: String,
        object_hex: String,
        record_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "domainUpdated", rename_all = "camelCase")]
    DomainUpdated {
        domain_hex: String,
        control_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "domainsChanged", rename_all = "camelCase")]
    DomainsChanged {
        parent_domain_hex: String,
        published_at_ms: u64,
    },
    #[serde(rename = "ephemeral", rename_all = "camelCase")]
    Ephemeral {
        domain_hex: String,
        channel: &'a str,
        class: EphemeralClassWire,
        path: Option<&'a str>,
        object_hex: Option<String>,
        author_user_hex: String,
        author_device_hex: String,
        published_at_ms: u64,
    },
}

pub(super) fn encode_event_wire(wire: &ServiceBusEventWire<'_>) -> String {
    serde_json::to_string(wire).unwrap_or_default()
}

pub(super) fn unit_kind_to_info(kind: UnitKind) -> UnitKindInfo {
    match kind {
        UnitKind::Surface => UnitKindInfo::Surface,
        UnitKind::Service => UnitKindInfo::Service,
        UnitKind::Oneshot => UnitKindInfo::Oneshot,
    }
}

pub(super) fn check_payload_limits(
    json_len: usize,
    binary: Option<&[u8]>,
) -> Result<usize, ClientError> {
    if json_len > MAX_SRV_JSON_BYTES {
        return Err(ClientError::invalid_input(format!(
            "service JSON payload exceeds {} bytes limit",
            MAX_SRV_JSON_BYTES
        )));
    }
    let bin_len = binary.map_or(0, <[u8]>::len);
    if bin_len > MAX_SRV_BINARY_BYTES {
        return Err(ClientError::invalid_input(format!(
            "service binary payload exceeds {} bytes limit",
            MAX_SRV_BINARY_BYTES
        )));
    }
    Ok(json_len.saturating_add(bin_len))
}

pub(super) fn format_ephemeral_event_json(msg: &EphemeralMessage, path: Option<&str>) -> String {
    encode_event_wire(&ServiceBusEventWire::Ephemeral {
        domain_hex: hex::encode(msg.domain.as_bytes()),
        channel: msg.channel.as_str(),
        class: msg.target.class().into(),
        path,
        object_hex: msg.target.object().map(|o| hex::encode(o.as_bytes())),
        author_user_hex: hex::encode(msg.author.user.as_bytes()),
        author_device_hex: hex::encode(msg.author.device.as_bytes()),
        published_at_ms: now_epoch_ms(),
    })
}

pub(super) fn is_supported_v1_range(raw: Option<&str>) -> bool {
    let Some(raw) = raw else {
        return true;
    };
    let s = raw.trim();
    if s.is_empty()
        || s == "*"
        || s == "1"
        || s == "^1"
        || s == "~1"
        || s == "@1"
        || s == "1.x"
        || s == "1.*"
        || s.starts_with("1.")
        || s.starts_with("^1.")
        || s.starts_with("~1.")
    {
        return true;
    }
    if let Some(rest) = s.strip_prefix(">=") {
        let trimmed = rest.trim();
        return trimmed == "1"
            || trimmed.starts_with("1.")
            || trimmed == "0"
            || trimmed.starts_with("0.");
    }
    false
}

pub(super) fn parse_params_object(params_json: &str) -> Result<Map<String, Value>, ClientError> {
    let trimmed = params_json.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| ClientError::invalid_input(format!("invalid service params JSON: {e}")))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(ClientError::invalid_input(
            "service params JSON must be an object",
        )),
    }
}

pub(super) const fn role_lower(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Manager => "manager",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

pub(super) const fn role_pascal(role: Role) -> &'static str {
    match role {
        Role::Owner => "Owner",
        Role::Manager => "Manager",
        Role::Editor => "Editor",
        Role::Viewer => "Viewer",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DomainMemberWire {
    pub(super) user_hex: UserHex,
    pub(super) role: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DomainSnapshotWire<'a> {
    domain_hex: DomainHex,
    parent_domain_hex: Option<DomainHex>,
    owner_hex: UserHex,
    label: Option<&'a str>,
    app_tag: Option<&'a str>,
    mount_point: Option<&'a str>,
    member_count: u64,
    members: Vec<DomainMemberWire>,
    parent_access_blocked: bool,
    removed_members: Vec<UserHex>,
    crypto_ready: bool,
}

impl<'a> DomainSnapshotWire<'a> {
    pub(super) fn from_snapshot(
        info: &'a DomainInfoSnapshot,
        mount_point: Option<&'a str>,
    ) -> Self {
        Self {
            domain_hex: DomainHex(info.domain),
            parent_domain_hex: info.parent_domain.map(DomainHex),
            owner_hex: UserHex(info.owner),
            label: info.label.as_deref(),
            app_tag: info.app_tag.as_deref(),
            mount_point,
            member_count: info.member_count(),
            members: info
                .members
                .iter()
                .map(|(u, r)| DomainMemberWire {
                    user_hex: UserHex(*u),
                    role: role_lower(*r),
                })
                .collect(),
            parent_access_blocked: info.parent_access_blocked,
            removed_members: info.removed_members.iter().copied().map(UserHex).collect(),
            crypto_ready: info.crypto_ready,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AsyncCallStartedWire {
    pub(super) call_id: String,
    #[serde(rename = "async")]
    pub(super) is_async: bool,
}
