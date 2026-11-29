use std::collections::HashMap;

use space_os::runtime_services::{ClientError, model};

use super::{ClientErrorCodeDto, UnitKindDto};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceEndpointKindDto {
    Kernel,
    Userland,
}

impl From<model::ServiceEndpointKind> for ServiceEndpointKindDto {
    fn from(v: model::ServiceEndpointKind) -> Self {
        match v {
            model::ServiceEndpointKind::Kernel => Self::Kernel,
            model::ServiceEndpointKind::Userland => Self::Userland,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceTargetKindDto {
    Contract,
    Instance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceTargetInputDto {
    pub kind: ServiceTargetKindDto,
    pub contract: String,
    pub space_hex: Option<String>,
    pub instance_id: Option<String>,
}

impl TryFrom<ServiceTargetInputDto> for model::ServiceTargetInput {
    type Error = ClientError;

    fn try_from(v: ServiceTargetInputDto) -> Result<Self, Self::Error> {
        match v.kind {
            ServiceTargetKindDto::Contract => Ok(Self::Contract {
                contract: v.contract,
                space_hex: v.space_hex,
            }),
            ServiceTargetKindDto::Instance => {
                let instance_id = v.instance_id.unwrap_or_default();
                if instance_id.trim().is_empty() {
                    return Err(ClientError::invalid_input("instance_id is required"));
                }
                Ok(Self::Instance {
                    instance_id,
                    contract: v.contract,
                })
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundHandleScopeDto {
    Call,
    Connection,
}

impl From<InboundHandleScopeDto> for model::InboundHandleScopeKind {
    fn from(v: InboundHandleScopeDto) -> Self {
        match v {
            InboundHandleScopeDto::Call => Self::Call,
            InboundHandleScopeDto::Connection => Self::Connection,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceHandleAttachmentDto {
    pub path: String,
    pub writable: bool,
    pub scope: InboundHandleScopeDto,
}

impl From<ServiceHandleAttachmentDto> for model::ServiceHandleAttachmentInput {
    fn from(v: ServiceHandleAttachmentDto) -> Self {
        Self {
            path: v.path,
            writable: v.writable,
            scope: v.scope.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceInstanceInfoDto {
    pub instance_id: String,
    pub pid: u64,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub unit_kind: UnitKindDto,
    pub context_domain_hex: String,
    pub contracts: Vec<String>,
}

impl From<model::ServiceInstanceInfo> for ServiceInstanceInfoDto {
    fn from(v: model::ServiceInstanceInfo) -> Self {
        Self {
            instance_id: v.instance_id,
            pid: v.pid,
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            unit_id: v.unit_id,
            unit_kind: v.unit_kind.into(),
            context_domain_hex: v.context_domain_hex,
            contracts: v.contracts,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceProviderCandidateDto {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub package_ref_key: String,
    pub unit_id: String,
    pub unit_kind: UnitKindDto,
    pub name: HashMap<String, String>,
    pub icon_data_url: Option<String>,
    pub is_bound: bool,
}

impl From<model::ServiceProviderCandidateInfo> for ServiceProviderCandidateDto {
    fn from(v: model::ServiceProviderCandidateInfo) -> Self {
        Self {
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            package_ref_key: v.package_ref_key,
            unit_id: v.unit_id,
            unit_kind: v.unit_kind.into(),
            name: v.name.into_iter().collect(),
            icon_data_url: v.icon_data_url,
            is_bound: v.is_bound,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceFrameKindDto {
    CallChunk,
    CallReply,
    CallError,
    CallCancel,
    Emit,
    Ack,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceFrameInputDto {
    pub kind: ServiceFrameKindDto,
    pub call_id: Option<String>,
    pub event_name: Option<String>,
    pub data_json: Option<String>,
    pub binary_payload: Option<Vec<u8>>,
    pub handles: Vec<ServiceHandleAttachmentDto>,
    pub error_code: Option<ClientErrorCodeDto>,
    pub message: Option<String>,
    pub frame_count: Option<u32>,
    pub byte_count: Option<u32>,
}

impl TryFrom<ServiceFrameInputDto> for model::ServiceFrameInput {
    type Error = ClientError;

    fn try_from(v: ServiceFrameInputDto) -> Result<Self, Self::Error> {
        match v.kind {
            ServiceFrameKindDto::CallChunk => Ok(Self::CallChunk {
                call_id: v.call_id.unwrap_or_default(),
                data_json: v.data_json.unwrap_or_else(|| "null".to_owned()),
                binary_payload: v.binary_payload,
            }),
            ServiceFrameKindDto::CallReply => Ok(Self::CallReply {
                call_id: v.call_id.unwrap_or_default(),
                data_json: v.data_json.unwrap_or_else(|| "null".to_owned()),
                binary_payload: v.binary_payload,
                handles: v.handles.into_iter().map(Into::into).collect(),
            }),
            ServiceFrameKindDto::CallError => Ok(Self::CallError {
                call_id: v.call_id.unwrap_or_default(),
                error_code: v
                    .error_code
                    .map(Into::into)
                    .unwrap_or(space_os::runtime_services::ClientErrorCode::Internal),
                message: v.message.unwrap_or_else(|| "service error".to_owned()),
            }),
            ServiceFrameKindDto::CallCancel => Ok(Self::CallCancel {
                call_id: v.call_id.unwrap_or_default(),
            }),
            ServiceFrameKindDto::Emit => Ok(Self::Emit {
                event_name: v.event_name.unwrap_or_default(),
                data_json: v.data_json.unwrap_or_else(|| "null".to_owned()),
                binary_payload: v.binary_payload,
            }),
            ServiceFrameKindDto::Ack => Ok(Self::Ack {
                frame_count: v.frame_count.unwrap_or(0),
                byte_count: v.byte_count.unwrap_or(0),
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceBusDirectiveKindDto {
    EnsureProviderUnit,
    TerminateIdleWorker,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceBusDirectiveDto {
    pub kind: ServiceBusDirectiveKindDto,
    pub request_id: Option<String>,
    pub contract: Option<String>,
    pub app_id: Option<String>,
    pub source_space_hex: Option<String>,
    pub unit_id: Option<String>,
    pub unit_kind: Option<UnitKindDto>,
    pub target_space_hex: Option<String>,
    pub caller_pid: Option<u64>,
    pub caller_is_gui: Option<bool>,
    pub worker_pid: Option<u64>,
    pub reason: Option<String>,
}

impl From<model::ServiceBusDirective> for ServiceBusDirectiveDto {
    fn from(v: model::ServiceBusDirective) -> Self {
        match v {
            model::ServiceBusDirective::EnsureProviderUnit {
                request_id,
                contract,
                app_id,
                source_space_hex,
                unit_id,
                unit_kind,
                target_space_hex,
                caller_pid,
                caller_is_gui,
            } => Self {
                kind: ServiceBusDirectiveKindDto::EnsureProviderUnit,
                request_id: Some(request_id),
                contract: Some(contract),
                app_id: Some(app_id),
                source_space_hex,
                unit_id: Some(unit_id),
                unit_kind: Some(unit_kind.into()),
                target_space_hex,
                caller_pid: Some(caller_pid),
                caller_is_gui: Some(caller_is_gui),
                worker_pid: None,
                reason: None,
            },
            model::ServiceBusDirective::TerminateIdleWorker { pid, reason } => Self {
                kind: ServiceBusDirectiveKindDto::TerminateIdleWorker,
                request_id: None,
                contract: None,
                app_id: None,
                source_space_hex: None,
                unit_id: None,
                unit_kind: None,
                target_space_hex: None,
                caller_pid: None,
                caller_is_gui: None,
                worker_pid: Some(pid),
                reason: Some(reason),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceConnectionInfoDto {
    pub connection_id: String,
    pub service_id: String,
    pub endpoint_kind: ServiceEndpointKindDto,
    pub provider_pid: Option<u64>,
    pub provider_app_id: Option<String>,
}

impl From<model::ServiceConnectionInfo> for ServiceConnectionInfoDto {
    fn from(v: model::ServiceConnectionInfo) -> Self {
        Self {
            connection_id: v.connection_id,
            service_id: v.service_id,
            endpoint_kind: v.endpoint_kind.into(),
            provider_pid: v.provider_pid,
            provider_app_id: v.provider_app_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryAttachmentDto {
    pub key: String,
    pub payload: Vec<u8>,
}

impl From<model::BinaryAttachment> for BinaryAttachmentDto {
    fn from(v: model::BinaryAttachment) -> Self {
        Self {
            key: v.key,
            payload: v.payload,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingHostApprovalPromptDto {
    pub approval_id: String,
    pub contract: String,
    pub operation: String,
    pub details_json: String,
}

impl From<model::PendingHostApprovalPrompt> for PendingHostApprovalPromptDto {
    fn from(v: model::PendingHostApprovalPrompt) -> Self {
        Self {
            approval_id: v.approval_id,
            contract: v.contract,
            operation: v.operation,
            details_json: v.details_json,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceCallResponseDto {
    pub result_json: String,
    pub binary: Option<BinaryAttachmentDto>,
    pub pending_approval: Option<PendingHostApprovalPromptDto>,
}

impl From<model::ServiceCallResponse> for ServiceCallResponseDto {
    fn from(v: model::ServiceCallResponse) -> Self {
        Self {
            result_json: v.result_json,
            binary: v.binary.map(Into::into),
            pending_approval: v.pending_approval.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceEventDto {
    pub pid: u64,
    pub connection_id: String,
    pub service_id: String,
    pub event_json: String,
    pub binary_payload: Option<Vec<u8>>,
}

impl From<model::ServiceEvent> for ServiceEventDto {
    fn from(v: model::ServiceEvent) -> Self {
        Self {
            pid: v.pid,
            connection_id: v.connection_id,
            service_id: v.service_id,
            event_json: v.event_json,
            binary_payload: v.binary_payload,
        }
    }
}
