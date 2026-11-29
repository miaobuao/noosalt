use space_os::runtime_services::model;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceConnectionInfoDto {
    pub connection_id: String,
    pub service_id: String,
}

impl From<model::ServiceConnectionInfo> for ServiceConnectionInfoDto {
    fn from(v: model::ServiceConnectionInfo) -> Self {
        Self {
            connection_id: v.connection_id,
            service_id: v.service_id,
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
