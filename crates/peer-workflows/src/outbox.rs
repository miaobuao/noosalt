use std::collections::BTreeMap;

use protocol_types::blind_mailbox::MAX_MANAGEMENT_DECISION_REASON_BYTES;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::{
    AccessDomainId, DeviceRef, GroupId, IdentityProfileId, IntentNonce, InvitationId, OperationId,
    ProtocolProfileId, UserId,
};
use replica_kernel::SignedGrantV1;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::{ControlStatus, Kernel, RuleError, SignedRequest, Subject};

use crate::IntentError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboxIntent {
    UserChanges {
        profile: IdentityProfileId,
        changes: DeviceChanges,
    },
    DomainMember {
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        user: UserId,
        role: Option<Role>,
        grant_prior_history: bool,
    },
    DomainSeal {
        domain: AccessDomainId,
    },
    DomainGrantAdmission {
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        grant: Box<SignedGrantV1>,
        user: UserId,
    },
    DomainRevokeGrant {
        domain: AccessDomainId,
        grant_id: InvitationId,
    },
    DomainSetGroupMember {
        domain: AccessDomainId,
        group: GroupId,
        user: UserId,
        active: bool,
    },
    DomainRevokeWriteGrant {
        domain: AccessDomainId,
        grant: InvitationId,
    },
}

impl OutboxIntent {
    pub fn scope_for(&self, requester: Subject) -> ControlScope {
        match self {
            Self::UserChanges { .. } => ControlScope::User(requester.user),
            Self::DomainMember { domain, .. }
            | Self::DomainSeal { domain }
            | Self::DomainGrantAdmission { domain, .. }
            | Self::DomainRevokeGrant { domain, .. }
            | Self::DomainSetGroupMember { domain, .. }
            | Self::DomainRevokeWriteGrant { domain, .. } => ControlScope::Domain(*domain),
        }
    }

    pub(crate) fn is_satisfied(&self, kernel: &Kernel, requester: Subject) -> bool {
        match self {
            Self::UserChanges { changes, .. } => {
                let Ok(identity) = kernel.identity(requester.user) else {
                    return false;
                };
                if identity.status() == ControlStatus::Fork {
                    return false;
                }
                let enrolled_ok = changes
                    .enroll
                    .iter()
                    .all(|reg| identity.current_device(reg.subject.device).is_ok());
                let retired_ok = changes.retire.as_slice().iter().all(|device| {
                    matches!(
                        identity.current_device(*device),
                        Err(RuleError::DeviceRetired)
                    )
                });
                let manager_ok = changes.next_manager.as_ref().is_none_or(|mgr| {
                    identity
                        .manager()
                        .is_ok_and(|cur| cur.host == mgr.host && cur.term == mgr.term)
                });
                enrolled_ok && retired_ok && manager_ok
            }
            Self::DomainMember {
                domain, user, role, ..
            } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                if authority.status() != ControlStatus::Ready {
                    return false;
                }
                authority
                    .member_role(*user)
                    .is_ok_and(|existing| existing == *role)
            }
            Self::DomainSeal { domain } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                authority.status() == ControlStatus::Ready
            }
            Self::DomainGrantAdmission { domain, user, .. } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                if authority.status() != ControlStatus::Ready {
                    return false;
                }
                authority
                    .member_role(*user)
                    .is_ok_and(|existing| existing.is_some())
            }
            Self::DomainRevokeGrant { domain, grant_id } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                if authority.status() != ControlStatus::Ready {
                    return false;
                }
                authority.is_grant_revoked(*grant_id).unwrap_or(false)
            }
            Self::DomainSetGroupMember {
                domain,
                group,
                user,
                active,
            } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                if authority.status() != ControlStatus::Ready {
                    return false;
                }
                authority
                    .is_group_member(*group, *user)
                    .is_ok_and(|cur| cur == *active)
            }
            Self::DomainRevokeWriteGrant { domain, grant } => {
                let Ok(authority) = kernel.authority(*domain) else {
                    return false;
                };
                if authority.status() != ControlStatus::Ready {
                    return false;
                }
                authority.is_write_grant_revoked(*grant).unwrap_or(false)
            }
        }
    }
}

impl WireValue for OutboxIntent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::UserChanges { profile, changes } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                profile.encode(encoder);
                changes.encode(encoder);
            }
            Self::DomainMember {
                domain,
                profile,
                user,
                role,
                grant_prior_history,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                domain.encode(encoder);
                profile.encode(encoder);
                user.encode(encoder);
                match role {
                    Some(role) => role.encode(encoder),
                    None => encoder.null(),
                }
                encoder.boolean(*grant_prior_history);
            }
            Self::DomainSeal { domain } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                domain.encode(encoder);
            }
            Self::DomainGrantAdmission {
                domain,
                profile,
                grant,
                user,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                domain.encode(encoder);
                profile.encode(encoder);
                grant.encode(encoder);
                user.encode(encoder);
            }
            Self::DomainRevokeGrant { domain, grant_id } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                domain.encode(encoder);
                grant_id.encode(encoder);
            }
            Self::DomainSetGroupMember {
                domain,
                group,
                user,
                active,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                domain.encode(encoder);
                group.encode(encoder);
                user.encode(encoder);
                encoder.boolean(*active);
            }
            Self::DomainRevokeWriteGrant { domain, grant } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                domain.encode(encoder);
                grant.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (4, 0) => Ok(Self::UserChanges {
                profile: IdentityProfileId::decode(decoder)?,
                changes: DeviceChanges::decode(decoder)?,
            }),
            (7, 1) => {
                let domain = AccessDomainId::decode(decoder)?;
                let profile = ProtocolProfileId::decode(decoder)?;
                let user = UserId::decode(decoder)?;
                let role: Option<Role> = decoder.optional()?;
                if role == Some(Role::Owner) {
                    return Err(DecodeError::InvalidValue);
                }
                let grant_prior_history = decoder.boolean()?;
                Ok(Self::DomainMember {
                    domain,
                    profile,
                    user,
                    role,
                    grant_prior_history,
                })
            }
            (3, 2) => Ok(Self::DomainSeal {
                domain: AccessDomainId::decode(decoder)?,
            }),
            (6, 3) => Ok(Self::DomainGrantAdmission {
                domain: AccessDomainId::decode(decoder)?,
                profile: ProtocolProfileId::decode(decoder)?,
                grant: Box::new(SignedGrantV1::decode(decoder)?),
                user: UserId::decode(decoder)?,
            }),
            (4, 4) => Ok(Self::DomainRevokeGrant {
                domain: AccessDomainId::decode(decoder)?,
                grant_id: InvitationId::decode(decoder)?,
            }),
            (6, 5) => Ok(Self::DomainSetGroupMember {
                domain: AccessDomainId::decode(decoder)?,
                group: GroupId::decode(decoder)?,
                user: UserId::decode(decoder)?,
                active: decoder.boolean()?,
            }),
            (4, 6) => Ok(Self::DomainRevokeWriteGrant {
                domain: AccessDomainId::decode(decoder)?,
                grant: InvitationId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboxPhase {
    Prepared,
    NeedsResync,
    Completed,
    FailedClosed,
    Rejected(String),
}

impl OutboxPhase {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::FailedClosed | Self::Rejected(_)
        )
    }
}

impl WireValue for OutboxPhase {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Prepared => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::NeedsResync => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::Completed => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::FailedClosed => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
            }
            Self::Rejected(reason) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Prepared),
            (2, 1) => Ok(Self::NeedsResync),
            (2, 2) => Ok(Self::Completed),
            (2, 3) => Ok(Self::FailedClosed),
            (3, 4) => {
                let reason = decoder.text()?;
                if reason.is_empty() || reason.len() > MAX_MANAGEMENT_DECISION_REASON_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Rejected(reason.to_owned()))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboxRequest {
    User(Box<SignedRequest<DeviceChanges>>),
    Domain(Box<SignedRequest<DomainProposal>>),
}

impl OutboxRequest {
    pub fn scope(&self) -> ControlScope {
        match self {
            Self::User(req) => req.body.scope,
            Self::Domain(req) => req.body.scope,
        }
    }

    pub fn requester_ref(&self) -> DeviceRef {
        match self {
            Self::User(req) => req.body.requester,
            Self::Domain(req) => req.body.requester,
        }
    }

    pub fn nonce(&self) -> IntentNonce {
        match self {
            Self::User(req) => req.body.nonce,
            Self::Domain(req) => req.body.nonce,
        }
    }
}

impl WireValue for OutboxRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::User(req) => {
                encoder.unsigned(0);
                req.encode(encoder);
            }
            Self::Domain(req) => {
                encoder.unsigned(1);
                req.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let req = SignedRequest::<DeviceChanges>::decode(decoder)?;
                if !matches!(req.body.scope, ControlScope::User(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::User(Box::new(req)))
            }
            1 => {
                let req = SignedRequest::<DomainProposal>::decode(decoder)?;
                if !matches!(req.body.scope, ControlScope::Domain(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Domain(Box::new(req)))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxStatus {
    pub id: OperationId,
    pub scope: ControlScope,
    pub phase: OutboxPhase,
    pub revisions: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboxExecution<T> {
    Executed(T),
    Queued(OutboxStatus),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OutboxEntry {
    pub id: OperationId,
    pub requester: Subject,
    pub intent: OutboxIntent,
    pub nonce: IntentNonce,
    pub request: OutboxRequest,
    pub phase: OutboxPhase,
    pub revisions: u64,
}

impl OutboxEntry {
    pub fn status(&self) -> OutboxStatus {
        OutboxStatus {
            id: self.id,
            scope: self.intent.scope_for(self.requester),
            phase: self.phase.clone(),
            revisions: self.revisions,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum OutboxEvent {
    Enqueue {
        id: OperationId,
        requester: Subject,
        intent: Box<OutboxIntent>,
        nonce: IntentNonce,
        request: OutboxRequest,
    },
    Rebase {
        id: OperationId,
        request: OutboxRequest,
    },
    MarkNeedsResync {
        id: OperationId,
    },
    Complete {
        id: OperationId,
    },
    FailClosed {
        id: OperationId,
    },
    Reject {
        id: OperationId,
        reason: String,
    },
}

impl WireValue for OutboxEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Enqueue {
                id,
                requester,
                intent,
                nonce,
                request,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                id.encode(encoder);
                requester.encode(encoder);
                intent.encode(encoder);
                nonce.encode(encoder);
                request.encode(encoder);
            }
            Self::Rebase { id, request } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                id.encode(encoder);
                request.encode(encoder);
            }
            Self::MarkNeedsResync { id } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                id.encode(encoder);
            }
            Self::Complete { id } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                id.encode(encoder);
            }
            Self::FailClosed { id } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                id.encode(encoder);
            }
            Self::Reject { id, reason } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                id.encode(encoder);
                encoder.text(reason);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (7, 0) => Ok(Self::Enqueue {
                id: OperationId::decode(decoder)?,
                requester: Subject::decode(decoder)?,
                intent: Box::new(OutboxIntent::decode(decoder)?),
                nonce: IntentNonce::decode(decoder)?,
                request: OutboxRequest::decode(decoder)?,
            }),
            (4, 1) => Ok(Self::Rebase {
                id: OperationId::decode(decoder)?,
                request: OutboxRequest::decode(decoder)?,
            }),
            (3, 2) => Ok(Self::MarkNeedsResync {
                id: OperationId::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::Complete {
                id: OperationId::decode(decoder)?,
            }),
            (3, 4) => Ok(Self::FailClosed {
                id: OperationId::decode(decoder)?,
            }),
            (4, 5) => {
                let id = OperationId::decode(decoder)?;
                let reason = decoder.text()?;
                if reason.is_empty() || reason.len() > MAX_MANAGEMENT_DECISION_REASON_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Reject {
                    id,
                    reason: reason.to_owned(),
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Default)]
pub(crate) struct ManagementOutboxIndex {
    entries: BTreeMap<OperationId, OutboxEntry>,
}

impl ManagementOutboxIndex {
    pub fn apply(&mut self, event: &OutboxEvent, kernel: &Kernel) -> Result<(), IntentError> {
        match event {
            OutboxEvent::Enqueue {
                id,
                requester,
                intent,
                nonce,
                request,
            } => {
                if self.entries.contains_key(id) {
                    return Err(IntentError::OutboxOperationConflict);
                }
                if request.scope() != intent.scope_for(*requester)
                    || request.requester_ref().subject != *requester
                    || request.nonce() != *nonce
                {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                Self::check_request_matches_intent(intent, request)?;
                kernel
                    .identity(requester.user)?
                    .historical_device(request.requester_ref())?;
                self.entries.insert(
                    *id,
                    OutboxEntry {
                        id: *id,
                        requester: *requester,
                        intent: (**intent).clone(),
                        nonce: *nonce,
                        request: request.clone(),
                        phase: OutboxPhase::Prepared,
                        revisions: 1,
                    },
                );
            }
            OutboxEvent::Rebase { id, request } => {
                let entry = self
                    .entries
                    .get_mut(id)
                    .ok_or(IntentError::UnknownOutboxOperation)?;
                if entry.phase.is_terminal() {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                if request.scope() != entry.intent.scope_for(entry.requester)
                    || request.requester_ref().subject != entry.requester
                    || request.nonce() != entry.nonce
                {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                Self::check_request_matches_intent(&entry.intent, request)?;
                kernel
                    .identity(entry.requester.user)?
                    .historical_device(request.requester_ref())?;
                entry.request = request.clone();
                entry.phase = OutboxPhase::Prepared;
                entry.revisions = entry
                    .revisions
                    .checked_add(1)
                    .ok_or(IntentError::InvalidOutboxOperation)?;
            }
            OutboxEvent::MarkNeedsResync { id } => {
                let entry = self
                    .entries
                    .get_mut(id)
                    .ok_or(IntentError::UnknownOutboxOperation)?;
                if entry.phase.is_terminal() {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                entry.phase = OutboxPhase::NeedsResync;
            }
            OutboxEvent::Complete { id } => {
                let entry = self
                    .entries
                    .get_mut(id)
                    .ok_or(IntentError::UnknownOutboxOperation)?;
                if matches!(
                    entry.phase,
                    OutboxPhase::FailedClosed | OutboxPhase::Rejected(_)
                ) {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                entry.phase = OutboxPhase::Completed;
            }
            OutboxEvent::FailClosed { id } => {
                let entry = self
                    .entries
                    .get_mut(id)
                    .ok_or(IntentError::UnknownOutboxOperation)?;
                if matches!(
                    entry.phase,
                    OutboxPhase::Completed | OutboxPhase::Rejected(_)
                ) {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                entry.phase = OutboxPhase::FailedClosed;
            }
            OutboxEvent::Reject { id, reason } => {
                if reason.is_empty() || reason.len() > MAX_MANAGEMENT_DECISION_REASON_BYTES {
                    return Err(IntentError::InvalidOutboxOperation);
                }
                let entry = self
                    .entries
                    .get_mut(id)
                    .ok_or(IntentError::UnknownOutboxOperation)?;
                match &entry.phase {
                    OutboxPhase::Completed | OutboxPhase::FailedClosed => {
                        return Err(IntentError::InvalidOutboxOperation);
                    }
                    OutboxPhase::Rejected(existing) if existing != reason => {
                        return Err(IntentError::OutboxOperationConflict);
                    }
                    OutboxPhase::Rejected(_) => {}
                    OutboxPhase::Prepared | OutboxPhase::NeedsResync => {
                        entry.phase = OutboxPhase::Rejected(reason.clone());
                    }
                }
            }
        }
        Ok(())
    }

    fn check_request_matches_intent(
        intent: &OutboxIntent,
        request: &OutboxRequest,
    ) -> Result<(), IntentError> {
        match (intent, request) {
            (OutboxIntent::UserChanges { changes, .. }, OutboxRequest::User(req))
                if &req.body.action == changes =>
            {
                Ok(())
            }
            (OutboxIntent::DomainMember { user, role, .. }, OutboxRequest::Domain(req))
                if req.body.action.change
                    == (DomainChange::SetMember {
                        user: *user,
                        role: *role,
                    }) =>
            {
                Ok(())
            }
            (OutboxIntent::DomainSeal { .. }, OutboxRequest::Domain(req))
                if req.body.action.change == DomainChange::Seal =>
            {
                Ok(())
            }
            (
                OutboxIntent::DomainGrantAdmission { grant, user, .. },
                OutboxRequest::Domain(req),
            ) if matches!(
                &req.body.action.change,
                DomainChange::AdmitMemberWithGrant {
                    grant: req_grant,
                    user: req_user,
                    ..
                } if req_grant.as_ref() == grant.as_ref() && req_user == user
            ) =>
            {
                Ok(())
            }
            (OutboxIntent::DomainRevokeGrant { grant_id, .. }, OutboxRequest::Domain(req))
                if req.body.action.change
                    == DomainChange::RevokeGrant {
                        grant_id: *grant_id,
                    } =>
            {
                Ok(())
            }
            (
                OutboxIntent::DomainSetGroupMember {
                    group,
                    user,
                    active,
                    ..
                },
                OutboxRequest::Domain(req),
            ) if req.body.action.change
                == DomainChange::SetGroupMember {
                    group: *group,
                    user: *user,
                    active: *active,
                } =>
            {
                Ok(())
            }
            (OutboxIntent::DomainRevokeWriteGrant { grant, .. }, OutboxRequest::Domain(req))
                if req.body.action.change == DomainChange::RevokeWriteGrant { grant: *grant } =>
            {
                Ok(())
            }
            _ => Err(IntentError::InvalidOutboxOperation),
        }
    }

    pub fn get(&self, id: OperationId) -> Option<&OutboxEntry> {
        self.entries.get(&id)
    }

    pub fn status(&self, id: OperationId) -> Option<OutboxStatus> {
        self.entries.get(&id).map(OutboxEntry::status)
    }

    pub fn pending_ids(&self, scope: Option<ControlScope>) -> Vec<OperationId> {
        self.entries
            .values()
            .filter(|entry| {
                !entry.phase.is_terminal()
                    && scope
                        .is_none_or(|expected| expected == entry.intent.scope_for(entry.requester))
            })
            .map(|entry| entry.id)
            .collect()
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(self.entries.len() as u64);
        for entry in self.entries.values() {
            encoder.array(8);
            SchemaVersion.encode(encoder);
            entry.id.encode(encoder);
            entry.requester.encode(encoder);
            entry.intent.encode(encoder);
            entry.nonce.encode(encoder);
            entry.request.encode(encoder);
            entry.phase.encode(encoder);
            encoder.unsigned(entry.revisions);
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let count = decoder.array_len()?;
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            decoder.array(8)?;
            SchemaVersion::decode(decoder)?;
            let id = OperationId::decode(decoder)?;
            let requester = Subject::decode(decoder)?;
            let intent = OutboxIntent::decode(decoder)?;
            let nonce = IntentNonce::decode(decoder)?;
            let request = OutboxRequest::decode(decoder)?;
            let phase = OutboxPhase::decode(decoder)?;
            let revisions = decoder.unsigned()?;
            if revisions == 0
                || request.scope() != intent.scope_for(requester)
                || request.requester_ref().subject != requester
                || request.nonce() != nonce
                || Self::check_request_matches_intent(&intent, &request).is_err()
            {
                return Err(DecodeError::InvalidValue);
            }
            if entries
                .insert(
                    id,
                    OutboxEntry {
                        id,
                        requester,
                        intent,
                        nonce,
                        request,
                        phase,
                        revisions,
                    },
                )
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        Ok(Self { entries })
    }
}
