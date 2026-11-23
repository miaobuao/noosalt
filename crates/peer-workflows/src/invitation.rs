use std::collections::{BTreeMap, VecDeque};

use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, InvitationId, LocalRecordId, OperationId, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::replication::DomainInvitationV1;
use replica_kernel::repository::{RecordWrite, Repository};
use replica_kernel::{ControlStatus, GrantAudience, Kernel, SignedGrantV1, Subject};

use crate::IntentError;
use crate::store::EncryptedStore;

const INVITER_PREFIX: &[u8] = b"inviter/";
const CLAIMER_PREFIX: &[u8] = b"claimer/";
const MAX_EPHEMERAL_CHALLENGES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InviterInvitationPhase {
    Active,
    Consumed,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviterInvitationStatus {
    pub invitation: InvitationId,
    pub inviter: Subject,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub phase: InviterInvitationPhase,
    pub claimer: Option<Subject>,
    pub operation: Option<OperationId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimerInvitationPhase {
    Imported,
    Admitted,
    PendingManagementHost,
    Rejected,
}

impl WireValue for ClaimerInvitationPhase {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Imported => 0,
            Self::Admitted => 1,
            Self::PendingManagementHost => 2,
            Self::Rejected => 3,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Imported),
            1 => Ok(Self::Admitted),
            2 => Ok(Self::PendingManagementHost),
            3 => Ok(Self::Rejected),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimerInvitationStatus {
    pub invitation: InvitationId,
    pub claimer: Subject,
    pub inviter: Subject,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub phase: ClaimerInvitationPhase,
    pub host: Option<Subject>,
    pub hint_space_name: Option<String>,
    pub expires_at_unix_secs: Option<u64>,
    pub responder: Option<Subject>,
    pub responder_endpoint: Option<EndpointId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimerInvitationRecord {
    pub status: ClaimerInvitationStatus,
    pub entrypoints: Vec<(EndpointId, Vec<String>)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainGrantSummary {
    pub grant_id: InvitationId,
    pub domain: AccessDomainId,
    pub space: Option<SpaceId>,
    pub issuer: Subject,
    pub role: Role,
    pub include_history: bool,
    pub audience: GrantAudience,
    pub expires_at_unix_secs: Option<u64>,
    pub uses: u32,
    pub revoked: bool,
    pub expired: bool,
    pub exhausted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredInviterInvitation {
    pub grant: SignedGrantV1,
    pub space: Option<SpaceId>,
}

impl StoredInviterInvitation {
    pub fn locator(invitation: InvitationId) -> Vec<u8> {
        let mut out = Vec::with_capacity(INVITER_PREFIX.len() + 32);
        out.extend_from_slice(INVITER_PREFIX);
        out.extend_from_slice(invitation.as_bytes());
        out
    }

    pub fn key(
        store: &EncryptedStore<impl Repository>,
        invitation: InvitationId,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(LocalRecordPurpose::Invitation, &Self::locator(invitation))
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        let key = Self::key(store, self.grant.grant_id)?;
        store.prepare_write(key, LocalRecordPurpose::Invitation, None, self, entropy)
    }
}

impl WireValue for StoredInviterInvitation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
        match self.space {
            Some(space) => space.encode(encoder),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let grant = SignedGrantV1::decode(decoder)?;
        let space: Option<SpaceId> = decoder.optional()?;
        Ok(Self { grant, space })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StoredClaimerInvitation {
    pub invitation: DomainInvitationV1,
    pub entrypoints: Vec<(EndpointId, Vec<String>)>,
    pub hint_space_name: Option<String>,
}

impl StoredClaimerInvitation {
    pub fn locator(invitation: InvitationId) -> Vec<u8> {
        let mut out = Vec::with_capacity(CLAIMER_PREFIX.len() + 32);
        out.extend_from_slice(CLAIMER_PREFIX);
        out.extend_from_slice(invitation.as_bytes());
        out
    }

    pub fn key(
        store: &EncryptedStore<impl Repository>,
        invitation: InvitationId,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(LocalRecordPurpose::Invitation, &Self::locator(invitation))
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        let key = Self::key(store, self.invitation.invitation_id())?;
        store.prepare_write(key, LocalRecordPurpose::Invitation, None, self, entropy)
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        invitation: InvitationId,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, invitation)?;
        Ok(store
            .read::<Self>(key, LocalRecordPurpose::Invitation)?
            .map(|(value, _)| value))
    }
}

impl WireValue for StoredClaimerInvitation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.entrypoints.len() as u64);
        for (ep, addrs) in &self.entrypoints {
            encoder.array(2);
            ep.encode(encoder);
            encoder.array(addrs.len() as u64);
            for addr in addrs {
                encoder.text(addr);
            }
        }
        match &self.hint_space_name {
            Some(name) => encoder.text(name),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let entrypoints = decoder.decode_vec(|decoder| {
            decoder.array(2)?;
            let ep = EndpointId::decode(decoder)?;
            let addrs = decoder.decode_vec(|decoder| Ok(decoder.text()?.to_owned()))?;
            Ok((ep, addrs))
        })?;
        let hint_space_name = decoder.optional_text()?.map(str::to_owned);
        Ok(Self {
            invitation,
            entrypoints,
            hint_space_name,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InvitationEvent {
    CreateInviter {
        grant: Box<SignedGrantV1>,
        space: Option<SpaceId>,
    },
    ConsumeInviter {
        invitation: InvitationId,
        claimer: Subject,
        operation: OperationId,
    },
    RevokeInviter {
        invitation: InvitationId,
    },
    ImportClaimer {
        invitation: InvitationId,
        claimer: Subject,
        inviter: Subject,
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        hint_space_name: Option<String>,
        expires_at_unix_secs: Option<u64>,
    },
    RecordClaimerOutcome {
        invitation: InvitationId,
        phase: ClaimerInvitationPhase,
        host: Option<Subject>,
        responder: Option<Subject>,
        responder_endpoint: Option<EndpointId>,
    },
    DismissClaimer {
        invitation: InvitationId,
    },
}

impl WireValue for InvitationEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::CreateInviter { grant, space } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                grant.encode(encoder);
                match space {
                    Some(space) => space.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::ConsumeInviter {
                invitation,
                claimer,
                operation,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                invitation.encode(encoder);
                claimer.encode(encoder);
                operation.encode(encoder);
            }
            Self::RevokeInviter { invitation } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                invitation.encode(encoder);
            }
            Self::ImportClaimer {
                invitation,
                claimer,
                inviter,
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                hint_space_name,
                expires_at_unix_secs,
            } => {
                encoder.array(12);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                invitation.encode(encoder);
                claimer.encode(encoder);
                inviter.encode(encoder);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                match space {
                    Some(space) => space.encode(encoder),
                    None => encoder.null(),
                }
                role.encode(encoder);
                encoder.boolean(*include_history);
                match hint_space_name {
                    Some(name) => encoder.text(name),
                    None => encoder.null(),
                }
                match expires_at_unix_secs {
                    Some(ts) => encoder.unsigned(*ts),
                    None => encoder.null(),
                }
            }
            Self::RecordClaimerOutcome {
                invitation,
                phase,
                host,
                responder,
                responder_endpoint,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                invitation.encode(encoder);
                phase.encode(encoder);
                match host {
                    Some(host) => host.encode(encoder),
                    None => encoder.null(),
                }
                match responder {
                    Some(r) => r.encode(encoder),
                    None => encoder.null(),
                }
                match responder_endpoint {
                    Some(ep) => ep.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::DismissClaimer { invitation } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                invitation.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (4, 0) => Ok(Self::CreateInviter {
                grant: Box::new(SignedGrantV1::decode(decoder)?),
                space: decoder.optional()?,
            }),
            (5, 2) => Ok(Self::ConsumeInviter {
                invitation: InvitationId::decode(decoder)?,
                claimer: Subject::decode(decoder)?,
                operation: OperationId::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::RevokeInviter {
                invitation: InvitationId::decode(decoder)?,
            }),
            (12, 4) => Ok(Self::ImportClaimer {
                invitation: InvitationId::decode(decoder)?,
                claimer: Subject::decode(decoder)?,
                inviter: Subject::decode(decoder)?,
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                space: decoder.optional()?,
                role: Role::decode(decoder)?,
                include_history: decoder.boolean()?,
                hint_space_name: decoder.optional_text()?.map(str::to_owned),
                expires_at_unix_secs: decoder.optional_unsigned()?,
            }),
            (7, 5) => Ok(Self::RecordClaimerOutcome {
                invitation: InvitationId::decode(decoder)?,
                phase: ClaimerInvitationPhase::decode(decoder)?,
                host: decoder.optional()?,
                responder: decoder.optional()?,
                responder_endpoint: decoder.optional()?,
            }),
            (3, 6) => Ok(Self::DismissClaimer {
                invitation: InvitationId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InviterInvitationState {
    pub grant: SignedGrantV1,
    pub domain: AccessDomainId,
    pub role: Role,
    pub space: Option<SpaceId>,
    pub phase: InviterInvitationPhase,
    pub claimer: Option<Subject>,
    pub operation: Option<OperationId>,
}

impl InviterInvitationState {
    pub fn status(&self) -> InviterInvitationStatus {
        InviterInvitationStatus {
            invitation: self.grant.grant_id,
            inviter: self.grant.issuer.subject,
            domain: self.domain,
            space: self.space,
            role: self.role,
            phase: self.phase,
            claimer: self.claimer,
            operation: self.operation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClaimerInvitationState {
    pub invitation: InvitationId,
    pub claimer: Subject,
    pub inviter: Subject,
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub phase: ClaimerInvitationPhase,
    pub host: Option<Subject>,
    pub hint_space_name: Option<String>,
    pub expires_at_unix_secs: Option<u64>,
    pub responder: Option<Subject>,
    pub responder_endpoint: Option<EndpointId>,
    pub dismissed: bool,
}

impl ClaimerInvitationState {
    pub fn status(&self) -> ClaimerInvitationStatus {
        ClaimerInvitationStatus {
            invitation: self.invitation,
            claimer: self.claimer,
            inviter: self.inviter,
            domain: self.domain,
            space: self.space,
            role: self.role,
            include_history: self.include_history,
            phase: self.phase,
            host: self.host,
            hint_space_name: self.hint_space_name.clone(),
            expires_at_unix_secs: self.expires_at_unix_secs,
            responder: self.responder,
            responder_endpoint: self.responder_endpoint,
        }
    }
}

type ChallengeKey = (InvitationId, EndpointId, [u8; 32]);

#[derive(Default)]
pub(crate) struct InvitationIndex {
    inviter: BTreeMap<InvitationId, InviterInvitationState>,
    claimer: BTreeMap<InvitationId, ClaimerInvitationState>,
    ephemeral_challenges: BTreeMap<ChallengeKey, (SignedGrantV1, [u8; 32])>,
    ephemeral_order: VecDeque<ChallengeKey>,
}

impl InvitationIndex {
    pub fn apply(&mut self, event: &InvitationEvent, kernel: &Kernel) -> Result<(), IntentError> {
        match event {
            InvitationEvent::CreateInviter { grant, space } => {
                if self.inviter.contains_key(&grant.grant_id) {
                    return Err(IntentError::InvitationConflict);
                }
                let Some(admit) = grant.admit_member() else {
                    return Err(IntentError::InvalidInvitation);
                };
                if admit.role == Role::Owner
                    || space.is_some_and(|s| s.default_domain() != admit.domain)
                {
                    return Err(IntentError::InvalidInvitation);
                }
                let identity = kernel.identity(grant.issuer.subject.user)?;
                if identity.status() == ControlStatus::Fork {
                    return Err(IntentError::InvalidInvitation);
                }
                identity.current_device(grant.issuer.subject.device)?;
                let authority = kernel.authority(admit.domain)?;
                if authority.domain_index_binding().genesis != admit.domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                let inviter_role = authority
                    .member_role(grant.issuer.subject.user)?
                    .ok_or(IntentError::InvalidInvitation)?;
                if !inviter_role.can_manage(admit.role) {
                    return Err(IntentError::InvalidInvitation);
                }
                self.inviter.insert(
                    grant.grant_id,
                    InviterInvitationState {
                        grant: (**grant).clone(),
                        domain: admit.domain,
                        role: admit.role,
                        space: *space,
                        phase: InviterInvitationPhase::Active,
                        claimer: None,
                        operation: None,
                    },
                );
            }
            InvitationEvent::ConsumeInviter {
                invitation,
                claimer,
                operation,
            } => {
                if let Some(state) = self.inviter.get_mut(invitation) {
                    if state.phase == InviterInvitationPhase::Revoked {
                        return Err(IntentError::InvitationRevoked);
                    }
                    kernel.identity(claimer.user)?;
                    if !state
                        .grant
                        .admit_member()
                        .is_some_and(|a| a.audience.is_open())
                    {
                        state.phase = InviterInvitationPhase::Consumed;
                    }
                    state.claimer = Some(*claimer);
                    state.operation = Some(*operation);
                }
            }
            InvitationEvent::RevokeInviter { invitation } => {
                if let Some(state) = self.inviter.get_mut(invitation) {
                    state.phase = InviterInvitationPhase::Revoked;
                }
            }
            InvitationEvent::ImportClaimer {
                invitation,
                claimer,
                inviter,
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                hint_space_name,
                expires_at_unix_secs,
            } => {
                if self.claimer.contains_key(invitation) {
                    return Err(IntentError::InvitationConflict);
                }
                if *role == Role::Owner || space.is_some_and(|s| s.default_domain() != *domain) {
                    return Err(IntentError::InvalidInvitation);
                }
                kernel
                    .identity(claimer.user)?
                    .current_device(claimer.device)?;
                self.claimer.insert(
                    *invitation,
                    ClaimerInvitationState {
                        invitation: *invitation,
                        claimer: *claimer,
                        inviter: *inviter,
                        domain: *domain,
                        domain_genesis: *domain_genesis,
                        space: *space,
                        role: *role,
                        include_history: *include_history,
                        phase: ClaimerInvitationPhase::Imported,
                        host: None,
                        hint_space_name: hint_space_name.clone(),
                        expires_at_unix_secs: *expires_at_unix_secs,
                        responder: None,
                        responder_endpoint: None,
                        dismissed: false,
                    },
                );
            }
            InvitationEvent::RecordClaimerOutcome {
                invitation,
                phase,
                host,
                responder,
                responder_endpoint,
            } => {
                let state = self
                    .claimer
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                state.phase = *phase;
                state.host = *host;
                state.responder = *responder;
                state.responder_endpoint = *responder_endpoint;
                state.dismissed = false;
            }
            InvitationEvent::DismissClaimer { invitation } => {
                let state = self
                    .claimer
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                state.dismissed = true;
            }
        }
        Ok(())
    }

    pub fn get_inviter(&self, invitation: InvitationId) -> Option<&InviterInvitationState> {
        self.inviter.get(&invitation)
    }

    pub fn inviter_entries(&self) -> impl Iterator<Item = &InviterInvitationState> {
        self.inviter.values()
    }

    pub fn get_claimer(&self, invitation: InvitationId) -> Option<&ClaimerInvitationState> {
        self.claimer.get(&invitation)
    }

    pub fn claimer_entries(&self) -> impl Iterator<Item = &ClaimerInvitationState> {
        self.claimer.values()
    }

    pub fn insert_ephemeral_challenge(
        &mut self,
        key: ChallengeKey,
        grant: SignedGrantV1,
        responder_challenge: [u8; 32],
    ) {
        if let Some(existing) = self.ephemeral_challenges.get(&key) {
            let _ = existing;
            return;
        }
        while self.ephemeral_order.len() >= MAX_EPHEMERAL_CHALLENGES {
            if let Some(old) = self.ephemeral_order.pop_front() {
                self.ephemeral_challenges.remove(&old);
            }
        }
        self.ephemeral_order.push_back(key);
        self.ephemeral_challenges
            .insert(key, (grant, responder_challenge));
    }

    pub fn take_ephemeral_challenge(
        &mut self,
        key: &ChallengeKey,
    ) -> Option<(SignedGrantV1, [u8; 32])> {
        self.ephemeral_challenges.remove(key)
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.inviter.len() as u64);
        for state in self.inviter.values() {
            encoder.array(5);
            state.grant.encode(encoder);
            match state.space {
                Some(space) => space.encode(encoder),
                None => encoder.null(),
            }
            encoder.unsigned(match state.phase {
                InviterInvitationPhase::Active => 0,
                InviterInvitationPhase::Consumed => 1,
                InviterInvitationPhase::Revoked => 2,
            });
            match state.claimer {
                Some(claimer) => claimer.encode(encoder),
                None => encoder.null(),
            }
            match state.operation {
                Some(op) => op.encode(encoder),
                None => encoder.null(),
            }
        }
        encoder.array(self.claimer.len() as u64);
        for state in self.claimer.values() {
            encoder.array(15);
            state.invitation.encode(encoder);
            state.claimer.encode(encoder);
            state.inviter.encode(encoder);
            state.domain.encode(encoder);
            state.domain_genesis.encode(encoder);
            match state.space {
                Some(space) => space.encode(encoder),
                None => encoder.null(),
            }
            state.role.encode(encoder);
            encoder.boolean(state.include_history);
            state.phase.encode(encoder);
            match state.host {
                Some(host) => host.encode(encoder),
                None => encoder.null(),
            }
            match &state.hint_space_name {
                Some(name) => encoder.text(name),
                None => encoder.null(),
            }
            match state.expires_at_unix_secs {
                Some(ts) => encoder.unsigned(ts),
                None => encoder.null(),
            }
            match state.responder {
                Some(r) => r.encode(encoder),
                None => encoder.null(),
            }
            match state.responder_endpoint {
                Some(ep) => ep.encode(encoder),
                None => encoder.null(),
            }
            encoder.boolean(state.dismissed);
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let inviter_count = decoder.array_len()?;
        let mut inviter = BTreeMap::new();
        for _ in 0..inviter_count {
            decoder.array(5)?;
            let grant = SignedGrantV1::decode(decoder)?;
            let Some(admit) = grant.admit_member() else {
                return Err(DecodeError::InvalidValue);
            };
            let domain = admit.domain;
            let role = admit.role;
            let space: Option<SpaceId> = decoder.optional()?;
            let phase = match decoder.unsigned()? {
                0 => InviterInvitationPhase::Active,
                1 => InviterInvitationPhase::Consumed,
                2 => InviterInvitationPhase::Revoked,
                _ => return Err(DecodeError::UnsupportedProfile),
            };
            let claimer: Option<Subject> = decoder.optional()?;
            let operation: Option<OperationId> = decoder.optional()?;
            let id = grant.grant_id;
            if inviter
                .insert(
                    id,
                    InviterInvitationState {
                        grant,
                        domain,
                        role,
                        space,
                        phase,
                        claimer,
                        operation,
                    },
                )
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        let claimer_count = decoder.bounded_array_len()?;
        let mut claimer = BTreeMap::new();
        for _ in 0..claimer_count {
            decoder.array(15)?;
            let invitation = InvitationId::decode(decoder)?;
            let claimer_subject = Subject::decode(decoder)?;
            let inviter_subject = Subject::decode(decoder)?;
            let domain = AccessDomainId::decode(decoder)?;
            let domain_genesis = DomainControlId::decode(decoder)?;
            let space: Option<SpaceId> = decoder.optional()?;
            let role = Role::decode(decoder)?;
            let include_history = decoder.boolean()?;
            let phase = ClaimerInvitationPhase::decode(decoder)?;
            let host: Option<Subject> = decoder.optional()?;
            let hint_space_name = decoder.optional_text()?.map(str::to_owned);
            let expires_at_unix_secs = decoder.optional_unsigned()?;
            let responder: Option<Subject> = decoder.optional()?;
            let responder_endpoint: Option<EndpointId> = decoder.optional()?;
            let dismissed = decoder.boolean()?;
            if claimer
                .insert(
                    invitation,
                    ClaimerInvitationState {
                        invitation,
                        claimer: claimer_subject,
                        inviter: inviter_subject,
                        domain,
                        domain_genesis,
                        space,
                        role,
                        include_history,
                        phase,
                        host,
                        hint_space_name,
                        expires_at_unix_secs,
                        responder,
                        responder_endpoint,
                        dismissed,
                    },
                )
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        Ok(Self {
            inviter,
            claimer,
            ephemeral_challenges: BTreeMap::new(),
            ephemeral_order: VecDeque::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_crypto::CeremonySecret;
    use protocol_types::{
        DeviceId, DeviceRef, Ed25519Signature, ObjectId, ProtocolProfileId, UserControlId, UserId,
    };
    use replica_kernel::GrantAction;

    const CRAFTED_GIANT_ARRAY_LENS: [u64; 3] = [u64::MAX, 1_000_000_000, (1_u64 << 32) + 1];

    fn sample_invitation() -> DomainInvitationV1 {
        let secret = CeremonySecret::from_bytes([0x42; 32]);
        let domain = AccessDomainId::from_bytes([0x11; 32]);
        let domain_genesis = DomainControlId::from_object_id(ObjectId::from_bytes([0x22; 32]));
        let issuer = DeviceRef {
            subject: Subject {
                user: UserId::from_bytes([0x33; 32]),
                device: DeviceId::from_bytes([0x44; 32]),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([0x55; 32])),
        };
        let grant = SignedGrantV1 {
            grant_id: secret.invitation_id(),
            protocol_profile: ProtocolProfileId::from_bytes([0x66; 32]),
            issuer,
            ticket_public_key: secret.ticket_public_key(),
            expires_at_unix_secs: None,
            action: GrantAction::AdmitMember {
                domain,
                domain_genesis,
                space: None,
                role: Role::Editor,
                include_history: false,
                audience: GrantAudience::Open { max_uses: None },
            },
            signature: Ed25519Signature::from_bytes([0x77; 64]),
        };
        DomainInvitationV1 {
            grant,
            secret,
            issuer_endpoint: EndpointId::from_bytes([0x88; 32]),
            issuer_controls: Vec::new(),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn stored_claimer_invitation_decode_rejects_giant_array_lengths_without_oom() {
        let invitation = sample_invitation();
        for declared_len in CRAFTED_GIANT_ARRAY_LENS {
            // Craft giant entrypoints outer array length.
            let mut enc = Encoder::default();
            enc.array(4);
            SchemaVersion.encode(&mut enc);
            invitation.encode(&mut enc);
            enc.array(declared_len);
            assert_eq!(
                StoredClaimerInvitation::from_canonical_bytes(&enc.into_bytes()),
                Err(DecodeError::Truncated)
            );

            // Craft giant nested addrs array length inside first entrypoint.
            let mut enc = Encoder::default();
            enc.array(4);
            SchemaVersion.encode(&mut enc);
            invitation.encode(&mut enc);
            enc.array(1);
            enc.array(2);
            EndpointId::from_bytes([0x99; 32]).encode(&mut enc);
            enc.array(declared_len);
            assert_eq!(
                StoredClaimerInvitation::from_canonical_bytes(&enc.into_bytes()),
                Err(DecodeError::Truncated)
            );
        }
    }
}
