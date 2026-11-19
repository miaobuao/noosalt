use std::collections::BTreeMap;

use protocol_crypto::{CeremonySecret, EntropySource};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, InvitationId, LocalRecordId, OperationId,
    ProtocolProfileId, SpaceId, UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::replication::DomainInvitationV1;
use replica_kernel::repository::{RecordWrite, Repository};
use replica_kernel::{ControlStatus, Kernel, Subject};
use zeroize::{Zeroize, Zeroizing};

use crate::IntentError;
use crate::store::EncryptedStore;

const INVITER_PREFIX: &[u8] = b"inviter/";
const CLAIMER_PREFIX: &[u8] = b"claimer/";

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
}

pub(crate) struct StoredInviterInvitation {
    pub invitation: InvitationId,
    pub secret_bytes: Zeroizing<[u8; 32]>,
    pub protocol_profile: ProtocolProfileId,
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub expected_user: Option<UserId>,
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

    pub fn secret(&self) -> CeremonySecret {
        CeremonySecret::from_bytes(*self.secret_bytes)
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        let key = Self::key(store, self.invitation)?;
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

impl WireValue for StoredInviterInvitation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.bytes(&*self.secret_bytes);
        self.protocol_profile.encode(encoder);
        self.domain.encode(encoder);
        self.domain_genesis.encode(encoder);
        match self.space {
            Some(space) => space.encode(encoder),
            None => encoder.null(),
        }
        self.role.encode(encoder);
        encoder.boolean(self.include_history);
        match self.expected_user {
            Some(user) => user.encode(encoder),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        SchemaVersion::decode(decoder)?;
        let invitation = InvitationId::decode(decoder)?;
        let mut raw = decoder.fixed_bytes::<32>()?;
        let secret = CeremonySecret::from_bytes(raw);
        let ok = secret.invitation_id() == invitation;
        if !ok {
            raw.zeroize();
            return Err(DecodeError::InvalidValue);
        }
        let protocol_profile = ProtocolProfileId::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let domain_genesis = DomainControlId::decode(decoder)?;
        let space: Option<SpaceId> = decoder.optional()?;
        if space.is_some_and(|s| s.default_domain() != domain) {
            raw.zeroize();
            return Err(DecodeError::InvalidValue);
        }
        let role = Role::decode(decoder)?;
        if role == Role::Owner {
            raw.zeroize();
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            invitation,
            secret_bytes: Zeroizing::new(raw),
            protocol_profile,
            domain,
            domain_genesis,
            space,
            role,
            include_history: decoder.boolean()?,
            expected_user: decoder.optional()?,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StoredClaimerInvitation {
    pub invitation: DomainInvitationV1,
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
        let key = Self::key(store, self.invitation.invitation)?;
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
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            invitation: DomainInvitationV1::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InvitationEvent {
    CreateInviter {
        invitation: InvitationId,
        inviter: Subject,
        protocol_profile: ProtocolProfileId,
        domain: AccessDomainId,
        domain_genesis: DomainControlId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        expected_user: Option<UserId>,
    },
    ChallengeInviter {
        invitation: InvitationId,
        claimer_endpoint: EndpointId,
        claimer_challenge: [u8; 32],
        inviter_challenge: [u8; 32],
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
    },
    RecordClaimerOutcome {
        invitation: InvitationId,
        phase: ClaimerInvitationPhase,
        host: Option<Subject>,
    },
}

impl WireValue for InvitationEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::CreateInviter {
                invitation,
                inviter,
                protocol_profile,
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                expected_user,
            } => {
                encoder.array(11);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                invitation.encode(encoder);
                inviter.encode(encoder);
                protocol_profile.encode(encoder);
                domain.encode(encoder);
                domain_genesis.encode(encoder);
                match space {
                    Some(space) => space.encode(encoder),
                    None => encoder.null(),
                }
                role.encode(encoder);
                encoder.boolean(*include_history);
                match expected_user {
                    Some(user) => user.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::ChallengeInviter {
                invitation,
                claimer_endpoint,
                claimer_challenge,
                inviter_challenge,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                invitation.encode(encoder);
                claimer_endpoint.encode(encoder);
                encoder.bytes(claimer_challenge);
                encoder.bytes(inviter_challenge);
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
            } => {
                encoder.array(10);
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
            }
            Self::RecordClaimerOutcome {
                invitation,
                phase,
                host,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                invitation.encode(encoder);
                phase.encode(encoder);
                match host {
                    Some(host) => host.encode(encoder),
                    None => encoder.null(),
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (11, 0) => Ok(Self::CreateInviter {
                invitation: InvitationId::decode(decoder)?,
                inviter: Subject::decode(decoder)?,
                protocol_profile: ProtocolProfileId::decode(decoder)?,
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                space: decoder.optional()?,
                role: Role::decode(decoder)?,
                include_history: decoder.boolean()?,
                expected_user: decoder.optional()?,
            }),
            (6, 1) => Ok(Self::ChallengeInviter {
                invitation: InvitationId::decode(decoder)?,
                claimer_endpoint: EndpointId::decode(decoder)?,
                claimer_challenge: decoder.fixed_bytes()?,
                inviter_challenge: decoder.fixed_bytes()?,
            }),
            (5, 2) => Ok(Self::ConsumeInviter {
                invitation: InvitationId::decode(decoder)?,
                claimer: Subject::decode(decoder)?,
                operation: OperationId::decode(decoder)?,
            }),
            (3, 3) => Ok(Self::RevokeInviter {
                invitation: InvitationId::decode(decoder)?,
            }),
            (10, 4) => Ok(Self::ImportClaimer {
                invitation: InvitationId::decode(decoder)?,
                claimer: Subject::decode(decoder)?,
                inviter: Subject::decode(decoder)?,
                domain: AccessDomainId::decode(decoder)?,
                domain_genesis: DomainControlId::decode(decoder)?,
                space: decoder.optional()?,
                role: Role::decode(decoder)?,
                include_history: decoder.boolean()?,
            }),
            (5, 5) => Ok(Self::RecordClaimerOutcome {
                invitation: InvitationId::decode(decoder)?,
                phase: ClaimerInvitationPhase::decode(decoder)?,
                host: decoder.optional()?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InviterChallengeState {
    pub claimer_endpoint: EndpointId,
    pub claimer_challenge: [u8; 32],
    pub inviter_challenge: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InviterInvitationState {
    pub invitation: InvitationId,
    pub inviter: Subject,
    pub protocol_profile: ProtocolProfileId,
    pub domain: AccessDomainId,
    pub domain_genesis: DomainControlId,
    pub space: Option<SpaceId>,
    pub role: Role,
    pub include_history: bool,
    pub expected_user: Option<UserId>,
    pub phase: InviterInvitationPhase,
    pub challenge: Option<InviterChallengeState>,
    pub claimer: Option<Subject>,
    pub operation: Option<OperationId>,
}

impl InviterInvitationState {
    pub fn status(&self) -> InviterInvitationStatus {
        InviterInvitationStatus {
            invitation: self.invitation,
            inviter: self.inviter,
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
        }
    }
}

#[derive(Default)]
pub(crate) struct InvitationIndex {
    inviter: BTreeMap<InvitationId, InviterInvitationState>,
    claimer: BTreeMap<InvitationId, ClaimerInvitationState>,
    ephemeral_challenges: BTreeMap<InvitationId, [u8; 32]>,
}

impl InvitationIndex {
    pub fn apply(&mut self, event: &InvitationEvent, kernel: &Kernel) -> Result<(), IntentError> {
        match event {
            InvitationEvent::CreateInviter {
                invitation,
                inviter,
                protocol_profile,
                domain,
                domain_genesis,
                space,
                role,
                include_history,
                expected_user,
            } => {
                if self.inviter.contains_key(invitation) {
                    return Err(IntentError::InvitationConflict);
                }
                if *role == Role::Owner || space.is_some_and(|s| s.default_domain() != *domain) {
                    return Err(IntentError::InvalidInvitation);
                }
                let identity = kernel.identity(inviter.user)?;
                if identity.status() == ControlStatus::Fork {
                    return Err(IntentError::InvalidInvitation);
                }
                identity.current_device(inviter.device)?;
                let authority = kernel.authority(*domain)?;
                if authority.domain_index_binding().genesis != *domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                let inviter_role = authority
                    .member_roles()?
                    .get(&inviter.user)
                    .copied()
                    .ok_or(IntentError::InvalidInvitation)?;
                if !inviter_role.can_manage(*role) {
                    return Err(IntentError::InvalidInvitation);
                }
                self.inviter.insert(
                    *invitation,
                    InviterInvitationState {
                        invitation: *invitation,
                        inviter: *inviter,
                        protocol_profile: *protocol_profile,
                        domain: *domain,
                        domain_genesis: *domain_genesis,
                        space: *space,
                        role: *role,
                        include_history: *include_history,
                        expected_user: *expected_user,
                        phase: InviterInvitationPhase::Active,
                        challenge: None,
                        claimer: None,
                        operation: None,
                    },
                );
            }
            InvitationEvent::ChallengeInviter {
                invitation,
                claimer_endpoint,
                claimer_challenge,
                inviter_challenge,
            } => {
                let state = self
                    .inviter
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                if state.phase == InviterInvitationPhase::Revoked {
                    return Err(IntentError::InvitationRevoked);
                }
                state.challenge = Some(InviterChallengeState {
                    claimer_endpoint: *claimer_endpoint,
                    claimer_challenge: *claimer_challenge,
                    inviter_challenge: *inviter_challenge,
                });
            }
            InvitationEvent::ConsumeInviter {
                invitation,
                claimer,
                operation,
            } => {
                let state = self
                    .inviter
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                if state.phase == InviterInvitationPhase::Revoked {
                    return Err(IntentError::InvitationRevoked);
                }
                if let Some(existing) = state.claimer {
                    if existing != *claimer || state.operation != Some(*operation) {
                        return Err(IntentError::InvitationConsumed);
                    }
                    return Ok(());
                }
                if state
                    .expected_user
                    .is_some_and(|expected| expected != claimer.user)
                {
                    return Err(IntentError::InvalidInvitation);
                }
                kernel.identity(claimer.user)?;
                state.phase = InviterInvitationPhase::Consumed;
                state.claimer = Some(*claimer);
                state.operation = Some(*operation);
            }
            InvitationEvent::RevokeInviter { invitation } => {
                let state = self
                    .inviter
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                if state.phase == InviterInvitationPhase::Consumed {
                    return Err(IntentError::InvitationConsumed);
                }
                state.phase = InviterInvitationPhase::Revoked;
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
                    },
                );
            }
            InvitationEvent::RecordClaimerOutcome {
                invitation,
                phase,
                host,
            } => {
                let state = self
                    .claimer
                    .get_mut(invitation)
                    .ok_or(IntentError::UnknownInvitation)?;
                state.phase = *phase;
                state.host = *host;
            }
        }
        Ok(())
    }

    pub fn get_inviter(&self, invitation: InvitationId) -> Option<&InviterInvitationState> {
        self.inviter.get(&invitation)
    }

    pub fn get_claimer(&self, invitation: InvitationId) -> Option<&ClaimerInvitationState> {
        self.claimer.get(&invitation)
    }

    pub fn claimer_entries(&self) -> impl Iterator<Item = &ClaimerInvitationState> {
        self.claimer.values()
    }

    pub fn set_ephemeral_challenge(&mut self, invitation: InvitationId, challenge: [u8; 32]) {
        self.ephemeral_challenges.insert(invitation, challenge);
    }

    pub fn take_ephemeral_challenge(&mut self, invitation: InvitationId) -> Option<[u8; 32]> {
        self.ephemeral_challenges.remove(&invitation)
    }
}
