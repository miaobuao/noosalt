use std::collections::BTreeMap;

use protocol_crypto::{CeremonySecret, EntropySource};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{
    DeviceRef, EndpointId, IdentityProfileId, LocalRecordId, OperationId, PairingCeremonyId,
    ProtocolProfileId, UserId,
};
use replica_kernel::identity::DeviceRegistration;
use replica_kernel::{ControlStatus, Kernel, Subject};
use zeroize::{Zeroize, Zeroizing};

use crate::IntentError;
use crate::store::EncryptedStore;
use replica_kernel::replication::PairingOfferV1;
use replica_kernel::repository::Repository;

const APPROVER_PREFIX: &[u8] = b"approver/";
const ENROLLEE_PREFIX: &[u8] = b"enrollee/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApproverPairingPhase {
    Offered,
    Challenged,
    Verified,
    Approved,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApproverPairingStatus {
    pub ceremony: PairingCeremonyId,
    pub approver: Subject,
    pub phase: ApproverPairingPhase,
    pub verified: bool,
    pub candidate: Option<Subject>,
    pub operation: Option<OperationId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingPhase {
    Initialized,
    ApproverVerified,
    Enrolled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrolleePairingStatus {
    pub ceremony: PairingCeremonyId,
    pub local_subject: Subject,
    pub approver: DeviceRef,
    pub phase: EnrolleePairingPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrolleePairingOutcome {
    PendingApproval,
    PendingManagementHost { host: Subject },
    Enrolled(Subject),
    Rejected,
}

pub(crate) struct StoredApproverOffer {
    pub ceremony: PairingCeremonyId,
    pub secret_bytes: Zeroizing<[u8; 32]>,
    pub protocol_profile: ProtocolProfileId,
    pub identity_profile: IdentityProfileId,
    pub user: UserId,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
}

impl StoredApproverOffer {
    pub fn locator(ceremony: PairingCeremonyId) -> Vec<u8> {
        let mut out = Vec::with_capacity(APPROVER_PREFIX.len() + 32);
        out.extend_from_slice(APPROVER_PREFIX);
        out.extend_from_slice(ceremony.as_bytes());
        out
    }

    pub fn key(
        store: &EncryptedStore<impl Repository>,
        ceremony: PairingCeremonyId,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(
            LocalRecordPurpose::PairingCeremony,
            &Self::locator(ceremony),
        )
    }

    pub fn secret(&self) -> CeremonySecret {
        CeremonySecret::from_bytes(*self.secret_bytes)
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<replica_kernel::repository::RecordWrite, IntentError> {
        let key = Self::key(store, self.ceremony)?;
        store.prepare_write(
            key,
            LocalRecordPurpose::PairingCeremony,
            None,
            self,
            entropy,
        )
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        ceremony: PairingCeremonyId,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, ceremony)?;
        Ok(store
            .read::<Self>(key, LocalRecordPurpose::PairingCeremony)?
            .map(|(value, _)| value))
    }
}

impl WireValue for StoredApproverOffer {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.ceremony.encode(encoder);
        encoder.bytes(&*self.secret_bytes);
        self.protocol_profile.encode(encoder);
        self.identity_profile.encode(encoder);
        self.user.encode(encoder);
        self.approver.encode(encoder);
        self.approver_endpoint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let ceremony = PairingCeremonyId::decode(decoder)?;
        let mut raw = decoder.fixed_bytes::<32>()?;
        let secret = CeremonySecret::from_bytes(raw);
        let ok = secret.pairing_ceremony_id() == ceremony;
        if !ok {
            raw.zeroize();
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            ceremony,
            secret_bytes: Zeroizing::new(raw),
            protocol_profile: ProtocolProfileId::decode(decoder)?,
            identity_profile: IdentityProfileId::decode(decoder)?,
            user: UserId::decode(decoder)?,
            approver: DeviceRef::decode(decoder)?,
            approver_endpoint: EndpointId::decode(decoder)?,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StoredEnrolleeOffer {
    pub offer: PairingOfferV1,
    pub local_endpoint: EndpointId,
    pub registration: DeviceRegistration,
    pub enrollee_challenge: [u8; 32],
}

impl StoredEnrolleeOffer {
    pub fn locator(ceremony: PairingCeremonyId) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENROLLEE_PREFIX.len() + 32);
        out.extend_from_slice(ENROLLEE_PREFIX);
        out.extend_from_slice(ceremony.as_bytes());
        out
    }

    pub fn key(
        store: &EncryptedStore<impl Repository>,
        ceremony: PairingCeremonyId,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(
            LocalRecordPurpose::PairingCeremony,
            &Self::locator(ceremony),
        )
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<replica_kernel::repository::RecordWrite, IntentError> {
        let key = Self::key(store, self.offer.ceremony)?;
        store.prepare_write(
            key,
            LocalRecordPurpose::PairingCeremony,
            None,
            self,
            entropy,
        )
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        ceremony: PairingCeremonyId,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, ceremony)?;
        Ok(store
            .read::<Self>(key, LocalRecordPurpose::PairingCeremony)?
            .map(|(value, _)| value))
    }
}

impl WireValue for StoredEnrolleeOffer {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.offer.encode(encoder);
        self.local_endpoint.encode(encoder);
        self.registration.encode(encoder);
        encoder.bytes(&self.enrollee_challenge);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            offer: PairingOfferV1::decode(decoder)?,
            local_endpoint: EndpointId::decode(decoder)?,
            registration: DeviceRegistration::decode(decoder)?,
            enrollee_challenge: decoder.fixed_bytes()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PairingEvent {
    CreateApprover {
        ceremony: PairingCeremonyId,
        approver: Subject,
        protocol_profile: ProtocolProfileId,
        identity_profile: IdentityProfileId,
        approver_endpoint: EndpointId,
    },
    ChallengeApprover {
        ceremony: PairingCeremonyId,
        registration: DeviceRegistration,
        enrollee_challenge: [u8; 32],
        approver_challenge: [u8; 32],
    },
    VerifyApprover {
        ceremony: PairingCeremonyId,
        registration: DeviceRegistration,
    },
    ApproveApprover {
        ceremony: PairingCeremonyId,
        operation: OperationId,
    },
    RejectApprover {
        ceremony: PairingCeremonyId,
    },
    DismissApprover {
        ceremony: PairingCeremonyId,
    },
    BeginEnrollee {
        ceremony: PairingCeremonyId,
        offer_user: UserId,
        identity_profile: IdentityProfileId,
        protocol_profile: ProtocolProfileId,
        approver: DeviceRef,
        approver_endpoint: EndpointId,
        registration: DeviceRegistration,
        enrollee_challenge: [u8; 32],
    },
    VerifyEnrolleeApprover {
        ceremony: PairingCeremonyId,
    },
    CompleteEnrollee {
        ceremony: PairingCeremonyId,
    },
    RejectEnrollee {
        ceremony: PairingCeremonyId,
    },
    ResetEnrollee {
        ceremony: PairingCeremonyId,
    },
}

impl WireValue for PairingEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::CreateApprover {
                ceremony,
                approver,
                protocol_profile,
                identity_profile,
                approver_endpoint,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                ceremony.encode(encoder);
                approver.encode(encoder);
                protocol_profile.encode(encoder);
                identity_profile.encode(encoder);
                approver_endpoint.encode(encoder);
            }
            Self::ChallengeApprover {
                ceremony,
                registration,
                enrollee_challenge,
                approver_challenge,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                ceremony.encode(encoder);
                registration.encode(encoder);
                encoder.bytes(enrollee_challenge);
                encoder.bytes(approver_challenge);
            }
            Self::VerifyApprover {
                ceremony,
                registration,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                ceremony.encode(encoder);
                registration.encode(encoder);
            }
            Self::ApproveApprover {
                ceremony,
                operation,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                ceremony.encode(encoder);
                operation.encode(encoder);
            }
            Self::RejectApprover { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                ceremony.encode(encoder);
            }
            Self::DismissApprover { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(9);
                ceremony.encode(encoder);
            }
            Self::BeginEnrollee {
                ceremony,
                offer_user,
                identity_profile,
                protocol_profile,
                approver,
                approver_endpoint,
                registration,
                enrollee_challenge,
            } => {
                encoder.array(10);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                ceremony.encode(encoder);
                offer_user.encode(encoder);
                identity_profile.encode(encoder);
                protocol_profile.encode(encoder);
                approver.encode(encoder);
                approver_endpoint.encode(encoder);
                registration.encode(encoder);
                encoder.bytes(enrollee_challenge);
            }
            Self::VerifyEnrolleeApprover { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                ceremony.encode(encoder);
            }
            Self::CompleteEnrollee { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(7);
                ceremony.encode(encoder);
            }
            Self::RejectEnrollee { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(8);
                ceremony.encode(encoder);
            }
            Self::ResetEnrollee { ceremony } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(10);
                ceremony.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (7, 0) => Ok(Self::CreateApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
                approver: Subject::decode(decoder)?,
                protocol_profile: ProtocolProfileId::decode(decoder)?,
                identity_profile: IdentityProfileId::decode(decoder)?,
                approver_endpoint: EndpointId::decode(decoder)?,
            }),
            (6, 1) => Ok(Self::ChallengeApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
                registration: DeviceRegistration::decode(decoder)?,
                enrollee_challenge: decoder.fixed_bytes()?,
                approver_challenge: decoder.fixed_bytes()?,
            }),
            (4, 2) => Ok(Self::VerifyApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
                registration: DeviceRegistration::decode(decoder)?,
            }),
            (4, 3) => Ok(Self::ApproveApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
                operation: OperationId::decode(decoder)?,
            }),
            (3, 4) => Ok(Self::RejectApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            (10, 5) => Ok(Self::BeginEnrollee {
                ceremony: PairingCeremonyId::decode(decoder)?,
                offer_user: UserId::decode(decoder)?,
                identity_profile: IdentityProfileId::decode(decoder)?,
                protocol_profile: ProtocolProfileId::decode(decoder)?,
                approver: DeviceRef::decode(decoder)?,
                approver_endpoint: EndpointId::decode(decoder)?,
                registration: DeviceRegistration::decode(decoder)?,
                enrollee_challenge: decoder.fixed_bytes()?,
            }),
            (3, 6) => Ok(Self::VerifyEnrolleeApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            (3, 7) => Ok(Self::CompleteEnrollee {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            (3, 8) => Ok(Self::RejectEnrollee {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            (3, 9) => Ok(Self::DismissApprover {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            (3, 10) => Ok(Self::ResetEnrollee {
                ceremony: PairingCeremonyId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ApproverPairingState {
    pub ceremony: PairingCeremonyId,
    pub approver: Subject,
    pub protocol_profile: ProtocolProfileId,
    pub identity_profile: IdentityProfileId,
    pub approver_endpoint: EndpointId,
    pub phase: ApproverPairingPhase,
    pub verified: bool,
    pub registration: Option<DeviceRegistration>,
    pub enrollee_challenge: Option<[u8; 32]>,
    pub approver_challenge: Option<[u8; 32]>,
    pub operation: Option<OperationId>,
    pub dismissed: bool,
}

impl ApproverPairingState {
    pub fn status(&self) -> ApproverPairingStatus {
        ApproverPairingStatus {
            ceremony: self.ceremony,
            approver: self.approver,
            phase: self.phase,
            verified: self.verified,
            candidate: self.registration.as_ref().map(|r| r.subject),
            operation: self.operation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EnrolleePairingState {
    pub ceremony: PairingCeremonyId,
    pub offer_user: UserId,
    pub identity_profile: IdentityProfileId,
    pub protocol_profile: ProtocolProfileId,
    pub approver: DeviceRef,
    pub approver_endpoint: EndpointId,
    pub registration: DeviceRegistration,
    pub enrollee_challenge: [u8; 32],
    pub phase: EnrolleePairingPhase,
}

impl EnrolleePairingState {
    pub fn status(&self) -> EnrolleePairingStatus {
        EnrolleePairingStatus {
            ceremony: self.ceremony,
            local_subject: self.registration.subject,
            approver: self.approver,
            phase: self.phase,
        }
    }
}

#[derive(Default)]
pub(crate) struct PairingIndex {
    approver: BTreeMap<PairingCeremonyId, ApproverPairingState>,
    enrollee: Option<EnrolleePairingState>,
}

impl PairingIndex {
    pub fn apply(&mut self, event: &PairingEvent, kernel: &Kernel) -> Result<(), IntentError> {
        match event {
            PairingEvent::CreateApprover {
                ceremony,
                approver,
                protocol_profile,
                identity_profile,
                approver_endpoint,
            } => {
                if self.approver.contains_key(ceremony) {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                let identity = kernel.identity(approver.user)?;
                if identity.profile() != *identity_profile
                    || identity.status() == ControlStatus::Fork
                {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                let device = identity.current_device(approver.device)?;
                if device.registration().endpoint != *approver_endpoint {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                self.approver.insert(
                    *ceremony,
                    ApproverPairingState {
                        ceremony: *ceremony,
                        approver: *approver,
                        protocol_profile: *protocol_profile,
                        identity_profile: *identity_profile,
                        approver_endpoint: *approver_endpoint,
                        phase: ApproverPairingPhase::Offered,
                        verified: false,
                        registration: None,
                        enrollee_challenge: None,
                        approver_challenge: None,
                        operation: None,
                        dismissed: false,
                    },
                );
            }
            PairingEvent::ChallengeApprover {
                ceremony,
                registration,
                enrollee_challenge,
                approver_challenge,
            } => {
                let state = self
                    .approver
                    .get_mut(ceremony)
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.phase == ApproverPairingPhase::Rejected {
                    return Err(IntentError::PairingRejected);
                }
                if let Some(existing) = &state.registration
                    && matches!(
                        state.phase,
                        ApproverPairingPhase::Verified | ApproverPairingPhase::Approved
                    )
                    && existing != registration
                {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if state.phase == ApproverPairingPhase::Offered {
                    state.phase = ApproverPairingPhase::Challenged;
                }
                state.registration = Some(registration.clone());
                state.enrollee_challenge = Some(*enrollee_challenge);
                state.approver_challenge = Some(*approver_challenge);
            }
            PairingEvent::VerifyApprover {
                ceremony,
                registration,
            } => {
                let state = self
                    .approver
                    .get_mut(ceremony)
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.phase == ApproverPairingPhase::Rejected {
                    return Err(IntentError::PairingRejected);
                }
                if state.registration.as_ref() != Some(registration) {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if state.phase == ApproverPairingPhase::Challenged {
                    state.phase = ApproverPairingPhase::Verified;
                }
                state.verified = true;
            }
            PairingEvent::ApproveApprover {
                ceremony,
                operation,
            } => {
                let state = self
                    .approver
                    .get_mut(ceremony)
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.phase != ApproverPairingPhase::Verified {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                state.phase = ApproverPairingPhase::Approved;
                state.operation = Some(*operation);
            }
            PairingEvent::RejectApprover { ceremony } => {
                let state = self
                    .approver
                    .get_mut(ceremony)
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.phase == ApproverPairingPhase::Approved {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                state.phase = ApproverPairingPhase::Rejected;
            }
            PairingEvent::DismissApprover { ceremony } => {
                let state = self
                    .approver
                    .get_mut(ceremony)
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.phase != ApproverPairingPhase::Approved {
                    state.phase = ApproverPairingPhase::Rejected;
                }
                state.dismissed = true;
            }
            PairingEvent::BeginEnrollee {
                ceremony,
                offer_user,
                identity_profile,
                protocol_profile,
                approver,
                approver_endpoint,
                registration,
                enrollee_challenge,
            } => {
                if self.enrollee.is_some() {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if approver.subject.user != *offer_user
                    || registration.subject.user != *offer_user
                    || approver.subject.device == registration.subject.device
                {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                self.enrollee = Some(EnrolleePairingState {
                    ceremony: *ceremony,
                    offer_user: *offer_user,
                    identity_profile: *identity_profile,
                    protocol_profile: *protocol_profile,
                    approver: *approver,
                    approver_endpoint: *approver_endpoint,
                    registration: registration.clone(),
                    enrollee_challenge: *enrollee_challenge,
                    phase: EnrolleePairingPhase::Initialized,
                });
            }
            PairingEvent::VerifyEnrolleeApprover { ceremony } => {
                let state = self
                    .enrollee
                    .as_mut()
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.ceremony != *ceremony {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if state.phase == EnrolleePairingPhase::Rejected {
                    return Err(IntentError::PairingRejected);
                }
                if state.phase == EnrolleePairingPhase::Initialized {
                    state.phase = EnrolleePairingPhase::ApproverVerified;
                }
            }
            PairingEvent::CompleteEnrollee { ceremony } => {
                let state = self
                    .enrollee
                    .as_mut()
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.ceremony != *ceremony {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if state.phase == EnrolleePairingPhase::Rejected {
                    return Err(IntentError::PairingRejected);
                }
                let identity = kernel.identity(state.offer_user)?;
                if identity.profile() != state.identity_profile
                    || identity.status() == ControlStatus::Fork
                {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                identity.historical_device(state.approver)?;
                let device = identity.current_device(state.registration.subject.device)?;
                if device.registration() != &state.registration {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                state.phase = EnrolleePairingPhase::Enrolled;
            }
            PairingEvent::RejectEnrollee { ceremony } => {
                let state = self
                    .enrollee
                    .as_mut()
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.ceremony != *ceremony {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                if state.phase == EnrolleePairingPhase::Enrolled {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                state.phase = EnrolleePairingPhase::Rejected;
            }
            PairingEvent::ResetEnrollee { ceremony } => {
                let state = self
                    .enrollee
                    .as_ref()
                    .ok_or(IntentError::UnknownPairingCeremony)?;
                if state.ceremony != *ceremony || state.phase == EnrolleePairingPhase::Enrolled {
                    return Err(IntentError::PairingCeremonyConflict);
                }
                self.enrollee = None;
            }
        }
        Ok(())
    }

    pub fn get_approver(&self, ceremony: PairingCeremonyId) -> Option<&ApproverPairingState> {
        self.approver.get(&ceremony)
    }

    pub fn approver_entries(&self) -> impl Iterator<Item = &ApproverPairingState> {
        self.approver.values()
    }

    pub fn enrollee(&self) -> Option<&EnrolleePairingState> {
        self.enrollee.as_ref()
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.approver.len() as u64);
        for state in self.approver.values() {
            encoder.array(12);
            state.ceremony.encode(encoder);
            state.approver.encode(encoder);
            state.protocol_profile.encode(encoder);
            state.identity_profile.encode(encoder);
            state.approver_endpoint.encode(encoder);
            encoder.unsigned(match state.phase {
                ApproverPairingPhase::Offered => 0,
                ApproverPairingPhase::Challenged => 1,
                ApproverPairingPhase::Verified => 2,
                ApproverPairingPhase::Approved => 3,
                ApproverPairingPhase::Rejected => 4,
            });
            encoder.boolean(state.verified);
            match &state.registration {
                Some(reg) => reg.encode(encoder),
                None => encoder.null(),
            }
            match &state.enrollee_challenge {
                Some(c) => {
                    encoder.array(1);
                    encoder.bytes(c);
                }
                None => encoder.array(0),
            }
            match &state.approver_challenge {
                Some(c) => {
                    encoder.array(1);
                    encoder.bytes(c);
                }
                None => encoder.array(0),
            }
            match state.operation {
                Some(op) => op.encode(encoder),
                None => encoder.null(),
            }
            encoder.boolean(state.dismissed);
        }
        match &self.enrollee {
            None => encoder.array(0),
            Some(state) => {
                encoder.array(1);
                encoder.array(9);
                state.ceremony.encode(encoder);
                state.offer_user.encode(encoder);
                state.identity_profile.encode(encoder);
                state.protocol_profile.encode(encoder);
                state.approver.encode(encoder);
                state.approver_endpoint.encode(encoder);
                state.registration.encode(encoder);
                encoder.bytes(&state.enrollee_challenge);
                encoder.unsigned(match state.phase {
                    EnrolleePairingPhase::Initialized => 0,
                    EnrolleePairingPhase::ApproverVerified => 1,
                    EnrolleePairingPhase::Enrolled => 2,
                    EnrolleePairingPhase::Rejected => 3,
                });
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let approver_count = decoder.array_len()?;
        let mut approver = BTreeMap::new();
        for _ in 0..approver_count {
            decoder.array(12)?;
            let ceremony = PairingCeremonyId::decode(decoder)?;
            let approver_subject = Subject::decode(decoder)?;
            let protocol_profile = ProtocolProfileId::decode(decoder)?;
            let identity_profile = IdentityProfileId::decode(decoder)?;
            let approver_endpoint = EndpointId::decode(decoder)?;
            let phase = match decoder.unsigned()? {
                0 => ApproverPairingPhase::Offered,
                1 => ApproverPairingPhase::Challenged,
                2 => ApproverPairingPhase::Verified,
                3 => ApproverPairingPhase::Approved,
                4 => ApproverPairingPhase::Rejected,
                _ => return Err(DecodeError::UnsupportedProfile),
            };
            let verified = decoder.boolean()?;
            let registration: Option<DeviceRegistration> = decoder.optional()?;
            let enrollee_challenge = match decoder.array_len()? {
                0 => None,
                1 => Some(decoder.fixed_bytes::<32>()?),
                _ => return Err(DecodeError::InvalidValue),
            };
            let approver_challenge = match decoder.array_len()? {
                0 => None,
                1 => Some(decoder.fixed_bytes::<32>()?),
                _ => return Err(DecodeError::InvalidValue),
            };
            let operation: Option<OperationId> = decoder.optional()?;
            let dismissed = decoder.boolean()?;
            if approver
                .insert(
                    ceremony,
                    ApproverPairingState {
                        ceremony,
                        approver: approver_subject,
                        protocol_profile,
                        identity_profile,
                        approver_endpoint,
                        phase,
                        verified,
                        registration,
                        enrollee_challenge,
                        approver_challenge,
                        operation,
                        dismissed,
                    },
                )
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        let enrollee = match decoder.array_len()? {
            0 => None,
            1 => {
                decoder.array(9)?;
                let ceremony = PairingCeremonyId::decode(decoder)?;
                let offer_user = UserId::decode(decoder)?;
                let identity_profile = IdentityProfileId::decode(decoder)?;
                let protocol_profile = ProtocolProfileId::decode(decoder)?;
                let approver_ref = DeviceRef::decode(decoder)?;
                let approver_endpoint = EndpointId::decode(decoder)?;
                let registration = DeviceRegistration::decode(decoder)?;
                let enrollee_challenge = decoder.fixed_bytes::<32>()?;
                let phase = match decoder.unsigned()? {
                    0 => EnrolleePairingPhase::Initialized,
                    1 => EnrolleePairingPhase::ApproverVerified,
                    2 => EnrolleePairingPhase::Enrolled,
                    3 => EnrolleePairingPhase::Rejected,
                    _ => return Err(DecodeError::UnsupportedProfile),
                };
                Some(EnrolleePairingState {
                    ceremony,
                    offer_user,
                    identity_profile,
                    protocol_profile,
                    approver: approver_ref,
                    approver_endpoint,
                    registration,
                    enrollee_challenge,
                    phase,
                })
            }
            _ => return Err(DecodeError::InvalidValue),
        };
        Ok(Self { approver, enrollee })
    }
}
