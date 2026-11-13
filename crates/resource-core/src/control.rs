use resource_crypto::{
    DeviceSigner, DeviceSigningPurpose, ManagementSigner, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::{
    DeviceId, Ed25519Signature, IntentNonce, ManagementKeyId, ObjectId, UserControlId, UserId,
};

use crate::RuleError;

/// Closed action set: each scope carries its own predecessor ID type.
pub trait ControlAction: WireValue + sealed::ControlAction {
    type Predecessor: WireValue + Copy + std::fmt::Debug + Eq;
    fn predecessor_object_id(id: Self::Predecessor) -> ObjectId;
}

mod sealed {
    pub trait ControlAction {}

    impl ControlAction for crate::identity::DeviceChanges {}
    impl ControlAction for crate::authority::DomainProposal {}
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Subject {
    pub user: UserId,
    pub device: DeviceId,
}

impl WireValue for Subject {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.user.encode(encoder);
        self.device.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            device: DeviceId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRef {
    pub subject: Subject,
    pub control: UserControlId,
}

impl WireValue for DeviceRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.subject.encode(encoder);
        self.control.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            control: UserControlId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Appointment {
    pub scope: ControlScope,
    pub term: u64,
    pub host: Subject,
    pub public_key: ManagementKeyId,
    pub possession: Ed25519Signature,
}

impl Appointment {
    pub fn new(
        term: u64,
        host: Subject,
        signer: &impl ManagementSigner,
    ) -> Result<Self, RuleError> {
        let mut appointment = Self {
            scope: signer.scope(),
            term,
            host,
            public_key: signer.public_key(),
            possession: Ed25519Signature::from_bytes([0; 64]),
        };
        appointment.possession = signer.prove_possession(&appointment.body_bytes())?;
        Ok(appointment)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(5);
        SchemaVersion.encode(&mut encoder);
        self.scope.encode(&mut encoder);
        encoder.unsigned(self.term);
        self.host.encode(&mut encoder);
        self.public_key.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub(crate) fn verify(&self, scope: ControlScope, term: u64) -> Result<(), RuleError> {
        if self.scope != scope {
            return Err(RuleError::WrongScope);
        }
        if self.term != term {
            return Err(RuleError::WrongTerm);
        }
        verify_ed25519_signature(
            self.public_key.as_bytes(),
            SigningDomain::ManagementPossession,
            &self.body_bytes(),
            &self.possession,
        )?;
        Ok(())
    }
}

impl WireValue for Appointment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.possession.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(5)?;
        SchemaVersion::decode(&mut body)?;
        let value = Self {
            scope: ControlScope::decode(&mut body)?,
            term: body.unsigned()?,
            host: Subject::decode(&mut body)?,
            public_key: ManagementKeyId::decode(&mut body)?,
            possession: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
///
/// ```compile_fail
/// use resource_core::Request;
/// use resource_core::authority::DomainProposal;
/// use resource_types::UserControlId;
/// fn swap(mut request: Request<DomainProposal>, user_control: UserControlId) {
///     request.predecessor = user_control;
/// }
/// ```
pub struct Request<A: ControlAction> {
    pub scope: ControlScope,
    pub predecessor: A::Predecessor,
    pub term: u64,
    pub requester: DeviceRef,
    pub nonce: IntentNonce,
    pub action: A,
}

impl<A: ControlAction> Request<A> {
    pub(crate) fn predecessor_id(&self) -> ObjectId {
        A::predecessor_object_id(self.predecessor)
    }
}

impl<A: ControlAction> WireValue for Request<A> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.scope.encode(encoder);
        self.predecessor.encode(encoder);
        encoder.unsigned(self.term);
        self.requester.encode(encoder);
        self.nonce.encode(encoder);
        self.action.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            scope: ControlScope::decode(decoder)?,
            predecessor: A::Predecessor::decode(decoder)?,
            term: decoder.unsigned()?,
            requester: DeviceRef::decode(decoder)?,
            nonce: IntentNonce::decode(decoder)?,
            action: A::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRequest<A: ControlAction> {
    pub body: Request<A>,
    pub signature: Ed25519Signature,
}

impl<A: ControlAction> SignedRequest<A> {
    pub fn sign(body: Request<A>, signer: &impl DeviceSigner) -> Result<Self, RuleError> {
        if signer.device_id() != body.requester.subject.device {
            return Err(RuleError::WrongSubject);
        }
        let signature =
            signer.sign_device(request_purpose(body.scope), &body.to_canonical_bytes())?;
        Ok(Self { body, signature })
    }

    pub(crate) fn verify(&self) -> Result<(), RuleError> {
        verify_ed25519_signature(
            self.body.requester.subject.device.as_bytes(),
            request_purpose(self.body.scope).domain(),
            &self.body.to_canonical_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}

impl<A: ControlAction> WireValue for SignedRequest<A> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.body.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            body: Request::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlRecord<A: ControlAction> {
    pub request: SignedRequest<A>,
    pub host: DeviceRef,
    pub signature: Ed25519Signature,
}

impl<A: ControlAction> ControlRecord<A> {
    pub fn sign(
        request: SignedRequest<A>,
        host: DeviceRef,
        signer: &impl ManagementSigner,
    ) -> Result<Self, RuleError> {
        if signer.scope() != request.body.scope {
            return Err(RuleError::WrongScope);
        }
        let mut record = Self {
            request,
            host,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        record.signature = signer.sign_control(&record.body_bytes())?;
        Ok(record)
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(2);
        self.request.encode(&mut encoder);
        self.host.encode(&mut encoder);
        encoder.into_bytes()
    }

    pub fn object_id(&self) -> ObjectId {
        ObjectId::for_stored_object(&self.to_canonical_bytes())
    }

    pub(crate) fn verify(&self, appointment: &Appointment) -> Result<(), RuleError> {
        let body = &self.request.body;
        if body.scope != appointment.scope {
            return Err(RuleError::WrongScope);
        }
        if body.term != appointment.term {
            return Err(RuleError::WrongTerm);
        }
        if self.host.subject != appointment.host {
            return Err(RuleError::WrongSubject);
        }
        self.request.verify()?;
        let domain = match body.scope {
            ControlScope::User(_) => SigningDomain::UserControl,
            ControlScope::Domain(_) => SigningDomain::DomainControl,
        };
        verify_ed25519_signature(
            appointment.public_key.as_bytes(),
            domain,
            &self.body_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}

impl<A: ControlAction> WireValue for ControlRecord<A> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.body_bytes());
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let mut body = Decoder::new(decoder.bytes()?);
        body.array(2)?;
        let value = Self {
            request: SignedRequest::decode(&mut body)?,
            host: DeviceRef::decode(&mut body)?,
            signature: Ed25519Signature::decode(decoder)?,
        };
        body.finish()?;
        Ok(value)
    }
}

fn request_purpose(scope: ControlScope) -> DeviceSigningPurpose {
    match scope {
        ControlScope::User(_) => DeviceSigningPurpose::UserRequest,
        ControlScope::Domain(_) => DeviceSigningPurpose::DomainRequest,
    }
}

pub(crate) fn next(value: u64) -> Result<u64, RuleError> {
    value.checked_add(1).ok_or(RuleError::CounterExhausted)
}
