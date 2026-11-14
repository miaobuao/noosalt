use std::collections::BTreeMap;
use std::sync::Arc;

use resource_core::authority::{DomainChange, DomainProposal};
use resource_core::{Kernel, SignedRequest, Subject};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::{
    AccessDomainId, CanonicalSet, DomainControlId, FactId, IntentDigest, IntentNonce, ObjectId,
    OperationId, ProtocolProfileId,
};

use crate::IntentError;

/// An explicit rotation at one approved predecessor. Neither retries nor
/// identity changes silently rebase it or expand its historical seal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainRotationIntent {
    pub domain: AccessDomainId,
    pub base: DomainControlId,
    pub profile: ProtocolProfileId,
    pub nonce: IntentNonce,
    pub seal: CanonicalSet<FactId>,
}

impl DomainRotationIntent {
    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-domain-rotation-intent-v1");
        hasher.update(&self.to_canonical_bytes());
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for DomainRotationIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.base.encode(encoder);
        self.profile.encode(encoder);
        self.nonce.encode(encoder);
        self.seal.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            base: DomainControlId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            nonce: IntentNonce::decode(decoder)?,
            seal: CanonicalSet::decode(decoder)?,
        })
    }
}

/// Only the original private device-signed request is durable. This is not a
/// management result, current preparation capability or CryptoReady receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainRotationStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub base: DomainControlId,
    pub phase: u64,
    pub candidate: ObjectId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedDomainRotation {
    pub id: OperationId,
    pub intent: DomainRotationIntent,
    pub request: SignedRequest<DomainProposal>,
}

impl PreparedDomainRotation {
    pub fn subject(&self) -> Subject {
        self.request.body.requester.subject
    }

    pub fn status(&self) -> DomainRotationStatus {
        let DomainChange::RotateSecret { distribution } = &self.request.body.action.change else {
            unreachable!("only rotation requests enter the preparation index")
        };
        DomainRotationStatus {
            id: self.id,
            request: self.intent.digest(),
            base: self.intent.base,
            phase: distribution.plan.phase,
            candidate: ObjectId::for_stored_object(&self.request.to_canonical_bytes()),
        }
    }

    fn consistent(&self) -> bool {
        let body = &self.request.body;
        let DomainChange::RotateSecret { distribution } = &body.action.change else {
            return false;
        };
        body.scope == ControlScope::Domain(self.intent.domain)
            && body.predecessor == self.intent.base
            && body.nonce == self.intent.nonce
            && body.action.seal == self.intent.seal
            && distribution.plan.domain == self.intent.domain
            && distribution.plan.base == self.intent.base
            && distribution.plan.profile == self.intent.profile
            && distribution.plan.nonce == self.intent.nonce
    }
}

impl WireValue for PreparedDomainRotation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.id.encode(encoder);
        self.intent.encode(encoder);
        self.request.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let value = Self {
            id: OperationId::decode(decoder)?,
            intent: DomainRotationIntent::decode(decoder)?,
            request: SignedRequest::decode(decoder)?,
        };
        if !value.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(value)
    }
}

#[derive(Default)]
pub(crate) struct DomainRotationIndex {
    prepared: BTreeMap<(Subject, OperationId), IndexedDomainRotation>,
}

pub(crate) struct IndexedDomainRotation {
    pub preparation: Arc<PreparedDomainRotation>,
    pub status: DomainRotationStatus,
}

impl DomainRotationIndex {
    pub fn get(&self, subject: Subject, id: OperationId) -> Option<&IndexedDomainRotation> {
        self.prepared.get(&(subject, id))
    }

    pub fn record(
        &mut self,
        preparation: &Arc<PreparedDomainRotation>,
        kernel: &Kernel,
    ) -> Result<DomainRotationStatus, IntentError> {
        if !preparation.consistent() {
            return Err(IntentError::InvalidOperation);
        }
        kernel.check_domain_control_preparation(preparation.subject(), &preparation.request)?;
        let key = (preparation.subject(), preparation.id);
        if self.prepared.contains_key(&key) {
            return Err(IntentError::OperationConflict);
        }
        // Hash the full immutable request once, never on progress observation.
        let status = preparation.status();
        self.prepared.insert(
            key,
            IndexedDomainRotation {
                preparation: Arc::clone(preparation),
                status,
            },
        );
        Ok(status)
    }
}

#[cfg(test)]
mod tests;
