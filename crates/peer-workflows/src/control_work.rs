use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, IntentDigest, IntentNonce, ObjectId, OperationId,
};
use replica_kernel::authority::{DomainChange, DomainProposal};
use replica_kernel::{Kernel, SignedRequest, Subject};

use crate::IntentError;
use crate::{
    DomainRotationIntent, DomainRotationStatus, HistoryKeyGrantIntent, HistoryKeyGrantStatus,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum DomainControlWorkKind {
    Rotation,
    HistoryGrant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DomainControlWorkIntent {
    Rotation(DomainRotationIntent),
    HistoryGrant(Box<HistoryKeyGrantIntent>),
}

impl DomainControlWorkIntent {
    pub fn kind(&self) -> DomainControlWorkKind {
        match self {
            Self::Rotation(_) => DomainControlWorkKind::Rotation,
            Self::HistoryGrant(_) => DomainControlWorkKind::HistoryGrant,
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        match self {
            Self::Rotation(intent) => intent.domain,
            Self::HistoryGrant(intent) => intent.plan.recipients.domain,
        }
    }

    pub fn base(&self) -> DomainControlId {
        match self {
            Self::Rotation(intent) => intent.base,
            Self::HistoryGrant(intent) => intent.plan.recipients.base,
        }
    }

    pub fn nonce(&self) -> IntentNonce {
        match self {
            Self::Rotation(intent) => intent.nonce,
            Self::HistoryGrant(intent) => intent.plan.recipients.nonce,
        }
    }

    pub fn seal(&self) -> &HistorySealIndex {
        match self {
            Self::Rotation(intent) => &intent.seal,
            Self::HistoryGrant(intent) => &intent.seal,
        }
    }

    fn digest(&self) -> IntentDigest {
        match self {
            Self::Rotation(intent) => intent.digest(),
            Self::HistoryGrant(intent) => intent.digest(),
        }
    }
}

impl WireValue for DomainControlWorkIntent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Rotation(intent) => {
                encoder.unsigned(0);
                intent.encode(encoder);
            }
            Self::HistoryGrant(intent) => {
                encoder.unsigned(1);
                intent.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Rotation(DomainRotationIntent::decode(decoder)?)),
            1 => Ok(Self::HistoryGrant(Box::new(HistoryKeyGrantIntent::decode(
                decoder,
            )?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Both workflows retain their original device-signed request in the same
/// observation sequence. No preparation is a management or output capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedDomainControl {
    pub id: OperationId,
    pub intent: DomainControlWorkIntent,
    pub request: SignedRequest<DomainProposal>,
}

impl PreparedDomainControl {
    pub fn subject(&self) -> Subject {
        self.request.body.requester.subject
    }

    fn status(&self) -> DomainControlWorkStatus {
        let phase = match &self.request.body.action.change {
            DomainChange::RotateSecret { distribution } => distribution.plan.phase,
            DomainChange::GrantHistory { grant } => grant.plan.recipients.phase,
            _ => unreachable!("only consistent control requests enter the preparation index"),
        };
        DomainControlWorkStatus {
            id: self.id,
            request: self.intent.digest(),
            base: self.intent.base(),
            phase,
            candidate: ObjectId::for_stored_object(&self.request.to_canonical_bytes()),
        }
    }

    fn consistent(&self) -> bool {
        let body = &self.request.body;
        if body.scope != ControlScope::Domain(self.intent.domain())
            || body.predecessor != self.intent.base()
            || body.nonce != self.intent.nonce()
            || self.intent.seal().domain() != self.intent.domain()
            || body.action.seal != self.intent.seal().commitment()
        {
            return false;
        }
        match (&self.intent, &body.action.change) {
            (
                DomainControlWorkIntent::Rotation(intent),
                DomainChange::RotateSecret { distribution },
            ) => {
                distribution.plan.domain == intent.domain
                    && distribution.plan.base == intent.base
                    && distribution.plan.profile == intent.profile
                    && distribution.plan.nonce == intent.nonce
            }
            (
                DomainControlWorkIntent::HistoryGrant(intent),
                DomainChange::GrantHistory { grant },
            ) => grant.plan == intent.plan,
            _ => false,
        }
    }
}

impl WireValue for PreparedDomainControl {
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
            intent: DomainControlWorkIntent::decode(decoder)?,
            request: SignedRequest::decode(decoder)?,
        };
        if !value.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DomainControlWorkStatus {
    id: OperationId,
    request: IntentDigest,
    base: DomainControlId,
    phase: u64,
    candidate: ObjectId,
}

impl From<DomainControlWorkStatus> for DomainRotationStatus {
    fn from(status: DomainControlWorkStatus) -> Self {
        Self {
            id: status.id,
            request: status.request,
            base: status.base,
            phase: status.phase,
            candidate: status.candidate,
        }
    }
}

impl From<DomainControlWorkStatus> for HistoryKeyGrantStatus {
    fn from(status: DomainControlWorkStatus) -> Self {
        Self {
            id: status.id,
            request: status.request,
            base: status.base,
            phase: status.phase,
            candidate: status.candidate,
        }
    }
}

#[derive(Default)]
pub(crate) struct DomainControlWorkIndex {
    prepared: BTreeMap<(Subject, OperationId), IndexedDomainControl>,
}

pub(crate) struct IndexedDomainControl {
    pub preparation: Arc<PreparedDomainControl>,
    pub status: DomainControlWorkStatus,
}

impl DomainControlWorkIndex {
    pub fn get(&self, subject: Subject, id: OperationId) -> Option<&IndexedDomainControl> {
        self.prepared.get(&(subject, id))
    }

    pub fn record(
        &mut self,
        preparation: &Arc<PreparedDomainControl>,
        kernel: &Kernel,
    ) -> Result<DomainControlWorkStatus, IntentError> {
        if !preparation.consistent() {
            return Err(IntentError::InvalidOperation);
        }
        kernel.check_domain_control_preparation(preparation.subject(), &preparation.request)?;
        let key = (preparation.subject(), preparation.id);
        if self.prepared.contains_key(&key) {
            return Err(IntentError::OperationConflict);
        }
        // Hash each complete immutable request once, never on progress reads.
        let status = preparation.status();
        self.prepared.insert(
            key,
            IndexedDomainControl {
                preparation: Arc::clone(preparation),
                status,
            },
        );
        Ok(status)
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(self.prepared.len() as u64);
        for item in self.prepared.values() {
            item.preparation.encode(encoder);
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let count = decoder.array_len()?;
        let mut prepared = BTreeMap::new();
        for _ in 0..count {
            let prep = PreparedDomainControl::decode(decoder)?;
            let key = (prep.subject(), prep.id);
            if prepared.contains_key(&key) {
                return Err(DecodeError::InvalidValue);
            }
            let status = prep.status();
            prepared.insert(
                key,
                IndexedDomainControl {
                    preparation: Arc::new(prep),
                    status,
                },
            );
        }
        Ok(Self { prepared })
    }
}

#[cfg(test)]
mod tests;
