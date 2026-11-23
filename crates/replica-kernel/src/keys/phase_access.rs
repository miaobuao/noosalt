use std::sync::{Mutex, OnceLock};

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::{EnvelopeContextV1, KeyEnvelopeV1};

use super::{PhaseSecretBinding, RecipientPlan};

/// Incremental O(1) key distribution for adding one user's devices into an
/// active phase without bumping `state.phase` or re-encrypting for existing members.
///
/// The enclosed HPKE envelopes encrypt the existing `PhaseSecret` under `plan.context()`
/// and `DomainIndexKey` under `plan.index_context()`, while verification still checks the
/// original `source_binding.commitment`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhaseAccessGrant {
    pub plan: RecipientPlan,
    pub source_binding: PhaseSecretBinding,
    pub envelopes: Vec<KeyEnvelopeV1>,
    pub index_envelopes: Vec<KeyEnvelopeV1>,
}

impl WireValue for PhaseAccessGrant {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.plan.encode(encoder);
        self.source_binding.encode(encoder);
        encoder.array(self.envelopes.len() as u64);
        for envelope in &self.envelopes {
            envelope.encode(encoder);
        }
        encoder.array(self.index_envelopes.len() as u64);
        for envelope in &self.index_envelopes {
            envelope.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let plan = RecipientPlan::decode(decoder)?;
        let source_binding = PhaseSecretBinding::decode(decoder)?;
        let mut envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        let mut index_envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            index_envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        if plan.identities.len() != 1
            || plan.domain != source_binding.context.domain
            || plan.phase != source_binding.context.phase
            || plan.profile != source_binding.context.profile
            || !plan
                .recipients
                .iter()
                .eq(envelopes.iter().map(|e| &e.recipient))
            || !plan
                .recipients
                .iter()
                .eq(index_envelopes.iter().map(|e| &e.recipient))
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            plan,
            source_binding,
            envelopes,
            index_envelopes,
        })
    }
}

pub(crate) struct PhaseAccessGrantSource {
    pub grant: PhaseAccessGrant,
    phase_context: OnceLock<EnvelopeContextV1>,
    index_context: OnceLock<EnvelopeContextV1>,
    verified_revision: Mutex<Option<crate::lifetime::Revision>>,
}

impl PhaseAccessGrantSource {
    pub fn new(grant: PhaseAccessGrant) -> Self {
        Self {
            grant,
            phase_context: OnceLock::new(),
            index_context: OnceLock::new(),
            verified_revision: Mutex::new(None),
        }
    }

    pub fn phase_context(&self) -> &EnvelopeContextV1 {
        self.phase_context.get_or_init(|| self.grant.plan.context())
    }

    pub fn index_context(&self) -> &EnvelopeContextV1 {
        self.index_context
            .get_or_init(|| self.grant.plan.index_context())
    }

    pub fn is_verified_at(&self, revision: &crate::lifetime::Revision) -> bool {
        self.verified_revision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|cached| cached == revision)
    }

    pub fn mark_verified_at(&self, revision: crate::lifetime::Revision) {
        *self
            .verified_revision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(revision);
    }
}
