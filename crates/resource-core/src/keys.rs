use std::collections::BTreeMap;

use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, SecretPurpose,
};
use resource_types::{
    AccessDomainId, DomainControlId, IntentNonce, KeyContextId, ProtocolProfileId, UserControlId,
    UserId,
};

/// Candidate evidence, not a verified capability. Every member's identity cut
/// is present even if that cut has no eligible receiving device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientPlan {
    pub domain: AccessDomainId,
    pub base: DomainControlId,
    pub phase: u64,
    pub profile: ProtocolProfileId,
    pub nonce: IntentNonce,
    pub identities: BTreeMap<UserId, UserControlId>,
    pub recipients: Vec<EnvelopeRecipientV1>,
}

impl RecipientPlan {
    pub fn context(&self) -> EnvelopeContextV1 {
        EnvelopeContextV1 {
            profile: self.profile,
            domain: self.domain,
            phase: self.phase,
            plan: KeyContextId::for_recipient_plan(&self.to_canonical_bytes()),
            purpose: SecretPurpose::DomainPhase,
        }
    }
}

impl WireValue for RecipientPlan {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.base.encode(encoder);
        encoder.unsigned(self.phase);
        self.profile.encode(encoder);
        self.nonce.encode(encoder);
        encoder.array(self.identities.len() as u64);
        for (user, control) in &self.identities {
            encoder.array(2);
            user.encode(encoder);
            control.encode(encoder);
        }
        encoder.array(self.recipients.len() as u64);
        for recipient in &self.recipients {
            recipient.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let base = DomainControlId::decode(decoder)?;
        let phase = decoder.unsigned()?;
        let profile = ProtocolProfileId::decode(decoder)?;
        let nonce = IntentNonce::decode(decoder)?;
        let mut identities = BTreeMap::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let user = UserId::decode(decoder)?;
            let control = UserControlId::decode(decoder)?;
            if identities
                .last_key_value()
                .is_some_and(|(last, _)| *last >= user)
            {
                return Err(DecodeError::NonCanonical);
            }
            identities.insert(user, control);
        }
        let mut recipients = Vec::new();
        for _ in 0..decoder.array_len()? {
            let recipient = EnvelopeRecipientV1::decode(decoder)?;
            if recipients.last().is_some_and(|last| last >= &recipient) {
                return Err(DecodeError::NonCanonical);
            }
            recipients.push(recipient);
        }
        Ok(Self {
            domain,
            base,
            phase,
            profile,
            nonce,
            identities,
            recipients,
        })
    }
}

/// The enclosing scoped control signs both the plan and every envelope byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyDistribution {
    pub plan: RecipientPlan,
    pub envelopes: Vec<KeyEnvelopeV1>,
}

impl WireValue for KeyDistribution {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.plan.encode(encoder);
        encoder.array(self.envelopes.len() as u64);
        for envelope in &self.envelopes {
            envelope.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let plan = RecipientPlan::decode(decoder)?;
        let mut envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        Ok(Self { plan, envelopes })
    }
}
