use std::collections::BTreeMap;

use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, PhaseSecretCommitment, SecretPurpose,
};
use resource_types::{
    AccessDomainId, DomainControlId, IntentNonce, KeyContextId, ObjectId, ProtocolProfileId,
    UserControlId, UserId,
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

/// The scoped control signs the plan, secret commitment and every envelope byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyDistribution {
    pub plan: RecipientPlan,
    pub commitment: PhaseSecretCommitment,
    pub envelopes: Vec<KeyEnvelopeV1>,
}

impl WireValue for KeyDistribution {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.plan.encode(encoder);
        self.commitment.encode(encoder);
        encoder.array(self.envelopes.len() as u64);
        for envelope in &self.envelopes {
            envelope.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        let plan = RecipientPlan::decode(decoder)?;
        let commitment = PhaseSecretCommitment::decode(decoder)?;
        let mut envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        Ok(Self {
            plan,
            commitment,
            envelopes,
        })
    }
}

/// Exact public source of protected phase material, not a key or capability.
/// The plan context alone does not commit to the complete envelope bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhaseSecretBinding {
    pub context: EnvelopeContextV1,
    pub commitment: PhaseSecretCommitment,
    pub distribution: ObjectId,
}

impl PhaseSecretBinding {
    pub(crate) fn of(distribution: &KeyDistribution) -> Self {
        Self {
            context: distribution.plan.context(),
            commitment: distribution.commitment,
            distribution: ObjectId::for_stored_object(&distribution.to_canonical_bytes()),
        }
    }
}

impl WireValue for PhaseSecretBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.context.encode(encoder);
        self.commitment.encode(encoder);
        self.distribution.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            context: EnvelopeContextV1::decode(decoder)?,
            commitment: PhaseSecretCommitment::decode(decoder)?,
            distribution: ObjectId::decode(decoder)?,
        };
        if binding.context.purpose != SecretPurpose::DomainPhase {
            return Err(DecodeError::InvalidValue);
        }
        Ok(binding)
    }
}
