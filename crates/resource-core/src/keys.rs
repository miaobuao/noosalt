use std::collections::BTreeMap;

use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, SecretPurpose,
};
use resource_types::{
    AccessDomainId, DomainControlId, IntentNonce, KeyContextId, ProtocolProfileId, UserControlId,
    UserId,
};

use crate::control::ModelValue;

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
            plan: KeyContextId::for_recipient_plan(&self.model_bytes()),
            purpose: SecretPurpose::DomainPhase,
        }
    }
}

impl ModelValue for RecipientPlan {
    fn encode_model(&self, encoder: &mut Encoder) {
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
}

/// The enclosing scoped control signs both the plan and every envelope byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyDistribution {
    pub plan: RecipientPlan,
    pub envelopes: Vec<KeyEnvelopeV1>,
}

impl ModelValue for KeyDistribution {
    fn encode_model(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.plan.encode_model(encoder);
        encoder.array(self.envelopes.len() as u64);
        for envelope in &self.envelopes {
            envelope.encode(encoder);
        }
    }
}
