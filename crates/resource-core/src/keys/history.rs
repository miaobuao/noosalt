use resource_crypto::{HpkeReceivingKey, PhaseSecret, open_history_key_envelope};
use resource_types::KeyContextId;

use crate::RuleError;

use super::*;

/// Original public recipient evidence, not a current-access credential. The
/// recipient can already decrypt its signed HPKE bytes offline; installing the
/// result does not complete controls or authorize output of retained metadata.
pub struct HistoryMaterialEvidence<'a> {
    pub binding: &'a PhaseSecretBinding,
    pub context: &'a EnvelopeContextV1,
    pub recipient: EnvelopeRecipientV1,
    pub envelope: &'a KeyEnvelopeV1,
}

impl HistoryMaterialEvidence<'_> {
    pub fn decrypt(&self, receiving: &HpkeReceivingKey) -> Result<PhaseSecret, RuleError> {
        let secret =
            open_history_key_envelope(self.context, &self.recipient, receiving, self.envelope)?;
        if !secret.verify_commitment(&self.binding.context, self.binding.commitment) {
            return Err(resource_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        Ok(secret)
    }
}

/// The recipients are an explicit subset at the grant's policy, not the old
/// phase's recipients. The exact original source is part of the HPKE context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryGrantPlan {
    pub recipients: RecipientPlan,
    pub policy: DomainControlId,
    pub source: PhaseSecretBinding,
}

impl HistoryGrantPlan {
    pub fn context(&self) -> EnvelopeContextV1 {
        EnvelopeContextV1 {
            profile: self.recipients.profile,
            domain: self.recipients.domain,
            phase: self.recipients.phase,
            plan: KeyContextId::for_history_grant_plan(&self.to_canonical_bytes()),
            purpose: SecretPurpose::DomainHistory,
        }
    }
}

impl WireValue for HistoryGrantPlan {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.recipients.encode(encoder);
        self.policy.encode(encoder);
        self.source.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            recipients: RecipientPlan::decode(decoder)?,
            policy: DomainControlId::decode(decoder)?,
            source: PhaseSecretBinding::decode(decoder)?,
        })
    }
}

/// Public candidate data only. The ordinary scoped control signs every byte;
/// the original source commitment, not a new commitment, authenticates the key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryKeyGrant {
    pub plan: HistoryGrantPlan,
    pub envelopes: Vec<KeyEnvelopeV1>,
}

impl WireValue for HistoryKeyGrant {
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
        let plan = HistoryGrantPlan::decode(decoder)?;
        let mut envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        Ok(Self { plan, envelopes })
    }
}

pub(crate) struct HistoryGrantSource {
    pub grant: HistoryKeyGrant,
    context: OnceLock<EnvelopeContextV1>,
}

impl HistoryGrantSource {
    pub fn new(grant: HistoryKeyGrant) -> Self {
        Self {
            grant,
            context: OnceLock::new(),
        }
    }

    pub fn context(&self) -> &EnvelopeContextV1 {
        self.context.get_or_init(|| self.grant.plan.context())
    }
}
