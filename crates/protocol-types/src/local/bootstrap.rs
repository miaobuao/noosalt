use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{LocalBootstrapPlanId, LocalStoreId};

/// Durable explicit first-creation intent. Public local workflow data, not a
/// user identity, resource capability, key protection result or completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalBootstrapIntentV1 {
    pub store: LocalStoreId,
}

impl WireValue for LocalBootstrapIntentV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(b"resource-local-bootstrap-intent-v1");
        self.store.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != b"resource-local-bootstrap-intent-v1" {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self {
            store: LocalStoreId::decode(decoder)?,
        })
    }
}

/// Local initial-session handoff barrier, not user onboarding, CryptoReady,
/// file saving, platform persistence attestation or backup completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalBootstrapCompletionV1 {
    pub store: LocalStoreId,
    pub plan: LocalBootstrapPlanId,
}

impl WireValue for LocalBootstrapCompletionV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.bytes(b"resource-local-bootstrap-completion-v1");
        self.store.encode(encoder);
        self.plan.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != b"resource-local-bootstrap-completion-v1" {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self {
            store: LocalStoreId::decode(decoder)?,
            plan: LocalBootstrapPlanId::decode(decoder)?,
        })
    }
}
