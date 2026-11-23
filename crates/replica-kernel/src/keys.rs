use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::{
    DomainIndexCommitment, EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeShardV1,
    KeyEnvelopeV1, PhaseSecretCommitment, SecretPurpose,
};
use protocol_types::{
    AccessDomainId, DomainControlId, IntentNonce, KeyContextId, ObjectId, ProtocolProfileId,
    UserControlId, UserId,
};

mod history;
mod phase_access;
mod sharded;
pub(crate) use history::HistoryGrantSource;
pub use history::{HistoryGrantPlan, HistoryKeyGrant, HistoryMaterialEvidence};
pub use phase_access::PhaseAccessGrant;
pub(crate) use phase_access::PhaseAccessGrantSource;
pub use sharded::{KeyDistribution, KeyDistributionPayload, KeyShardTree, PublicReadKeyMaterial};

/// Candidate evidence, not a verified capability. Every selected user's identity
/// cut is present even if that cut has no eligible receiving device. Each
/// enclosing control defines whether the selection must include all members.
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

    pub fn index_context(&self) -> EnvelopeContextV1 {
        EnvelopeContextV1 {
            purpose: SecretPurpose::DomainIndex,
            ..self.context()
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

/// Stable, signed origin of K_index. A decoded binding is never authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainIndexBinding {
    pub domain: AccessDomainId,
    pub genesis: DomainControlId,
    pub commitment: DomainIndexCommitment,
}

impl WireValue for DomainIndexBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.genesis.encode(encoder);
        self.commitment.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            genesis: DomainControlId::decode(decoder)?,
            commitment: DomainIndexCommitment::decode(decoder)?,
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

/// Original signed envelope or public-read distribution data, not a read,
/// publication or secret-store capability. Receipt cannot complete a metadata seal.
pub enum PhaseMaterialEvidenceKind<'a> {
    Envelope {
        context: &'a EnvelopeContextV1,
        recipient: EnvelopeRecipientV1,
        envelope: Box<KeyEnvelopeV1>,
    },
    PublicRead(&'a PublicReadKeyMaterial),
}

pub struct PhaseMaterialEvidence<'a> {
    pub binding: &'a PhaseSecretBinding,
    pub kind: PhaseMaterialEvidenceKind<'a>,
}

impl PhaseMaterialEvidence<'_> {
    pub fn is_public_read(&self) -> bool {
        matches!(self.kind, PhaseMaterialEvidenceKind::PublicRead(_))
    }

    pub fn open_public_read(
        &self,
    ) -> Option<Result<protocol_crypto::PhaseSecret, crate::RuleError>> {
        let PhaseMaterialEvidenceKind::PublicRead(material) = self.kind else {
            return None;
        };
        let secret = protocol_crypto::PhaseSecret::from_bytes(material.phase_secret);
        if !secret.verify_commitment(&self.binding.context, self.binding.commitment) {
            return Some(Err(
                protocol_crypto::CryptoError::SecretCommitmentMismatch.into()
            ));
        }
        Some(Ok(secret))
    }

    pub fn decrypt(
        &self,
        receiving: &protocol_crypto::HpkeReceivingKey,
    ) -> Result<protocol_crypto::PhaseSecret, crate::RuleError> {
        match &self.kind {
            PhaseMaterialEvidenceKind::Envelope {
                context,
                recipient,
                envelope,
            } => {
                let secret =
                    protocol_crypto::open_key_envelope(context, recipient, receiving, envelope)?;
                if !secret.verify_commitment(&self.binding.context, self.binding.commitment) {
                    return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
                }
                Ok(secret)
            }
            PhaseMaterialEvidenceKind::PublicRead(_) => self
                .open_public_read()
                .ok_or(crate::RuleError::InvalidChange)?,
        }
    }
}

/// Shared by policies in one accepted phase. Only immutable public data and
/// proof-verified leaf shards are cached here; current qualification remains
/// the kernel's responsibility.
pub(crate) struct PhaseKeySource {
    pub distribution: KeyDistribution,
    binding: OnceLock<PhaseSecretBinding>,
    index_context: OnceLock<EnvelopeContextV1>,
    installed_shards: Mutex<BTreeMap<u32, Arc<KeyEnvelopeShardV1>>>,
    verified_revision: Mutex<Option<crate::lifetime::Revision>>,
}

impl PhaseKeySource {
    pub fn new(distribution: KeyDistribution) -> Self {
        let mut installed = BTreeMap::new();
        if let Some(shard) = distribution.inline_shard() {
            installed.insert(shard.shard_index, Arc::new(shard.clone()));
        }
        Self {
            distribution,
            binding: OnceLock::new(),
            index_context: OnceLock::new(),
            installed_shards: Mutex::new(installed),
            verified_revision: Mutex::new(None),
        }
    }

    pub fn binding(&self) -> &PhaseSecretBinding {
        self.binding
            .get_or_init(|| PhaseSecretBinding::of(&self.distribution))
    }

    pub fn index_context(&self) -> &EnvelopeContextV1 {
        self.index_context
            .get_or_init(|| self.distribution.index_context())
    }

    pub fn install_verified_shard(&self, shard: KeyEnvelopeShardV1) -> bool {
        let mut shards = self
            .installed_shards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if shards
            .get(&shard.shard_index)
            .is_some_and(|existing| **existing == shard)
        {
            return false;
        }
        shards.insert(shard.shard_index, Arc::new(shard));
        drop(shards);
        *self
            .verified_revision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        true
    }

    pub fn shard_for_user(&self, user: UserId) -> Option<Arc<KeyEnvelopeShardV1>> {
        let shards = self
            .installed_shards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shards
            .values()
            .find(|shard| shard.covers_user(user) && shard.identities.contains_key(&user))
            .map(Arc::clone)
    }

    pub fn has_shard_for_user(&self, user: UserId) -> bool {
        self.shard_for_user(user).is_some()
    }

    pub fn user_control_for(&self, user: UserId) -> Option<UserControlId> {
        self.shard_for_user(user)?.identities.get(&user).copied()
    }

    pub fn installed_shards_snapshot(&self) -> Vec<Arc<KeyEnvelopeShardV1>> {
        self.installed_shards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(Arc::clone)
            .collect()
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

impl PhaseSecretBinding {
    fn of(distribution: &KeyDistribution) -> Self {
        Self {
            context: distribution.context(),
            commitment: distribution.commitment,
            distribution: distribution.id(),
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
