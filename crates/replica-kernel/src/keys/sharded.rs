use std::collections::BTreeMap;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeShardV1, KeyShardNodeRefV1, KeyShardProofV1,
    KeyShardTreeManifestV1, PhaseSecretCommitment, SecretPurpose,
};
use protocol_types::{
    AccessDomainId, DomainControlId, IntentNonce, KeyContextId, ObjectId, ProtocolProfileId,
    UserControlId, UserId,
};

/// Payload of a unified sharded `KeyDistribution`.
/// Single-shard distributions (`<= 64` recipients, or a single member) embed shard 0 inline;
/// multi-shard distributions (`shard_count >= 2`) keep shards external and content-addressed
/// under `plan_root` and `shards_root`.
/// Publicly disclosed key material for a `DomainVisibility::PublicRead` domain.
/// Must match the commitments fixed in `KeyDistribution` (`commitment` and
/// `index_commitment`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicReadKeyMaterial {
    pub phase_secret: [u8; 32],
    pub index_key: [u8; 32],
}

impl WireValue for PublicReadKeyMaterial {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.phase_secret);
        encoder.bytes(&self.index_key);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            phase_secret: decoder.fixed_bytes()?,
            index_key: decoder.fixed_bytes()?,
        })
    }
}

/// Sealed recipient shards (`shard_count == 1` inline, `shard_count >= 2`
/// external content-addressed Merkle tree), or public-read key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyDistributionPayload {
    Inline(Box<KeyEnvelopeShardV1>),
    External,
    PublicRead(Box<PublicReadKeyMaterial>),
}

impl WireValue for KeyDistributionPayload {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inline(shard) => {
                encoder.array(2);
                encoder.unsigned(0);
                shard.encode(encoder);
            }
            Self::External => {
                encoder.array(1);
                encoder.unsigned(1);
            }
            Self::PublicRead(material) => {
                encoder.array(2);
                encoder.unsigned(2);
                material.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        match (len, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Inline(Box::new(KeyEnvelopeShardV1::decode(decoder)?))),
            (1, 1) => Ok(Self::External),
            (2, 2) => Ok(Self::PublicRead(Box::new(PublicReadKeyMaterial::decode(
                decoder,
            )?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Unified Schema `version = 1` sharded key distribution signed inside `DomainChange::RotateSecret`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyDistribution {
    pub domain: AccessDomainId,
    pub base: DomainControlId,
    pub phase: u64,
    pub profile: ProtocolProfileId,
    pub nonce: IntentNonce,
    pub member_count: u32,
    pub recipient_count: u32,
    pub shard_count: u32,
    pub plan_root: ObjectId,
    pub shards_root: ObjectId,
    pub commitment: PhaseSecretCommitment,
    pub payload: KeyDistributionPayload,
}

impl KeyDistribution {
    pub fn is_external(&self) -> bool {
        matches!(self.payload, KeyDistributionPayload::External)
    }

    pub fn is_public_read(&self) -> bool {
        matches!(self.payload, KeyDistributionPayload::PublicRead(_))
    }

    pub fn inline_shard(&self) -> Option<&KeyEnvelopeShardV1> {
        match &self.payload {
            KeyDistributionPayload::Inline(shard) => Some(shard),
            KeyDistributionPayload::External | KeyDistributionPayload::PublicRead(_) => None,
        }
    }

    pub fn public_read_material(&self) -> Option<&PublicReadKeyMaterial> {
        match &self.payload {
            KeyDistributionPayload::PublicRead(material) => Some(material),
            KeyDistributionPayload::Inline(_) | KeyDistributionPayload::External => None,
        }
    }

    /// Cryptographically verify publicly disclosed `phase_secret` and `index_key`
    /// against this distribution's phase commitment and domain index commitment.
    pub fn verify_public_read_material(
        &self,
        material: &PublicReadKeyMaterial,
        expected_index_commitment: protocol_types::envelope::DomainIndexCommitment,
    ) -> Result<(), crate::RuleError> {
        let context = self.context();
        let phase_secret = protocol_crypto::PhaseSecret::from_bytes(material.phase_secret);
        if !phase_secret.verify_commitment(&context, self.commitment) {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        let index_key =
            protocol_crypto::DomainIndexKey::from_bytes(self.domain, material.index_key);
        if !index_key.verify_commitment(expected_index_commitment) {
            return Err(protocol_crypto::CryptoError::IndexCommitmentMismatch.into());
        }
        Ok(())
    }

    pub fn id(&self) -> ObjectId {
        ObjectId::for_stored_object(&self.to_canonical_bytes())
    }

    /// Derive the acyclic `EnvelopeContextV1` for `DomainPhase` from plan-only fields
    /// (zero ciphertexts), matching `KeyDistribution::context()`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn context_for_parts(
        domain: AccessDomainId,
        base: DomainControlId,
        phase: u64,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        member_count: u32,
        recipient_count: u32,
        shard_count: u32,
        plan_root: ObjectId,
    ) -> EnvelopeContextV1 {
        let mut encoder = Encoder::default();
        encoder.array(10);
        SchemaVersion.encode(&mut encoder);
        domain.encode(&mut encoder);
        base.encode(&mut encoder);
        encoder.unsigned(phase);
        profile.encode(&mut encoder);
        nonce.encode(&mut encoder);
        encoder.unsigned(u64::from(member_count));
        encoder.unsigned(u64::from(recipient_count));
        encoder.unsigned(u64::from(shard_count));
        plan_root.encode(&mut encoder);
        let plan_bytes = encoder.into_bytes();
        EnvelopeContextV1 {
            profile,
            domain,
            phase,
            plan: KeyContextId::for_recipient_plan(&plan_bytes),
            purpose: SecretPurpose::DomainPhase,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn index_context_for_parts(
        domain: AccessDomainId,
        base: DomainControlId,
        phase: u64,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        member_count: u32,
        recipient_count: u32,
        shard_count: u32,
        plan_root: ObjectId,
    ) -> EnvelopeContextV1 {
        EnvelopeContextV1 {
            purpose: SecretPurpose::DomainIndex,
            ..Self::context_for_parts(
                domain,
                base,
                phase,
                profile,
                nonce,
                member_count,
                recipient_count,
                shard_count,
                plan_root,
            )
        }
    }

    pub fn context(&self) -> EnvelopeContextV1 {
        Self::context_for_parts(
            self.domain,
            self.base,
            self.phase,
            self.profile,
            self.nonce,
            self.member_count,
            self.recipient_count,
            self.shard_count,
            self.plan_root,
        )
    }

    pub fn index_context(&self) -> EnvelopeContextV1 {
        EnvelopeContextV1 {
            purpose: SecretPurpose::DomainIndex,
            ..self.context()
        }
    }

    pub fn verify_shard_proof(&self, proof: &KeyShardProofV1) -> bool {
        proof.verify(
            self.plan_root,
            self.shards_root,
            self.shard_count,
            self.member_count,
            self.recipient_count,
        )
    }
}

impl WireValue for KeyDistribution {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(13);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.base.encode(encoder);
        encoder.unsigned(self.phase);
        self.profile.encode(encoder);
        self.nonce.encode(encoder);
        encoder.unsigned(u64::from(self.member_count));
        encoder.unsigned(u64::from(self.recipient_count));
        encoder.unsigned(u64::from(self.shard_count));
        self.plan_root.encode(encoder);
        self.shards_root.encode(encoder);
        self.commitment.encode(encoder);
        self.payload.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(13)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let base = DomainControlId::decode(decoder)?;
        let phase = decoder.unsigned()?;
        let profile = ProtocolProfileId::decode(decoder)?;
        let nonce = IntentNonce::decode(decoder)?;
        let member_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let recipient_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let shard_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let plan_root = ObjectId::decode(decoder)?;
        let shards_root = ObjectId::decode(decoder)?;
        let commitment = PhaseSecretCommitment::decode(decoder)?;
        let payload = KeyDistributionPayload::decode(decoder)?;
        match &payload {
            KeyDistributionPayload::Inline(shard) => {
                if member_count == 0
                    || shard_count == 0
                    || member_count < shard_count
                    || shard_count != 1
                    || shard.shard_index != 0
                    || shard.identities.len() != member_count as usize
                    || shard.recipients.len() != recipient_count as usize
                    || shard.plan_leaf_id() != plan_root
                    || shard.shard_leaf_id() != shards_root
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            KeyDistributionPayload::External => {
                if member_count == 0
                    || shard_count == 0
                    || member_count < shard_count
                    || shard_count < 2
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            KeyDistributionPayload::PublicRead(_) => {
                if member_count != 0
                    || recipient_count != 0
                    || shard_count != 0
                    || plan_root != ObjectId::from_bytes([0; 32])
                    || shards_root != ObjectId::from_bytes([0; 32])
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
        }
        Ok(Self {
            domain,
            base,
            phase,
            profile,
            nonce,
            member_count,
            recipient_count,
            shard_count,
            plan_root,
            shards_root,
            commitment,
            payload,
        })
    }
}

/// Complete in-memory 16-ary sharded key distribution tree produced by a management host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardTree {
    shards: Vec<KeyEnvelopeShardV1>,
    leaves: Vec<KeyShardNodeRefV1>,
    root: KeyShardNodeRefV1,
}

impl KeyShardTree {
    pub fn from_shards(shards: Vec<KeyEnvelopeShardV1>) -> Result<Self, DecodeError> {
        if shards.is_empty() || u32::try_from(shards.len()).is_err() {
            return Err(DecodeError::InvalidValue);
        }
        let mut leaves = Vec::with_capacity(shards.len());
        for (idx, shard) in shards.iter().enumerate() {
            shard.validate()?;
            if shard.shard_index as usize != idx {
                return Err(DecodeError::InvalidValue);
            }
            leaves.push(shard.node_ref());
        }
        let root = KeyShardNodeRefV1::merkle_root(&leaves)?;
        Ok(Self {
            shards,
            leaves,
            root,
        })
    }

    /// Compute the exact acyclic `plan_root`, `member_count`, and `recipient_count`
    /// from planned shards before HPKE encryption.
    pub fn compute_plan_root(
        planned: &[(BTreeMap<UserId, UserControlId>, Vec<EnvelopeRecipientV1>)],
    ) -> Result<(ObjectId, u32, u32), DecodeError> {
        if planned.is_empty() || u32::try_from(planned.len()).is_err() {
            return Err(DecodeError::InvalidValue);
        }
        let mut leaves = Vec::with_capacity(planned.len());
        for (idx, (identities, recipients)) in planned.iter().enumerate() {
            let Some((&first_user, _)) = identities.first_key_value() else {
                return Err(DecodeError::InvalidValue);
            };
            let Some((&last_user, _)) = identities.last_key_value() else {
                return Err(DecodeError::InvalidValue);
            };
            let member_count =
                u32::try_from(identities.len()).map_err(|_| DecodeError::IntegerOverflow)?;
            let recipient_count =
                u32::try_from(recipients.len()).map_err(|_| DecodeError::IntegerOverflow)?;
            let shard_index = u32::try_from(idx).map_err(|_| DecodeError::IntegerOverflow)?;
            let plan_digest = KeyEnvelopeShardV1::plan_leaf_id_for_parts(
                shard_index,
                first_user,
                last_user,
                identities,
                recipients,
            );
            leaves.push(KeyShardNodeRefV1 {
                first_user,
                last_user,
                member_count,
                recipient_count,
                plan_digest,
                shard_digest: ObjectId::from_bytes([0u8; 32]),
            });
        }
        let root = KeyShardNodeRefV1::merkle_root(&leaves)?;
        Ok((root.plan_digest, root.member_count, root.recipient_count))
    }

    pub fn plan_root(&self) -> ObjectId {
        self.root.plan_digest
    }

    pub fn shards_root(&self) -> ObjectId {
        self.root.shard_digest
    }

    pub fn member_count(&self) -> u32 {
        self.root.member_count
    }

    pub fn recipient_count(&self) -> u32 {
        self.root.recipient_count
    }

    pub fn shard_count(&self) -> u32 {
        u32::try_from(self.shards.len()).unwrap_or(u32::MAX)
    }

    pub fn shards(&self) -> &[KeyEnvelopeShardV1] {
        &self.shards
    }

    pub fn manifest(&self, distribution: ObjectId) -> KeyShardTreeManifestV1 {
        KeyShardTreeManifestV1 {
            distribution,
            plan_root: self.root.plan_digest,
            shards_root: self.root.shard_digest,
            member_count: self.root.member_count,
            recipient_count: self.root.recipient_count,
            leaves: self.leaves.clone(),
        }
    }

    pub fn proof_for_shard(&self, shard_index: u32) -> Option<KeyShardProofV1> {
        let shard = self.shards.get(shard_index as usize)?.clone();
        self.manifest(ObjectId::from_bytes([0u8; 32]))
            .build_proof(shard)
    }

    pub fn proof_for_user(&self, user: UserId) -> Option<KeyShardProofV1> {
        let manifest = self.manifest(ObjectId::from_bytes([0u8; 32]));
        let idx = manifest.shard_index_for_user(user)?;
        let shard = self.shards.get(idx as usize)?.clone();
        if !shard.identities.contains_key(&user) {
            return None;
        }
        manifest.build_proof(shard)
    }
}
