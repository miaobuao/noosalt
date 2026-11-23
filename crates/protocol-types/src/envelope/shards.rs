use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::envelope::{EnvelopeRecipientV1, KeyEnvelopeV1};
use crate::{ObjectId, UserControlId, UserId};

/// Target maximum number of device recipients per sharded key envelope leaf.
/// A single user with more than this many active devices is never split across shards.
pub const KEY_SHARD_TARGET_RECIPIENTS: usize = 64;

/// Fixed arity of internal Merkle nodes in a sharded key distribution tree.
pub const KEY_SHARD_MERKLE_FANOUT: usize = 16;

/// One contiguous sorted partition of a sharded phase key distribution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyEnvelopeShardV1 {
    pub shard_index: u32,
    pub first_user: UserId,
    pub last_user: UserId,
    pub identities: BTreeMap<UserId, UserControlId>,
    pub recipients: Vec<EnvelopeRecipientV1>,
    pub envelopes: Vec<KeyEnvelopeV1>,
    pub index_envelopes: Vec<KeyEnvelopeV1>,
}

impl KeyEnvelopeShardV1 {
    /// Validate canonical ordering, non-empty member bounds, and exact recipient alignment.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let Some((&min_user, _)) = self.identities.first_key_value() else {
            return Err(DecodeError::InvalidValue);
        };
        let Some((&max_user, _)) = self.identities.last_key_value() else {
            return Err(DecodeError::InvalidValue);
        };
        if self.first_user != min_user || self.last_user != max_user {
            return Err(DecodeError::InvalidValue);
        }
        if u32::try_from(self.identities.len()).is_err()
            || u32::try_from(self.recipients.len()).is_err()
        {
            return Err(DecodeError::IntegerOverflow);
        }
        for window in self.recipients.windows(2) {
            if window[0] >= window[1] {
                return Err(DecodeError::NonCanonical);
            }
        }
        if self
            .recipients
            .iter()
            .any(|recipient| !self.identities.contains_key(&recipient.user))
        {
            return Err(DecodeError::InvalidValue);
        }
        if self.envelopes.len() != self.recipients.len()
            || self.index_envelopes.len() != self.recipients.len()
            || !self
                .recipients
                .iter()
                .eq(self.envelopes.iter().map(|e| &e.recipient))
            || !self
                .recipients
                .iter()
                .eq(self.index_envelopes.iter().map(|e| &e.recipient))
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    pub fn covers_user(&self, user: UserId) -> bool {
        self.first_user <= user && user <= self.last_user
    }

    /// Acyclic plan commitment over `[SchemaVersion, shard_index, first_user, last_user, identities, recipients]`.
    /// Excludes all HPKE ciphertexts so `EnvelopeContextV1` AAD has no hash cycle.
    pub fn plan_leaf_id(&self) -> ObjectId {
        Self::plan_leaf_id_for_parts(
            self.shard_index,
            self.first_user,
            self.last_user,
            &self.identities,
            &self.recipients,
        )
    }

    /// Compute `plan_leaf_id` before encrypting HPKE envelopes.
    pub fn plan_leaf_id_for_parts(
        shard_index: u32,
        first_user: UserId,
        last_user: UserId,
        identities: &BTreeMap<UserId, UserControlId>,
        recipients: &[EnvelopeRecipientV1],
    ) -> ObjectId {
        struct PlanLeaf<'a> {
            shard_index: u32,
            first_user: UserId,
            last_user: UserId,
            identities: &'a BTreeMap<UserId, UserControlId>,
            recipients: &'a [EnvelopeRecipientV1],
        }
        impl WireValue for PlanLeaf<'_> {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(u64::from(self.shard_index));
                self.first_user.encode(encoder);
                self.last_user.encode(encoder);
                encoder.array(self.identities.len() as u64);
                for (user, control) in self.identities {
                    encoder.array(2);
                    user.encode(encoder);
                    control.encode(encoder);
                }
                encoder.array(self.recipients.len() as u64);
                for recipient in self.recipients {
                    recipient.encode(encoder);
                }
            }
            fn decode(_decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Err(DecodeError::UnsupportedProfile)
            }
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-key-shard-plan-leaf-v1");
        let leaf = PlanLeaf {
            shard_index,
            first_user,
            last_user,
            identities,
            recipients,
        };
        ObjectId::from_bytes(*Encoder::hash(&leaf, hasher).as_bytes())
    }

    /// Domain-separated commitment over the full canonical shard bytes (including ciphertexts).
    pub fn shard_leaf_id(&self) -> ObjectId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-key-shard-leaf-v1");
        ObjectId::from_bytes(*Encoder::hash(self, hasher).as_bytes())
    }

    pub fn node_ref(&self) -> KeyShardNodeRefV1 {
        KeyShardNodeRefV1 {
            first_user: self.first_user,
            last_user: self.last_user,
            member_count: u32::try_from(self.identities.len()).unwrap_or(u32::MAX),
            recipient_count: u32::try_from(self.recipients.len()).unwrap_or(u32::MAX),
            plan_digest: self.plan_leaf_id(),
            shard_digest: self.shard_leaf_id(),
        }
    }
}

impl WireValue for KeyEnvelopeShardV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.shard_index));
        self.first_user.encode(encoder);
        self.last_user.encode(encoder);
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
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let shard_index =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let first_user = UserId::decode(decoder)?;
        let last_user = UserId::decode(decoder)?;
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
        let mut envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        let mut index_envelopes = Vec::new();
        for _ in 0..decoder.array_len()? {
            index_envelopes.push(KeyEnvelopeV1::decode(decoder)?);
        }
        let shard = Self {
            shard_index,
            first_user,
            last_user,
            identities,
            recipients,
            envelopes,
            index_envelopes,
        };
        shard.validate()?;
        Ok(shard)
    }
}

/// Summary reference to one leaf shard or internal branch of a 16-ary key shard Merkle tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyShardNodeRefV1 {
    pub first_user: UserId,
    pub last_user: UserId,
    pub member_count: u32,
    pub recipient_count: u32,
    pub plan_digest: ObjectId,
    pub shard_digest: ObjectId,
}

impl KeyShardNodeRefV1 {
    pub fn covers_user(&self, user: UserId) -> bool {
        self.first_user <= user && user <= self.last_user
    }

    /// Aggregate `1..=KEY_SHARD_MERKLE_FANOUT` strictly ascending non-overlapping child nodes.
    pub fn aggregate_branch(children: &[Self]) -> Result<Self, DecodeError> {
        if children.is_empty() || children.len() > KEY_SHARD_MERKLE_FANOUT {
            return Err(DecodeError::InvalidValue);
        }
        let mut member_count = 0_u32;
        let mut recipient_count = 0_u32;
        for (idx, child) in children.iter().enumerate() {
            if child.first_user > child.last_user || child.member_count == 0 {
                return Err(DecodeError::InvalidValue);
            }
            if idx > 0 && children[idx - 1].last_user >= child.first_user {
                return Err(DecodeError::InvalidValue);
            }
            member_count = member_count
                .checked_add(child.member_count)
                .ok_or(DecodeError::IntegerOverflow)?;
            recipient_count = recipient_count
                .checked_add(child.recipient_count)
                .ok_or(DecodeError::IntegerOverflow)?;
        }

        struct PlanBranch<'a>(&'a [KeyShardNodeRefV1]);
        impl WireValue for PlanBranch<'_> {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.array(self.0.len() as u64);
                for child in self.0 {
                    encoder.array(5);
                    child.first_user.encode(encoder);
                    child.last_user.encode(encoder);
                    encoder.unsigned(u64::from(child.member_count));
                    encoder.unsigned(u64::from(child.recipient_count));
                    child.plan_digest.encode(encoder);
                }
            }
            fn decode(_decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Err(DecodeError::UnsupportedProfile)
            }
        }

        struct ShardBranch<'a>(&'a [KeyShardNodeRefV1]);
        impl WireValue for ShardBranch<'_> {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.array(self.0.len() as u64);
                for child in self.0 {
                    child.encode(encoder);
                }
            }
            fn decode(_decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Err(DecodeError::UnsupportedProfile)
            }
        }

        let mut plan_hasher = blake3::Hasher::new();
        plan_hasher.update(b"noosalt-key-shard-plan-branch-v1");
        let plan_digest =
            ObjectId::from_bytes(*Encoder::hash(&PlanBranch(children), plan_hasher).as_bytes());

        let mut shard_hasher = blake3::Hasher::new();
        shard_hasher.update(b"noosalt-key-shard-branch-v1");
        let shard_digest =
            ObjectId::from_bytes(*Encoder::hash(&ShardBranch(children), shard_hasher).as_bytes());

        let (Some(first), Some(last)) = (children.first(), children.last()) else {
            return Err(DecodeError::InvalidValue);
        };
        Ok(Self {
            first_user: first.first_user,
            last_user: last.last_user,
            member_count,
            recipient_count,
            plan_digest,
            shard_digest,
        })
    }

    /// Deterministically compute the root of a 16-ary Merkle tree over `leaves`.
    pub fn merkle_root(leaves: &[Self]) -> Result<Self, DecodeError> {
        if leaves.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        if u32::try_from(leaves.len()).is_err() {
            return Err(DecodeError::IntegerOverflow);
        }
        for (idx, leaf) in leaves.iter().enumerate() {
            if leaf.first_user > leaf.last_user || leaf.member_count == 0 {
                return Err(DecodeError::InvalidValue);
            }
            if idx > 0 && leaves[idx - 1].last_user >= leaf.first_user {
                return Err(DecodeError::InvalidValue);
            }
        }
        if leaves.len() == 1 {
            return Ok(leaves[0]);
        }
        let mut level: Vec<Self> = leaves.to_vec();
        while level.len() > 1 {
            let mut next_level = Vec::with_capacity(level.len().div_ceil(KEY_SHARD_MERKLE_FANOUT));
            for chunk in level.chunks(KEY_SHARD_MERKLE_FANOUT) {
                next_level.push(Self::aggregate_branch(chunk)?);
            }
            level = next_level;
        }
        Ok(level[0])
    }
}

impl WireValue for KeyShardNodeRefV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.first_user.encode(encoder);
        self.last_user.encode(encoder);
        encoder.unsigned(u64::from(self.member_count));
        encoder.unsigned(u64::from(self.recipient_count));
        self.plan_digest.encode(encoder);
        self.shard_digest.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let first_user = UserId::decode(decoder)?;
        let last_user = UserId::decode(decoder)?;
        let member_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let recipient_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let plan_digest = ObjectId::decode(decoder)?;
        let shard_digest = ObjectId::decode(decoder)?;
        if first_user > last_user || member_count == 0 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            first_user,
            last_user,
            member_count,
            recipient_count,
            plan_digest,
            shard_digest,
        })
    }
}

/// One sibling group along the path from a leaf shard to the tree root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardProofLevelV1 {
    pub child_index: u8,
    pub children: Vec<KeyShardNodeRefV1>,
}

impl WireValue for KeyShardProofLevelV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.unsigned(u64::from(self.child_index));
        encoder.array(self.children.len() as u64);
        for child in &self.children {
            child.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let child_index =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let (len, mut children) =
            decoder.bounded_vec_max::<KeyShardNodeRefV1>(KEY_SHARD_MERKLE_FANOUT)?;
        if len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        for _ in 0..len {
            let child = KeyShardNodeRefV1::decode(decoder)?;
            if children
                .last()
                .is_some_and(|prev: &KeyShardNodeRefV1| prev.last_user >= child.first_user)
            {
                return Err(DecodeError::InvalidValue);
            }
            children.push(child);
        }
        if usize::from(child_index) >= children.len() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            child_index,
            children,
        })
    }
}

/// Self-verifying O(log_16 S) inclusion proof for one `KeyEnvelopeShardV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardProofV1 {
    pub shard: KeyEnvelopeShardV1,
    pub levels: Vec<KeyShardProofLevelV1>,
}

impl KeyShardProofV1 {
    pub fn verify(
        &self,
        expected_plan_root: ObjectId,
        expected_shards_root: ObjectId,
        expected_shard_count: u32,
        expected_member_count: u32,
        expected_recipient_count: u32,
    ) -> bool {
        if expected_shard_count == 0
            || expected_member_count == 0
            || self.shard.shard_index >= expected_shard_count
            || self.shard.validate().is_err()
        {
            return false;
        }
        let fanout = u32::try_from(KEY_SHARD_MERKLE_FANOUT).unwrap_or(16);
        let mut level_width = expected_shard_count;
        let mut expected_idx = self.shard.shard_index;
        let mut current = self.shard.node_ref();
        let mut level_iter = self.levels.iter();
        while level_width > 1 {
            let Some(level) = level_iter.next() else {
                return false;
            };
            let group = expected_idx / fanout;
            let pos_in_group = (expected_idx % fanout) as usize;
            let group_start = group * fanout;
            let expected_group_len = (level_width - group_start).min(fanout) as usize;
            if usize::from(level.child_index) != pos_in_group
                || level.children.len() != expected_group_len
                || level.children.get(pos_in_group) != Some(&current)
            {
                return false;
            }
            let Ok(parent) = KeyShardNodeRefV1::aggregate_branch(&level.children) else {
                return false;
            };
            current = parent;
            expected_idx = group;
            level_width = level_width.div_ceil(fanout);
        }
        if level_iter.next().is_some() {
            return false;
        }
        current.plan_digest == expected_plan_root
            && current.shard_digest == expected_shards_root
            && current.member_count == expected_member_count
            && current.recipient_count == expected_recipient_count
    }
}

impl WireValue for KeyShardProofV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.shard.encode(encoder);
        encoder.array(self.levels.len() as u64);
        for level in &self.levels {
            level.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let shard = KeyEnvelopeShardV1::decode(decoder)?;
        let mut levels = Vec::new();
        for _ in 0..decoder.array_len()? {
            levels.push(KeyShardProofLevelV1::decode(decoder)?);
        }
        Ok(Self { shard, levels })
    }
}

/// Compact leaf-index manifest persisted by a tree producer to locate any user's
/// shard in O(log S) and synthesize inclusion proofs on demand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyShardTreeManifestV1 {
    pub distribution: ObjectId,
    pub plan_root: ObjectId,
    pub shards_root: ObjectId,
    pub member_count: u32,
    pub recipient_count: u32,
    pub leaves: Vec<KeyShardNodeRefV1>,
}

impl KeyShardTreeManifestV1 {
    pub fn shard_index_for_user(&self, user: UserId) -> Option<u32> {
        self.leaves
            .binary_search_by(|leaf| {
                if user < leaf.first_user {
                    Ordering::Greater
                } else if user > leaf.last_user {
                    Ordering::Less
                } else {
                    Ordering::Equal
                }
            })
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    /// Rebuild 16-ary internal Merkle levels from `self.leaves` in memory and construct
    /// a verified `KeyShardProofV1` for `shard`.
    pub fn build_proof(&self, shard: KeyEnvelopeShardV1) -> Option<KeyShardProofV1> {
        if shard.validate().is_err() {
            return None;
        }
        let idx = usize::try_from(shard.shard_index).ok()?;
        let expected_leaf = self.leaves.get(idx)?;
        if *expected_leaf != shard.node_ref() {
            return None;
        }
        let mut levels = Vec::new();
        let mut current_level = self.leaves.clone();
        let mut current_idx = idx;
        while current_level.len() > 1 {
            let group = current_idx / KEY_SHARD_MERKLE_FANOUT;
            let pos_in_group = current_idx % KEY_SHARD_MERKLE_FANOUT;
            let group_start = group * KEY_SHARD_MERKLE_FANOUT;
            let group_end = (group_start + KEY_SHARD_MERKLE_FANOUT).min(current_level.len());
            levels.push(KeyShardProofLevelV1 {
                child_index: u8::try_from(pos_in_group).ok()?,
                children: current_level[group_start..group_end].to_vec(),
            });
            let mut next_level =
                Vec::with_capacity(current_level.len().div_ceil(KEY_SHARD_MERKLE_FANOUT));
            for chunk in current_level.chunks(KEY_SHARD_MERKLE_FANOUT) {
                next_level.push(KeyShardNodeRefV1::aggregate_branch(chunk).ok()?);
            }
            current_level = next_level;
            current_idx = group;
        }
        let proof = KeyShardProofV1 { shard, levels };
        let shard_count = u32::try_from(self.leaves.len()).ok()?;
        proof
            .verify(
                self.plan_root,
                self.shards_root,
                shard_count,
                self.member_count,
                self.recipient_count,
            )
            .then_some(proof)
    }
}

impl WireValue for KeyShardTreeManifestV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.distribution.encode(encoder);
        self.plan_root.encode(encoder);
        self.shards_root.encode(encoder);
        encoder.unsigned(u64::from(self.member_count));
        encoder.unsigned(u64::from(self.recipient_count));
        encoder.array(self.leaves.len() as u64);
        for leaf in &self.leaves {
            leaf.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let distribution = ObjectId::decode(decoder)?;
        let plan_root = ObjectId::decode(decoder)?;
        let shards_root = ObjectId::decode(decoder)?;
        let member_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let recipient_count =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
        let mut leaves = Vec::new();
        for _ in 0..decoder.array_len()? {
            leaves.push(KeyShardNodeRefV1::decode(decoder)?);
        }
        let root = KeyShardNodeRefV1::merkle_root(&leaves)?;
        if root.plan_digest != plan_root
            || root.shard_digest != shards_root
            || root.member_count != member_count
            || root.recipient_count != recipient_count
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            distribution,
            plan_root,
            shards_root,
            member_count,
            recipient_count,
            leaves,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceId, ReceivingKeyId};

    fn user(index: u32) -> UserId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&index.to_be_bytes());
        UserId::from_bytes(bytes)
    }

    fn make_shard(shard_index: u32, start_user: u32, count: u32) -> KeyEnvelopeShardV1 {
        let mut identities = BTreeMap::new();
        let mut recipients = Vec::new();
        let mut envelopes = Vec::new();
        let mut index_envelopes = Vec::new();
        for i in start_user..(start_user + count) {
            let u = user(i);
            let ctrl =
                UserControlId::from_object_id(ObjectId::from_bytes([i.to_le_bytes()[0]; 32]));
            identities.insert(u, ctrl);
            let recipient = EnvelopeRecipientV1 {
                user: u,
                device: DeviceId::from_bytes([1u8; 32]),
                key_id: ReceivingKeyId::from_bytes([2u8; 32]),
                public_key: [3u8; 32],
            };
            envelopes.push(KeyEnvelopeV1 {
                recipient: recipient.clone(),
                encapsulated_key: [4u8; 32],
                ciphertext: [5u8; 48],
            });
            index_envelopes.push(KeyEnvelopeV1 {
                recipient: recipient.clone(),
                encapsulated_key: [6u8; 32],
                ciphertext: [7u8; 48],
            });
            recipients.push(recipient);
        }
        KeyEnvelopeShardV1 {
            shard_index,
            first_user: user(start_user),
            last_user: user(start_user + count - 1),
            identities,
            recipients,
            envelopes,
            index_envelopes,
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn shard_codec_and_merkle_proof_verify_and_reject_tamper() {
        let shards: Vec<_> = (0..18u32)
            .map(|idx| make_shard(idx, idx * 4 + 1, 4))
            .collect();
        for shard in &shards {
            let bytes = shard.to_canonical_bytes();
            assert_eq!(
                KeyEnvelopeShardV1::from_canonical_bytes(&bytes),
                Ok(shard.clone())
            );
        }
        let leaves: Vec<_> = shards.iter().map(KeyEnvelopeShardV1::node_ref).collect();
        let root = KeyShardNodeRefV1::merkle_root(&leaves).unwrap();
        let manifest = KeyShardTreeManifestV1 {
            distribution: ObjectId::from_bytes([0xaa; 32]),
            plan_root: root.plan_digest,
            shards_root: root.shard_digest,
            member_count: root.member_count,
            recipient_count: root.recipient_count,
            leaves,
        };
        assert_eq!(
            KeyShardTreeManifestV1::from_canonical_bytes(&manifest.to_canonical_bytes()),
            Ok(manifest.clone())
        );
        assert_eq!(manifest.shard_index_for_user(user(0)), None);
        assert_eq!(manifest.shard_index_for_user(user(1)), Some(0));
        assert_eq!(manifest.shard_index_for_user(user(72)), Some(17));
        assert_eq!(manifest.shard_index_for_user(user(73)), None);

        let shard_count = u32::try_from(shards.len()).unwrap();
        let fanout = u32::try_from(KEY_SHARD_MERKLE_FANOUT).unwrap();
        for (idx, shard) in shards.iter().enumerate() {
            let proof = manifest.build_proof(shard.clone()).unwrap();
            assert_eq!(proof.levels.len(), 2);
            let encoded = proof.to_canonical_bytes();
            let decoded = KeyShardProofV1::from_canonical_bytes(&encoded).unwrap();
            assert_eq!(decoded, proof);
            assert!(decoded.verify(
                root.plan_digest,
                root.shard_digest,
                shard_count,
                root.member_count,
                root.recipient_count,
            ));

            // Tampering ciphertext changes shard_digest (failing verify) while preserving plan_leaf_id.
            let mut tampered = decoded.clone();
            let orig_plan = tampered.shard.plan_leaf_id();
            tampered.shard.envelopes[0].ciphertext[0] ^= 1;
            assert_eq!(tampered.shard.plan_leaf_id(), orig_plan);
            assert!(!tampered.verify(
                root.plan_digest,
                root.shard_digest,
                shard_count,
                root.member_count,
                root.recipient_count,
            ));

            // Wrong tree height fails verify for every shard.
            assert!(!decoded.verify(
                root.plan_digest,
                root.shard_digest,
                fanout,
                root.member_count,
                root.recipient_count,
            ));
            assert!(!decoded.verify(
                root.plan_digest,
                root.shard_digest,
                fanout * fanout + 1,
                root.member_count,
                root.recipient_count,
            ));
            // Wrong trailing group width fails verify for shards in that group.
            if idx >= KEY_SHARD_MERKLE_FANOUT {
                assert!(!decoded.verify(
                    root.plan_digest,
                    root.shard_digest,
                    shard_count + 1,
                    root.member_count,
                    root.recipient_count,
                ));
            }

            // Swapping shard_index fails verify.
            let mut wrong_idx = decoded;
            wrong_idx.shard.shard_index = u32::try_from((idx + 1) % shards.len()).unwrap();
            assert!(!wrong_idx.verify(
                root.plan_digest,
                root.shard_digest,
                shard_count,
                root.member_count,
                root.recipient_count,
            ));
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn shard_decode_rejects_empty_unsorted_and_mismatched_bounds() {
        let mut bad_bounds = make_shard(0, 1, 2);
        bad_bounds.first_user = user(2);
        assert!(
            KeyEnvelopeShardV1::from_canonical_bytes(&bad_bounds.to_canonical_bytes()).is_err()
        );

        let mut bad_env = make_shard(0, 1, 2);
        bad_env.envelopes.pop();
        assert!(KeyEnvelopeShardV1::from_canonical_bytes(&bad_env.to_canonical_bytes()).is_err());

        let mut bad_idx = make_shard(0, 1, 2);
        bad_idx.index_envelopes.reverse();
        assert!(KeyEnvelopeShardV1::from_canonical_bytes(&bad_idx.to_canonical_bytes()).is_err());

        let overlap = [
            make_shard(0, 1, 2).node_ref(),
            make_shard(1, 2, 2).node_ref(),
        ];
        assert!(KeyShardNodeRefV1::aggregate_branch(&overlap).is_err());
    }
}
