use std::collections::BTreeSet;

use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::envelope::{KeyEnvelopeShardV1, KeyShardProofV1, KeyShardTreeManifestV1};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{AccessDomainId, LocalRecordId, ObjectId, UserId};
use replica_kernel::keys::KeyShardTree;
use replica_kernel::repository::{RecordWrite, Repository};

use crate::IntentError;
use crate::store::EncryptedStore;

pub(crate) const PURPOSE: LocalRecordPurpose = LocalRecordPurpose::KeyDistributionShard;

fn tree_locator(distribution: ObjectId) -> [u8; 36] {
    let mut locator = [0u8; 36];
    locator[..4].copy_from_slice(b"tree");
    locator[4..].copy_from_slice(distribution.as_bytes());
    locator
}

fn leaf_locator(distribution: ObjectId, shard_index: u32) -> [u8; 40] {
    let mut locator = [0u8; 40];
    locator[..4].copy_from_slice(b"leaf");
    locator[4..36].copy_from_slice(distribution.as_bytes());
    locator[36..].copy_from_slice(&shard_index.to_be_bytes());
    locator
}

fn proof_locator(distribution: ObjectId, shard_index: u32) -> [u8; 41] {
    let mut locator = [0u8; 41];
    locator[..5].copy_from_slice(b"proof");
    locator[5..37].copy_from_slice(distribution.as_bytes());
    locator[37..].copy_from_slice(&shard_index.to_be_bytes());
    locator
}

pub(crate) fn tree_key<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
) -> Result<LocalRecordId, IntentError> {
    store.record_key(PURPOSE, &tree_locator(distribution))
}

pub(crate) fn leaf_key<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    shard_index: u32,
) -> Result<LocalRecordId, IntentError> {
    store.record_key(PURPOSE, &leaf_locator(distribution, shard_index))
}

pub(crate) fn proof_key<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    shard_index: u32,
) -> Result<LocalRecordId, IntentError> {
    store.record_key(PURPOSE, &proof_locator(distribution, shard_index))
}

/// Prepare encrypted `RecordWrite`s for the tree manifest and all leaf shards of an
/// `External` `KeyDistribution`, skipping any records already persisted with identical data.
pub(crate) fn prepare_tree_writes<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    tree: &KeyShardTree,
    entropy: &mut impl EntropySource,
) -> Result<Vec<RecordWrite>, IntentError> {
    let mut writes = Vec::new();
    let manifest = tree.manifest(distribution);
    let m_key = tree_key(store, distribution)?;
    if let Some((existing, _)) = store.read::<KeyShardTreeManifestV1>(m_key, PURPOSE)? {
        if existing != manifest {
            return Err(IntentError::InvalidSessionState);
        }
    } else {
        writes.push(store.prepare_write(m_key, PURPOSE, None, &manifest, entropy)?);
    }
    for shard in tree.shards() {
        let l_key = leaf_key(store, distribution, shard.shard_index)?;
        if let Some((existing, _)) = store.read::<KeyEnvelopeShardV1>(l_key, PURPOSE)? {
            if existing != *shard {
                return Err(IntentError::InvalidSessionState);
            }
        } else {
            writes.push(store.prepare_write(l_key, PURPOSE, None, shard, entropy)?);
        }
    }
    Ok(writes)
}

/// Prepare an encrypted `RecordWrite` for a verified peer `KeyShardProofV1`,
/// returning `Ok(None)` if the identical proof is already persisted.
pub(crate) fn prepare_proof_write<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    proof: &KeyShardProofV1,
    entropy: &mut impl EntropySource,
) -> Result<Option<RecordWrite>, IntentError> {
    let p_key = proof_key(store, distribution, proof.shard.shard_index)?;
    if let Some((existing, _)) = store.read::<KeyShardProofV1>(p_key, PURPOSE)? {
        if existing != *proof {
            return Err(IntentError::InvalidSessionState);
        }
        return Ok(None);
    }
    Ok(Some(
        store.prepare_write(p_key, PURPOSE, None, proof, entropy)?,
    ))
}

pub(crate) fn load_manifest_with_guard<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    guard: &mut impl FnMut() -> Result<(), IntentError>,
) -> Result<Option<KeyShardTreeManifestV1>, IntentError> {
    let key = tree_key(store, distribution)?;
    Ok(store
        .read_with_guard::<KeyShardTreeManifestV1>(key, PURPOSE, guard)?
        .map(|(manifest, _)| manifest))
}

pub(crate) fn load_leaf_with_guard<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    shard_index: u32,
    guard: &mut impl FnMut() -> Result<(), IntentError>,
) -> Result<Option<KeyEnvelopeShardV1>, IntentError> {
    let key = leaf_key(store, distribution, shard_index)?;
    Ok(store
        .read_with_guard::<KeyEnvelopeShardV1>(key, PURPOSE, guard)?
        .map(|(shard, _)| shard))
}

pub(crate) fn load_proof_with_guard<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    shard_index: u32,
    guard: &mut impl FnMut() -> Result<(), IntentError>,
) -> Result<Option<KeyShardProofV1>, IntentError> {
    let key = proof_key(store, distribution, shard_index)?;
    Ok(store
        .read_with_guard::<KeyShardProofV1>(key, PURPOSE, guard)?
        .map(|(proof, _)| proof))
}

/// Load a verified `KeyShardProofV1` for `(distribution, shard_index)` either from
/// cached peer proofs (`proof`) or synthesized from local tree manifest + leaf (`tree` + `leaf`).
pub(crate) fn load_proof_for_shard<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    shard_index: u32,
    guard: &mut impl FnMut() -> Result<(), IntentError>,
) -> Result<Option<KeyShardProofV1>, IntentError> {
    if let Some(proof) = load_proof_with_guard(store, distribution, shard_index, guard)? {
        return Ok(Some(proof));
    }
    let Some(manifest) = load_manifest_with_guard(store, distribution, guard)? else {
        return Ok(None);
    };
    let Some(shard) = load_leaf_with_guard(store, distribution, shard_index, guard)? else {
        return Ok(None);
    };
    Ok(manifest.build_proof(shard))
}

/// Locate `user`'s shard from a locally persisted `KeyShardTreeManifestV1` and synthesize
/// its verified `KeyShardProofV1` in O(log S) without loading other shards.
pub(crate) fn load_proof_for_user<R: Repository>(
    store: &EncryptedStore<R>,
    distribution: ObjectId,
    user: UserId,
    guard: &mut impl FnMut() -> Result<(), IntentError>,
) -> Result<Option<KeyShardProofV1>, IntentError> {
    let Some(manifest) = load_manifest_with_guard(store, distribution, guard)? else {
        return Ok(None);
    };
    let Some(shard_index) = manifest.shard_index_for_user(user) else {
        return Ok(None);
    };
    let Some(shard) = load_leaf_with_guard(store, distribution, shard_index, guard)? else {
        return Ok(None);
    };
    if !shard.identities.contains_key(&user) {
        return Ok(None);
    }
    Ok(manifest.build_proof(shard))
}

/// Index of durably installed key distribution shard proofs restored across cold restarts.
#[derive(Default)]
pub(crate) struct InstalledKeyShardIndex {
    shards: BTreeSet<(AccessDomainId, ObjectId, u32)>,
}

impl InstalledKeyShardIndex {
    pub fn contains(
        &self,
        domain: AccessDomainId,
        distribution: ObjectId,
        shard_index: u32,
    ) -> bool {
        self.shards.contains(&(domain, distribution, shard_index))
    }

    pub fn record(&mut self, domain: AccessDomainId, distribution: ObjectId, shard_index: u32) {
        self.shards.insert((domain, distribution, shard_index));
    }

    pub fn iter(&self) -> impl Iterator<Item = (AccessDomainId, ObjectId, u32)> + '_ {
        self.shards.iter().copied()
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.shards.len() as u64);
        for &(domain, distribution, shard_index) in &self.shards {
            encoder.array(3);
            domain.encode(encoder);
            distribution.encode(encoder);
            encoder.unsigned(u64::from(shard_index));
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let count = decoder.array_len()?;
        let mut shards = BTreeSet::new();
        for _ in 0..count {
            decoder.array(3)?;
            let domain = AccessDomainId::decode(decoder)?;
            let distribution = ObjectId::decode(decoder)?;
            let shard_index =
                u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
            let item = (domain, distribution, shard_index);
            if shards.last().is_some_and(|last| *last >= item) {
                return Err(DecodeError::NonCanonical);
            }
            shards.insert(item);
        }
        Ok(Self { shards })
    }
}
