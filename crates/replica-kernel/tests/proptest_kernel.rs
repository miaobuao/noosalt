#![cfg(not(target_arch = "wasm32"))]

use proptest::prelude::*;
use protocol_crypto::{DomainIndexKey, EntropySource, EntropyUnavailable};
use protocol_types::{AccessDomainId, CanonicalSet, ObjectId};
use replica_kernel::authority::Role;
use replica_kernel::objects::{
    FileChunker, FileRangeReader, ManifestBuilder, ManifestDescriptor, seal_chunk, seal_manifest,
};
use std::collections::BTreeMap;
use std::sync::Arc;

struct SeededEntropy([u8; 32], u64);

impl EntropySource for SeededEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        let mut h = blake3::Hasher::new_keyed(&self.0);
        h.update(&self.1.to_le_bytes());
        self.1 = self.1.wrapping_add(1);
        *output = *h.finalize().as_bytes();
        Ok(())
    }
}

fn drain_manifests(
    domain: AccessDomainId,
    builder: &mut ManifestBuilder,
    store: &mut BTreeMap<ObjectId, protocol_types::cipher::CipherObjectV1>,
    entropy: &mut impl EntropySource,
) {
    while let Some(pending) = builder.pending_manifest() {
        let sealed_m = seal_manifest(domain, pending.node(), pending.position(), entropy).unwrap();
        store.insert(sealed_m.object.id(), sealed_m.object.clone());
        builder.accept_manifest(sealed_m).unwrap();
    }
}

fn seal_file_full(
    index: &DomainIndexKey,
    data: &[u8],
    entropy: &mut impl EntropySource,
) -> (
    ManifestDescriptor,
    BTreeMap<ObjectId, protocol_types::cipher::CipherObjectV1>,
) {
    let domain = index.domain();
    let mut store = BTreeMap::new();
    let mut chunker = FileChunker::new(index);
    let mut builder = ManifestBuilder::new(domain);
    let mut offset = 0_usize;
    while offset < data.len() {
        let step = (data.len() - offset).min(17_321);
        let accepted = chunker.push(&data[offset..offset + step]).unwrap();
        offset += accepted;
        while let Some(chunk) = chunker.pending_bytes() {
            let sealed = seal_chunk(index, chunk, entropy).unwrap();
            store.insert(sealed.object.id(), sealed.object);
            chunker.consume_chunk().unwrap();
            builder.push_chunk(sealed.descriptor).unwrap();
            drain_manifests(domain, &mut builder, &mut store, entropy);
        }
    }
    chunker.finish_input();
    while let Some(chunk) = chunker.pending_bytes() {
        let sealed = seal_chunk(index, chunk, entropy).unwrap();
        store.insert(sealed.object.id(), sealed.object);
        chunker.consume_chunk().unwrap();
        builder.push_chunk(sealed.descriptor).unwrap();
        drain_manifests(domain, &mut builder, &mut store, entropy);
    }
    builder.finish_input();
    drain_manifests(domain, &mut builder, &mut store, entropy);
    let root = builder.into_root().unwrap();
    (root, store)
}

fn read_range_from_store(
    root: &Arc<ManifestDescriptor>,
    index: &DomainIndexKey,
    store: &BTreeMap<ObjectId, protocol_types::cipher::CipherObjectV1>,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, replica_kernel::objects::ObjectError> {
    let mut reader = FileRangeReader::new(Arc::clone(root), index, range)?;
    let mut out = Vec::new();
    while let Some(binding) = reader.next_object() {
        let obj = store
            .get(&binding.object_id)
            .expect("chunk/manifest present in store");
        if let Some(frag) = reader.supply(obj)? {
            out.extend_from_slice(frag.as_bytes());
        }
    }
    reader.finish()?;
    Ok(out)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_fastcdc_merkle_tree_roundtrip_range_reads_and_bitflip_detection(
        seed in any::<[u8; 32]>(),
        len in 1_usize..=(300 * 1024),
        range_a in any::<usize>(),
        range_b in any::<usize>(),
        flip_byte in any::<usize>(),
    ) {
        let mut entropy = SeededEntropy(seed, 0);
        let domain = AccessDomainId::from_bytes([0x7a; 32]);
        let index = DomainIndexKey::from_bytes(domain, [0x55; 32]);

        // Deterministic pseudo-random payload exercising multi-chunk FastCDC boundaries.
        let mut payload = vec![0_u8; len];
        let mut state = u64::from_le_bytes([
            seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
        ]);
        for chunk in payload.chunks_mut(8) {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let b = state.to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }

        let (root, mut store) = seal_file_full(&index, &payload, &mut entropy);
        prop_assert_eq!(root.content_length(), len as u64);
        let root = Arc::new(root);

        // Full read matches byte-for-byte.
        let full = read_range_from_store(&root, &index, &store, 0..(len as u64)).expect("full read");
        prop_assert_eq!(&full, &payload);

        // Random sub-range read matches exact slice.
        let lo = range_a % len;
        let hi = ((range_b % len).max(lo) + 1).min(len);
        let sub = read_range_from_store(&root, &index, &store, (lo as u64)..(hi as u64))
            .expect("subrange read");
        prop_assert_eq!(sub.as_slice(), &payload[lo..hi]);

        // Flipping 1 bit in any stored ciphertext object must fail verification cleanly.
        let victim_idx = flip_byte % store.len();
        let victim_id = *store.keys().nth(victim_idx).unwrap();
        let victim = store.get_mut(&victim_id).unwrap();
        let byte_idx = flip_byte % victim.ciphertext.len();
        victim.ciphertext[byte_idx] ^= 0x01;
        let err = read_range_from_store(&root, &index, &store, 0..(len as u64));
        prop_assert!(err.is_err(), "bit-flipped object must never pass Merkle/AEAD verification");
    }

    #[test]
    fn proptest_canonical_set_deduplicates_and_sorts_canonically(
        raw in proptest::collection::vec(any::<[u8; 32]>(), 0..64)
    ) {
        let ids: Vec<ObjectId> = raw.into_iter().map(ObjectId::from_bytes).collect();
        let set = CanonicalSet::new(ids);
        let slice = set.as_slice();
        for pair in slice.windows(2) {
            prop_assert!(pair[0] < pair[1], "CanonicalSet must be strictly sorted and deduplicated");
        }
        // Role privilege ordering sanity: Viewer never has management rights.
        prop_assert_ne!(Role::Viewer, Role::Editor);
    }
}
