use std::collections::BTreeMap;

use resource_types::codec::{DecodeError, Encoder, WireValue};
use resource_types::seal::{HistorySeal, HistorySealIndex, ResourceSealProof, SealSibling};
use resource_types::{AccessDomainId, CanonicalSet, FactId, HistorySealId, ObjectId, ResourceId};

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa0; 32]);

fn fact(byte: u8) -> FactId {
    FactId::from_object_id(ObjectId::from_bytes([byte; 32]))
}

fn resources() -> [ResourceId; 3] {
    let mut adjacent = [0; 32];
    adjacent[31] = 1;
    let mut distant = [0; 32];
    distant[0] = 0x80;
    [
        ResourceId::from_bytes([0; 32]),
        ResourceId::from_bytes(adjacent),
        ResourceId::from_bytes(distant),
    ]
}

fn index() -> HistorySealIndex {
    let [first, second, third] = resources();
    HistorySealIndex::new(
        DOMAIN,
        BTreeMap::from([
            (first, CanonicalSet::new(vec![fact(1)])),
            (second, CanonicalSet::new(vec![fact(2), fact(3)])),
            (third, CanonicalSet::new(vec![fact(3)])),
        ]),
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independent_sparse_tree_vectors_bind_domain_resource_exact_set_and_bit_order() {
    // Independent noble-hashes BLAKE3 and a bottom-up integer-keyed tree,
    // without the compact trie or this encoder.
    let vectors = [
        (
            HistorySealIndex::empty(DOMAIN),
            "06a54d45e6f8b602d07cc111ad63dba50928e6950005e0c1dc83c2cc36a08bb1",
        ),
        (
            HistorySealIndex::new(
                DOMAIN,
                BTreeMap::from([(resources()[0], CanonicalSet::new(vec![fact(1)]))]),
            )
            .unwrap(),
            "733c52cace7e7ac8b36df99d5a416d92abb3c1ceb065c62bbd38dc296270d140",
        ),
        (
            index(),
            "242e03f074cbcf386f3d7ad06c21521649e79778be7bd6646881dcc79b9229e6",
        ),
    ];
    for (index, root) in vectors {
        assert_eq!(hex::encode(index.commitment().root.as_bytes()), root);
        assert_eq!(
            HistorySealIndex::from_canonical_bytes(&index.to_canonical_bytes()).unwrap(),
            index
        );
        for resource in resources().into_iter().chain([
            ResourceId::from_bytes([0xff; 32]),
            ResourceId::from_bytes([1; 32]),
        ]) {
            let proof = index.prove(resource);
            assert_eq!(proof.verify(DOMAIN, index.commitment()), Ok(()));
            assert_eq!(
                proof.facts.as_slice(),
                index
                    .claims()
                    .get(&resource)
                    .map_or(&[][..], |facts| facts.as_slice())
            );
            assert_eq!(
                ResourceSealProof::from_canonical_bytes(&proof.to_canonical_bytes()),
                Ok(proof)
            );
        }
    }
    assert_eq!(
        HistorySeal::empty(DOMAIN),
        HistorySealIndex::empty(DOMAIN).commitment()
    );
    let copied = HistorySealIndex::new(
        AccessDomainId::from_bytes([0xa1; 32]),
        index().claims().clone(),
    )
    .unwrap();
    assert_ne!(copied.commitment(), index().commitment());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_claims_and_absence_fail_closed_under_substitution_omission_or_redundant_paths() {
    let index = index();
    let selected = resources()[0];
    let original = index.prove(selected);
    assert_eq!(original.siblings.len(), 2);
    assert_eq!(
        original
            .siblings
            .iter()
            .map(|sibling| sibling.depth)
            .collect::<Vec<_>>(),
        [0, 255]
    );
    for field in 0..7 {
        let mut changed = original.clone();
        match field {
            0 => changed.resource = resources()[1],
            1 => changed.facts = CanonicalSet::new(vec![]),
            2 => changed.facts = CanonicalSet::new(vec![fact(2)]),
            3 => {
                changed.siblings.remove(0);
            }
            4 => changed.siblings[0].root = HistorySealId::from_bytes([0xff; 32]),
            5 => changed.siblings.reverse(),
            _ => changed.siblings.push(changed.siblings[1].clone()),
        }
        assert!(changed.verify(DOMAIN, index.commitment()).is_err());
    }
    assert!(
        original
            .verify(AccessDomainId::from_bytes([0xa1; 32]), index.commitment())
            .is_err()
    );
    let absent = index.prove(ResourceId::from_bytes([0xff; 32]));
    assert!(absent.facts.as_slice().is_empty());
    assert_eq!(absent.verify(DOMAIN, index.commitment()), Ok(()));
    let mut fabricated = absent;
    fabricated.facts = CanonicalSet::new(vec![fact(1)]);
    assert!(fabricated.verify(DOMAIN, index.commitment()).is_err());

    let mut redundant = HistorySealIndex::empty(DOMAIN).prove(selected);
    let mut hash = blake3::Hasher::new();
    hash.update(b"resource-history-seal-empty-v1");
    hash.update(DOMAIN.as_bytes());
    redundant.siblings.push(SealSibling {
        depth: 255,
        root: HistorySealId::from_bytes(*hash.finalize().as_bytes()),
    });
    assert_eq!(
        redundant.verify(DOMAIN, HistorySeal::empty(DOMAIN)),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn schema_one_encodings_reject_flat_seals_empty_leaves_and_noncanonical_proofs() {
    let root = HistorySeal {
        root: HistorySealId::from_bytes([2; 32]),
    };
    let mut expected = vec![0x82, 1, 0x58, 32];
    expected.extend_from_slice(&[2; 32]);
    assert_eq!(root.to_canonical_bytes(), expected);
    assert_eq!(HistorySeal::from_canonical_bytes(&expected), Ok(root));
    assert!(
        HistorySeal::from_canonical_bytes(
            &CanonicalSet::<FactId>::new(vec![]).to_canonical_bytes()
        )
        .is_err()
    );
    assert!(
        HistorySeal::from_canonical_bytes(
            &CanonicalSet::new(vec![fact(1), fact(2)]).to_canonical_bytes()
        )
        .is_err()
    );
    assert!(
        HistorySealIndex::new(
            DOMAIN,
            BTreeMap::from([(resources()[0], CanonicalSet::new(vec![]))])
        )
        .is_err()
    );
    let mut invalid_index = Encoder::default();
    invalid_index.array(3);
    invalid_index.unsigned(1);
    DOMAIN.encode(&mut invalid_index);
    invalid_index.array(1);
    invalid_index.array(2);
    resources()[0].encode(&mut invalid_index);
    invalid_index.array(0);
    assert_eq!(
        HistorySealIndex::from_canonical_bytes(&invalid_index.into_bytes()),
        Err(DecodeError::InvalidValue)
    );
    let mut proof = index().prove(resources()[0]);
    proof.siblings.reverse();
    assert_eq!(
        ResourceSealProof::from_canonical_bytes(&proof.to_canonical_bytes()),
        Err(DecodeError::NonCanonical)
    );
    proof.siblings = vec![
        SealSibling {
            depth: 1,
            root: HistorySealId::from_bytes([3; 32])
        };
        2
    ];
    assert_eq!(
        ResourceSealProof::from_canonical_bytes(&proof.to_canonical_bytes()),
        Err(DecodeError::NonCanonical)
    );
}

fn strict_vector<T: WireValue + std::fmt::Debug + Eq>(value: T, text: &str) {
    let bytes = hex::decode(text.trim()).unwrap();
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(T::from_canonical_bytes(&bytes), Ok(value));
    for end in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(T::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for version in [0, 2] {
        let mut changed = bytes.clone();
        changed[1] = version;
        assert!(T::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        T::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn index_and_resource_proofs_have_independently_encoded_schema_one_vectors() {
    // Hand-encoded CBOR and a bottom-up noble-hashes tree, not Rust roundtrips.
    let index = index();
    strict_vector(
        index.clone(),
        include_str!("vectors/history_seal_index.v1.hex"),
    );
    strict_vector(
        index.prove(resources()[0]),
        include_str!("vectors/resource_seal_inclusion.v1.hex"),
    );
    strict_vector(
        index.prove(ResourceId::from_bytes([0xff; 32])),
        include_str!("vectors/resource_seal_absence.v1.hex"),
    );
    for keys in [
        [resources()[1], resources()[0]],
        [resources()[0], resources()[0]],
    ] {
        let mut encoded = Encoder::default();
        encoded.array(3);
        encoded.unsigned(1);
        DOMAIN.encode(&mut encoded);
        encoded.array(2);
        for resource in keys {
            encoded.array(2);
            resource.encode(&mut encoded);
            CanonicalSet::new(vec![fact(1)]).encode(&mut encoded);
        }
        assert_eq!(
            HistorySealIndex::from_canonical_bytes(&encoded.into_bytes()),
            Err(DecodeError::NonCanonical)
        );
    }
    let mut out_of_range = Encoder::default();
    out_of_range.array(4);
    out_of_range.unsigned(1);
    resources()[0].encode(&mut out_of_range);
    CanonicalSet::<FactId>::new(vec![]).encode(&mut out_of_range);
    out_of_range.array(1);
    out_of_range.array(2);
    out_of_range.unsigned(256);
    index.commitment().root.encode(&mut out_of_range);
    assert_eq!(
        ResourceSealProof::from_canonical_bytes(&out_of_range.into_bytes()),
        Err(DecodeError::InvalidValue)
    );
}
