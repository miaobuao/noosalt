use std::collections::BTreeMap;

use protocol_types::codec::{DecodeError, Encoder, WireValue};
use protocol_types::inventory::{
    InventoryCommitment, InventoryIndex, InventoryNode, InventoryPrefix, InventoryProof,
    InventoryScope, InventorySibling,
};
use protocol_types::*;

const SCOPE: InventoryScope = InventoryScope {
    profile: ProtocolProfileId::from_bytes([0xc0; 32]),
    target: ResourceRef {
        domain: AccessDomainId::from_bytes([0xa0; 32]),
        resource: ResourceId::from_bytes([0xb0; 32]),
    },
    kind: ResourceKind::File,
    control: DomainControlId::from_object_id(ObjectId::from_bytes([0xd0; 32])),
};

fn fact(bytes: [u8; 32]) -> FactId {
    FactId::from_object_id(ObjectId::from_bytes(bytes))
}

fn keys() -> [FactId; 3] {
    let mut adjacent = [0; 32];
    adjacent[31] = 1;
    let mut distant = [0; 32];
    distant[0] = 0x80;
    [fact([0; 32]), fact(adjacent), fact(distant)]
}

fn index(facts: Vec<FactId>) -> InventoryIndex {
    InventoryIndex::new(SCOPE, CanonicalSet::new(facts))
}

fn scope_bytes() -> Vec<u8> {
    // Hand CBOR, independent of the production encoder.
    let mut result = vec![0x85, 1, 0x58, 0x20];
    result.extend([0xc0; 32]);
    result.extend([0x82, 0x58, 0x20]);
    result.extend([0xa0; 32]);
    result.extend([0x58, 0x20]);
    result.extend([0xb0; 32]);
    result.extend([0, 0x58, 0x20]);
    result.extend([0xd0; 32]);
    result
}

fn hash(label: &[u8], parts: &[&[u8]]) -> ReplicaInventoryId {
    let mut hash = blake3::Hasher::new();
    hash.update(label);
    hash.update(&scope_bytes());
    for part in parts {
        hash.update(part);
    }
    ReplicaInventoryId::from_bytes(*hash.finalize().as_bytes())
}

fn branch(depth: usize, left: ReplicaInventoryId, right: ReplicaInventoryId) -> ReplicaInventoryId {
    hash(
        b"resource-replica-inventory-branch-v1",
        &[
            &(depth as u16).to_be_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

// Deliberately materialize bottom-up layers, not compressed nodes or the
// production prefix helpers. This is a test oracle, never another code path.
struct Reference {
    layers: Vec<BTreeMap<[u8; 32], ReplicaInventoryId>>,
    empty: [ReplicaInventoryId; 257],
}

impl Reference {
    fn new(facts: &[FactId]) -> Self {
        let mut empty = [hash(b"resource-replica-inventory-empty-v1", &[]); 257];
        for depth in (0..256).rev() {
            empty[depth] = branch(depth, empty[depth + 1], empty[depth + 1]);
        }
        let mut layers: Vec<BTreeMap<_, _>> = (0..257).map(|_| BTreeMap::new()).collect();
        layers[256] = facts
            .iter()
            .map(|id| {
                let bytes = *id.object_id().as_bytes();
                (
                    bytes,
                    hash(b"resource-replica-inventory-fact-v1", &[&bytes]),
                )
            })
            .collect();
        for depth in (0..256).rev() {
            let mut parents = BTreeMap::new();
            for (key, root) in &layers[depth + 1] {
                let side = usize::from(key[depth / 8] & (0x80 >> (depth % 8)) != 0);
                let mut parent = *key;
                parent[depth / 8] &= !(0x80 >> (depth % 8));
                parents.entry(parent).or_insert([empty[depth + 1]; 2])[side] = *root;
            }
            layers[depth] = parents
                .into_iter()
                .map(|(key, [left, right])| (key, branch(depth, left, right)))
                .collect();
        }
        Self { layers, empty }
    }

    fn root(&self, prefix: InventoryPrefix) -> ReplicaInventoryId {
        let depth = usize::from(prefix.depth());
        self.layers[depth]
            .get(prefix.bits())
            .copied()
            .unwrap_or(self.empty[depth])
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn compressed_inventory_matches_independent_layers_and_frozen_blake3_roots() {
    assert_eq!(SCOPE.to_canonical_bytes(), scope_bytes());
    // Frozen roots use independent noble-hashes BLAKE3 and integer-key layers.
    for (facts, expected) in [
        (
            vec![],
            "2df91e0ec75fd3916819595ee1a3f745d7fcd90a8f5886a950cbaff8e8ba3309",
        ),
        (
            vec![keys()[0]],
            "867a58d7d2050bf569a3769b7aa691fede097aa286a599a5a379664ba5200c42",
        ),
        (
            keys().to_vec(),
            "4ef972c741a375641593494f4d4dce64ae930d8fc076a7b35f3dd443bcea4f70",
        ),
    ] {
        let index = index(facts.clone());
        let reference = Reference::new(&facts);
        let commitment = index.commitment();
        assert_eq!(hex::encode(commitment.root.as_bytes()), expected);
        assert_eq!(commitment.root, reference.root(InventoryPrefix::root()));
        for key in keys().into_iter().chain([fact([0xff; 32]), fact([1; 32])]) {
            for depth in [0, 1, 7, 8, 9, 63, 127, 128, 129, 254, 255, 256] {
                let prefix = InventoryPrefix::for_fact(key, depth).unwrap();
                let proof = index.probe(prefix);
                assert_eq!(index.subtree_root(prefix), reference.root(prefix));
                assert_eq!(
                    proof.verify(&commitment, prefix),
                    Ok(reference.root(prefix))
                );
                assert_eq!(
                    InventoryProof::from_canonical_bytes(&proof.to_canonical_bytes()),
                    Ok(proof)
                );
            }
        }
    }
    let mut facts = vec![keys()[0]];
    for depth in 0..256 {
        let mut bytes = [0; 32];
        bytes[depth / 8] = 0x80 >> (depth % 8);
        facts.push(fact(bytes));
    }
    let reference = Reference::new(&facts);
    let index = index(facts.clone());
    assert_eq!(
        index.commitment().root,
        reference.root(InventoryPrefix::root())
    );
    for key in facts {
        let prefix = InventoryPrefix::for_fact(key, 256).unwrap();
        let proof = index.probe(prefix);
        assert_eq!(
            proof.verify(&index.commitment(), prefix),
            Ok(reference.root(prefix))
        );
        if key == keys()[0] {
            assert_eq!(proof.siblings.len(), 256);
            assert_eq!(proof.siblings.first().unwrap().depth, 0);
            assert_eq!(proof.siblings.last().unwrap().depth, 255);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn comparisons_bind_every_scope_field_but_not_arrival_order_or_duplicates() {
    let original = index(keys().to_vec());
    let reordered = index(vec![keys()[2], keys()[0], keys()[1], keys()[0]]);
    assert_eq!(
        original.commitment().same_inventory(reordered.commitment()),
        Ok(true)
    );
    assert_eq!(
        original
            .commitment()
            .same_inventory(index(vec![keys()[0]]).commitment()),
        Ok(false)
    );
    let prefix = InventoryPrefix::for_fact(keys()[0], 256).unwrap();
    let proof = original.probe(prefix);
    for field in 0..5 {
        let mut scope = SCOPE;
        match field {
            0 => scope.profile = ProtocolProfileId::from_bytes([0xc1; 32]),
            1 => scope.target.domain = AccessDomainId::from_bytes([0xa1; 32]),
            2 => scope.target.resource = ResourceId::from_bytes([0xb1; 32]),
            3 => scope.kind = ResourceKind::Directory,
            _ => scope.control = DomainControlId::from_object_id(ObjectId::from_bytes([0xd1; 32])),
        }
        let changed = InventoryIndex::new(scope, original.facts().clone()).commitment();
        assert_ne!(changed.root, original.commitment().root);
        assert_eq!(
            original.commitment().same_inventory(changed),
            Err(DecodeError::InvalidValue)
        );
        assert!(proof.verify(&changed, prefix).is_err());
        let substituted = InventoryCommitment {
            scope,
            ..original.commitment()
        };
        assert!(proof.verify(&substituted, prefix).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn branch_leaf_absence_and_ancestor_claims_fail_closed_under_substitution() {
    let index = index(keys().to_vec());
    let commitment = index.commitment();
    let prefix = InventoryPrefix::for_fact(keys()[0], 256).unwrap();
    let original = index.probe(prefix);
    assert_eq!(original.siblings.len(), 2);
    for field in 0..7 {
        let mut proof = original.clone();
        match field {
            0 => proof.node = InventoryNode::Empty,
            1 => proof.node = InventoryNode::Leaf(keys()[1]),
            2 => proof.siblings[0].root = ReplicaInventoryId::from_bytes([0xff; 32]),
            3 => {
                proof.siblings.remove(0);
            }
            4 => proof.siblings.reverse(),
            5 => proof.siblings.push(proof.siblings[1].clone()),
            _ => proof.prefix = InventoryPrefix::root(),
        }
        assert!(proof.verify(&commitment, prefix).is_err());
    }
    let prefix = InventoryPrefix::for_fact(keys()[0], 1).unwrap();
    let original = index.probe(prefix);
    let InventoryNode::Branch { split, left, right } = original.node else {
        panic!()
    };
    assert_eq!(split.depth(), 255);
    let reference = Reference::new(&[]);
    for node in [
        InventoryNode::Branch {
            split,
            left: right,
            right: left,
        },
        InventoryNode::Branch {
            split: InventoryPrefix::root(),
            left,
            right,
        },
        InventoryNode::Branch {
            split,
            left: reference.empty[256],
            right,
        },
        InventoryNode::Leaf(keys()[2]),
    ] {
        let mut proof = original.clone();
        proof.node = node;
        assert!(proof.verify(&commitment, prefix).is_err());
    }
    let absent = InventoryPrefix::for_fact(fact([0xff; 32]), 256).unwrap();
    let mut proof = index.probe(absent);
    assert_eq!(proof.node, InventoryNode::Empty);
    assert!(proof.verify(&commitment, absent).is_ok());
    proof.node = InventoryNode::Leaf(fact([0xff; 32]));
    assert!(proof.verify(&commitment, absent).is_err());

    let empty = InventoryIndex::new(SCOPE, CanonicalSet::new(vec![]));
    let mut proof = empty.probe(absent);
    proof.siblings.push(InventorySibling {
        depth: 255,
        root: reference.empty[256],
    });
    assert_eq!(
        proof.verify(&empty.commitment(), absent),
        Err(DecodeError::NonCanonical)
    );
}

fn strict<T: WireValue + std::fmt::Debug + PartialEq>(value: T, vector: &str) {
    let bytes = hex::decode(vector.trim()).unwrap();
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(T::from_canonical_bytes(&bytes), Ok(value));
    for end in 0..bytes.len() {
        assert!(T::from_canonical_bytes(&bytes[..end]).is_err());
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
fn independent_schema_one_vectors_and_prefixes_reject_ambiguous_paths() {
    let index = index(keys().to_vec());
    strict(
        index.commitment(),
        include_str!("vectors/inventory_commitment.v1.hex"),
    );
    for (key, depth, vector) in [
        (
            keys()[0],
            1,
            include_str!("vectors/inventory_branch.v1.hex"),
        ),
        (
            keys()[0],
            256,
            include_str!("vectors/inventory_leaf.v1.hex"),
        ),
        (
            fact([0xff; 32]),
            256,
            include_str!("vectors/inventory_absence.v1.hex"),
        ),
    ] {
        strict(
            index.probe(InventoryPrefix::for_fact(key, depth).unwrap()),
            vector,
        );
    }
    for depth in 0..=256 {
        let prefix = InventoryPrefix::for_fact(fact([0xff; 32]), depth).unwrap();
        assert_eq!(InventoryPrefix::new(*prefix.bits(), depth), Ok(prefix));
        assert_eq!(
            InventoryPrefix::from_canonical_bytes(&prefix.to_canonical_bytes()),
            Ok(prefix)
        );
        if let Some([left, right]) = prefix.children() {
            assert!(prefix.contains_prefix(left) && prefix.contains_prefix(right));
            assert!(!left.contains_prefix(right) && !right.contains_prefix(left));
            assert_eq!(left.depth(), depth + 1);
        } else {
            assert_eq!(depth, 256);
        }
    }
    assert_eq!(
        InventoryPrefix::new([0xff; 32], 1),
        Err(DecodeError::NonCanonical)
    );
    assert_eq!(
        InventoryPrefix::new([0; 32], 257),
        Err(DecodeError::InvalidValue)
    );
    assert_eq!(
        InventoryPrefix::for_fact(keys()[0], u16::MAX),
        Err(DecodeError::InvalidValue)
    );
    for depth in [257, u64::MAX] {
        let mut encoded = Encoder::default();
        encoded.array(2);
        encoded.unsigned(depth);
        encoded.bytes(&[0; 32]);
        assert!(InventoryPrefix::from_canonical_bytes(&encoded.into_bytes()).is_err());
    }
    let prefix = InventoryPrefix::for_fact(keys()[0], 1).unwrap();
    let proof = index.probe(prefix);
    for field in 0..4 {
        let mut changed = proof.clone();
        match field {
            0 => changed.node = InventoryNode::Leaf(keys()[2]),
            1 => changed.siblings.push(changed.siblings[0].clone()),
            2 => changed.siblings[0].depth = 1,
            _ => {
                changed.node = InventoryNode::Branch {
                    split: InventoryPrefix::for_fact(keys()[0], 256).unwrap(),
                    left: ReplicaInventoryId::from_bytes([1; 32]),
                    right: ReplicaInventoryId::from_bytes([2; 32]),
                }
            }
        }
        assert!(InventoryProof::from_canonical_bytes(&changed.to_canonical_bytes()).is_err());
    }
    for version in [0, 2] {
        let mut bytes = proof.to_canonical_bytes();
        bytes[1] = version;
        assert_eq!(
            InventoryProof::from_canonical_bytes(&bytes),
            Err(DecodeError::UnsupportedProfile)
        );
        let mut bytes = index.commitment().to_canonical_bytes();
        bytes[1] = version;
        assert_eq!(
            InventoryCommitment::from_canonical_bytes(&bytes),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    let mut oversized = Encoder::default();
    oversized.array(4);
    oversized.unsigned(1);
    InventoryPrefix::root().encode(&mut oversized);
    InventoryNode::Empty.encode(&mut oversized);
    oversized.array(u64::MAX);
    assert_eq!(
        InventoryProof::from_canonical_bytes(&oversized.into_bytes()),
        Err(DecodeError::Truncated)
    );
}
