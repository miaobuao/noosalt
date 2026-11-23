use super::*;
use crate::sparse::{self, Hashing, Sibling};

pub(super) struct Tree(sparse::Tree<SealHashing>);

struct SealHashing(AccessDomainId);

#[cfg(test)]
thread_local! {
    static BRANCH_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Hashing for SealHashing {
    type Hash = HistorySealId;

    fn empty_leaf(&self) -> HistorySealId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-history-seal-empty-v1");
        hasher.update(self.0.as_bytes());
        HistorySealId::from_bytes(*hasher.finalize().as_bytes())
    }

    fn branch(&self, depth: usize, left: HistorySealId, right: HistorySealId) -> HistorySealId {
        #[cfg(test)]
        BRANCH_HASHES.with(|count| count.set(count.get() + 1));
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-history-seal-branch-v1");
        hasher.update(self.0.as_bytes());
        let depth_u16 = u16::try_from(depth).unwrap_or(u16::MAX);
        hasher.update(&depth_u16.to_be_bytes());
        hasher.update(left.as_bytes());
        hasher.update(right.as_bytes());
        HistorySealId::from_bytes(*hasher.finalize().as_bytes())
    }
}

pub(super) fn empty_roots(domain: AccessDomainId) -> [HistorySealId; 257] {
    sparse::empty_roots(&SealHashing(domain))
}

fn leaf(
    domain: AccessDomainId,
    resource: ResourceId,
    facts: &CanonicalSet<FactId>,
) -> HistorySealId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"resource-history-seal-resource-v1");
    hasher.update(domain.as_bytes());
    hasher.update(resource.as_bytes());
    hasher.update(&facts.to_canonical_bytes());
    HistorySealId::from_bytes(*hasher.finalize().as_bytes())
}

impl Tree {
    pub fn new(
        domain: AccessDomainId,
        claims: &BTreeMap<ResourceId, CanonicalSet<FactId>>,
    ) -> Self {
        let entries: Vec<_> = claims
            .iter()
            .map(|(resource, facts)| (*resource.as_bytes(), leaf(domain, *resource, facts)))
            .collect();
        Self(sparse::Tree::new(SealHashing(domain), &entries))
    }

    pub fn root(&self) -> HistorySealId {
        self.0.root()
    }

    pub fn prove(
        &self,
        resource: ResourceId,
        claims: &BTreeMap<ResourceId, CanonicalSet<FactId>>,
    ) -> ResourceSealProof {
        ResourceSealProof {
            resource,
            facts: claims
                .get(&resource)
                .cloned()
                .unwrap_or_else(|| CanonicalSet::new(vec![])),
            siblings: self
                .0
                .probe(resource.as_bytes(), 256)
                .siblings
                .into_iter()
                .map(|sibling| SealSibling {
                    depth: sibling.depth,
                    root: sibling.root,
                })
                .collect(),
        }
    }
}

pub(super) fn verify(
    domain: AccessDomainId,
    seal: HistorySeal,
    proof: &ResourceSealProof,
) -> Result<(), DecodeError> {
    let empty = empty_roots(domain);
    sparse::verify(
        &SealHashing(domain),
        &empty,
        seal.root,
        proof.resource.as_bytes(),
        256,
        || {
            Ok(if proof.facts.as_slice().is_empty() {
                empty[256]
            } else {
                leaf(domain, proof.resource, &proof.facts)
            })
        },
        proof.siblings.iter().map(|sibling| Sibling {
            depth: sibling.depth,
            root: sibling.root,
        }),
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObjectId;

    fn counted_hashes<T>(action: impl FnOnce() -> T) -> (T, usize) {
        let before = BRANCH_HASHES.with(|count| count.get());
        let result = action();
        (result, BRANCH_HASHES.with(|count| count.get()) - before)
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn the_full_identifier_path_has_compact_storage_and_no_artificial_resource_limit() {
        let domain = AccessDomainId::from_bytes([1; 32]);
        let selected = ResourceId::from_bytes([0; 32]);
        let mut claims = BTreeMap::from([(
            selected,
            CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes([0; 32]))]),
        )]);
        for depth in 0..256 {
            let mut key = [0; 32];
            key[depth / 8] = 0x80 >> (depth % 8);
            claims.insert(
                ResourceId::from_bytes(key),
                CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes(key))]),
            );
        }
        let tree = Tree::new(domain, &claims);
        assert_eq!(tree.0.node_count(), 2 * claims.len() - 1);
        let (root, hashes) = counted_hashes(|| tree.0.root_at(selected.as_bytes(), 0));
        assert_eq!(root, tree.root());
        assert_eq!(
            hashes, 0,
            "the cached whole root must not be unfolded again"
        );
        for resource in claims.keys() {
            let (root, hashes) = counted_hashes(|| tree.0.root_at(resource.as_bytes(), 256));
            assert_eq!(root, leaf(domain, *resource, &claims[resource]));
            assert_eq!(hashes, 0, "local inclusion needs no proof or path hashing");
            let (proof, hashes) = counted_hashes(|| tree.prove(*resource, &claims));
            assert_eq!(hashes, 0, "cached inclusion must not rehash sibling paths");
            assert_eq!(proof.facts, claims[resource]);
            assert_eq!(
                proof.verify(domain, HistorySeal { root: tree.root() }),
                Ok(())
            );
        }
        let (proof, hashes) = counted_hashes(|| tree.prove(selected, &claims));
        assert_eq!(hashes, 0);
        assert_eq!(proof.siblings.len(), 256);
        assert_eq!(proof.siblings.first().unwrap().depth, 0);
        assert_eq!(proof.siblings.last().unwrap().depth, 255);
        assert_eq!(
            proof.verify(domain, HistorySeal { root: tree.root() }),
            Ok(())
        );
        let removed = HistorySealIndex::new(
            domain,
            claims
                .into_iter()
                .filter(|(resource, _)| *resource != selected)
                .collect(),
        )
        .unwrap();
        let absence = removed.prove(selected);
        assert_eq!(absence.siblings.len(), 256);
        assert!(absence.facts.as_slice().is_empty());
        assert_eq!(absence.verify(domain, removed.commitment()), Ok(()));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn absence_expands_only_the_diverging_compressed_path() {
        let domain = AccessDomainId::from_bytes([1; 32]);
        let resource = ResourceId::from_bytes([0; 32]);
        let claims = BTreeMap::from([(
            resource,
            CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes([1; 32]))]),
        )]);
        let tree = Tree::new(domain, &claims);
        let mut absent = [0; 32];
        absent[0] = 0x80;
        let (root, hashes) = counted_hashes(|| tree.0.root_at(&absent, 256));
        assert_eq!(root, empty_roots(domain)[256]);
        assert_eq!(
            hashes, 0,
            "local absence must not hash an unused sibling proof"
        );
        let (proof, hashes) =
            counted_hashes(|| tree.prove(ResourceId::from_bytes(absent), &claims));
        assert_eq!(hashes, 255);
        assert_eq!(proof.siblings.len(), 1);
        assert!(proof.facts.as_slice().is_empty());
        assert_eq!(
            proof.verify(domain, HistorySeal { root: tree.root() }),
            Ok(())
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn local_subtree_comparison_reuses_cached_compressed_edges_not_just_leaf_roots() {
        let domain = AccessDomainId::from_bytes([1; 32]);
        let mut right = [0; 32];
        right[15] = 1;
        let mut adjacent = [0; 32];
        adjacent[31] = 1;
        let claims: BTreeMap<_, _> = [[0; 32], adjacent, right]
            .into_iter()
            .enumerate()
            .map(|(ordinal, key)| {
                (
                    ResourceId::from_bytes(key),
                    CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes(
                        [u8::try_from(ordinal).unwrap(); 32],
                    ))]),
                )
            })
            .collect();
        let tree = Tree::new(domain, &claims);
        assert_eq!(tree.0.node_count(), 5);
        let zero = ResourceId::from_bytes([0; 32]);
        let proof = tree.prove(zero, &claims);
        assert_eq!(
            proof
                .siblings
                .iter()
                .map(|sibling| sibling.depth)
                .collect::<Vec<_>>(),
            [127, 255]
        );
        let expected_right = proof.siblings[0].root;
        for _ in 0..3 {
            let (root, hashes) = counted_hashes(|| tree.0.root_at(&right, 128));
            assert_eq!(root, expected_right);
            assert_eq!(hashes, 0, "the cached child edge must not be rehashed");
        }
        // Querying inside an edge still unfolds just its necessary suffix;
        // neither that root nor these query results add retained tree nodes.
        let (root, hashes) = counted_hashes(|| tree.0.root_at(zero.as_bytes(), 200));
        assert_eq!(hashes, 55);
        let mut expected = proof.siblings[1].root;
        let empty = empty_roots(domain);
        let hashing = SealHashing(domain);
        expected = hashing.branch(255, leaf(domain, zero, &claims[&zero]), expected);
        for depth in (200..255).rev() {
            expected = hashing.branch(depth, expected, empty[depth + 1]);
        }
        assert_eq!(root, expected);
        for depth in (128..200).rev() {
            expected = hashing.branch(depth, expected, empty[depth + 1]);
        }
        let (root, hashes) = counted_hashes(|| tree.0.root_at(zero.as_bytes(), 128));
        assert_eq!(root, expected);
        assert_eq!(
            hashes, 0,
            "internal child edges reuse their cached roots too"
        );
        assert_eq!(tree.0.node_count(), 5);
    }
}
