use super::*;

pub(super) struct Tree {
    domain: AccessDomainId,
    empty: [HistorySealId; 257],
    node: Option<Node>,
    root: HistorySealId,
}

// Unary paths are implicit. At most two nodes per resource are retained,
// rather than 256 allocated nodes for each sparse identifier.
struct Node {
    anchor: ResourceId,
    depth: usize,
    root: HistorySealId,
    children: Option<Box<Children>>,
}

struct Children {
    left: Node,
    right: Node,
    // Roots at the parent depth + 1, including each compressed unary path.
    left_root: HistorySealId,
    right_root: HistorySealId,
}

#[cfg(test)]
thread_local! {
    static BRANCH_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn empty_roots(domain: AccessDomainId) -> [HistorySealId; 257] {
    let mut roots = [HistorySealId::from_bytes([0; 32]); 257];
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"resource-history-seal-empty-v1");
    hasher.update(domain.as_bytes());
    roots[256] = HistorySealId::from_bytes(*hasher.finalize().as_bytes());
    for depth in (0..256).rev() {
        roots[depth] = branch(domain, depth, roots[depth + 1], roots[depth + 1]);
    }
    roots
}

fn bit(resource: ResourceId, depth: usize) -> bool {
    resource.as_bytes()[depth / 8] & (0x80 >> (depth % 8)) != 0
}

fn divergence(left: ResourceId, right: ResourceId) -> usize {
    for (index, (left, right)) in left.as_bytes().iter().zip(right.as_bytes()).enumerate() {
        let different = left ^ right;
        if different != 0 {
            return index * 8 + different.leading_zeros() as usize;
        }
    }
    256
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

fn branch(
    domain: AccessDomainId,
    depth: usize,
    left: HistorySealId,
    right: HistorySealId,
) -> HistorySealId {
    #[cfg(test)]
    BRANCH_HASHES.with(|count| count.set(count.get() + 1));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"resource-history-seal-branch-v1");
    hasher.update(domain.as_bytes());
    hasher.update(&(depth as u16).to_be_bytes());
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    HistorySealId::from_bytes(*hasher.finalize().as_bytes())
}

impl Node {
    fn build(
        domain: AccessDomainId,
        entries: &[(ResourceId, &CanonicalSet<FactId>)],
        empty: &[HistorySealId; 257],
    ) -> Self {
        let anchor = entries[0].0;
        if entries.len() == 1 {
            return Self {
                anchor,
                depth: 256,
                root: leaf(domain, anchor, entries[0].1),
                children: None,
            };
        }
        let depth = divergence(anchor, entries.last().unwrap().0);
        let middle = entries.partition_point(|(resource, _)| !bit(*resource, depth));
        let left = Self::build(domain, &entries[..middle], empty);
        let right = Self::build(domain, &entries[middle..], empty);
        let left_root = left.at(domain, depth + 1, empty);
        let right_root = right.at(domain, depth + 1, empty);
        let root = branch(domain, depth, left_root, right_root);
        Self {
            anchor,
            depth,
            root,
            children: Some(Box::new(Children {
                left,
                right,
                left_root,
                right_root,
            })),
        }
    }

    fn at(
        &self,
        domain: AccessDomainId,
        depth: usize,
        empty: &[HistorySealId; 257],
    ) -> HistorySealId {
        let mut root = self.root;
        for level in (depth..self.depth).rev() {
            root = if bit(self.anchor, level) {
                branch(domain, level, empty[level + 1], root)
            } else {
                branch(domain, level, root, empty[level + 1])
            };
        }
        root
    }
}

impl Tree {
    pub fn new(
        domain: AccessDomainId,
        claims: &BTreeMap<ResourceId, CanonicalSet<FactId>>,
    ) -> Self {
        let empty = empty_roots(domain);
        let entries: Vec<_> = claims
            .iter()
            .map(|(resource, facts)| (*resource, facts))
            .collect();
        let node = (!entries.is_empty()).then(|| Node::build(domain, &entries, &empty));
        let root = node
            .as_ref()
            .map_or(empty[0], |node| node.at(domain, 0, &empty));
        Self {
            domain,
            empty,
            node,
            root,
        }
    }

    pub fn root(&self) -> HistorySealId {
        self.root
    }

    pub fn prove(
        &self,
        resource: ResourceId,
        claims: &BTreeMap<ResourceId, CanonicalSet<FactId>>,
    ) -> ResourceSealProof {
        let mut proof = ResourceSealProof {
            resource,
            facts: CanonicalSet::new(vec![]),
            siblings: Vec::new(),
        };
        let Some(mut node) = self.node.as_ref() else {
            return proof;
        };
        loop {
            let different = divergence(resource, node.anchor);
            if different < node.depth {
                proof.siblings.push(SealSibling {
                    depth: different as u8,
                    root: node.at(self.domain, different + 1, &self.empty),
                });
                return proof;
            }
            let Some(children) = &node.children else {
                proof.facts = claims[&resource].clone();
                return proof;
            };
            let (selected, sibling_root) = if bit(resource, node.depth) {
                (&children.right, children.left_root)
            } else {
                (&children.left, children.right_root)
            };
            proof.siblings.push(SealSibling {
                depth: node.depth as u8,
                root: sibling_root,
            });
            node = selected;
        }
    }
}

pub(super) fn verify(
    domain: AccessDomainId,
    seal: HistorySeal,
    proof: &ResourceSealProof,
) -> Result<(), DecodeError> {
    let empty = empty_roots(domain);
    if proof
        .siblings
        .windows(2)
        .any(|pair| pair[0].depth >= pair[1].depth)
        || proof
            .siblings
            .iter()
            .any(|sibling| sibling.root == empty[usize::from(sibling.depth) + 1])
    {
        return Err(DecodeError::NonCanonical);
    }
    let mut root = if proof.facts.as_slice().is_empty() {
        empty[256]
    } else {
        leaf(domain, proof.resource, &proof.facts)
    };
    let mut siblings = proof.siblings.iter().rev().peekable();
    for depth in (0..256).rev() {
        let sibling = if siblings
            .peek()
            .is_some_and(|sibling| usize::from(sibling.depth) == depth)
        {
            siblings.next().unwrap().root
        } else {
            empty[depth + 1]
        };
        root = if bit(proof.resource, depth) {
            branch(domain, depth, sibling, root)
        } else {
            branch(domain, depth, root, sibling)
        };
    }
    if root != seal.root {
        return Err(DecodeError::InvalidValue);
    }
    Ok(())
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
        let mut pending = vec![tree.node.as_ref().unwrap()];
        let mut count = 0;
        while let Some(node) = pending.pop() {
            count += 1;
            if let Some(children) = &node.children {
                pending.extend([&children.left, &children.right]);
            }
        }
        assert_eq!(count, 2 * claims.len() - 1);
        for resource in claims.keys() {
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
}
