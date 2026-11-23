use super::{InventoryNode, InventoryPrefix, InventoryProof, InventoryScope, InventorySibling};
use crate::codec::{DecodeError, WireValue};
use crate::sparse::{self, Hashing, Subtree};
use crate::{CanonicalSet, FactId, ObjectId, ReplicaInventoryId};

pub(super) struct Tree(sparse::Tree<InventoryHashing>);

pub(super) struct InventoryHashing {
    empty_leaf: ReplicaInventoryId,
    leaf: blake3::Hasher,
    branch: blake3::Hasher,
}

impl InventoryHashing {
    pub fn new(scope: InventoryScope) -> Self {
        let scope = scope.to_canonical_bytes();
        let purpose = |label: &[u8]| {
            let mut hash = blake3::Hasher::new();
            hash.update(label);
            hash.update(&scope);
            hash
        };
        Self {
            empty_leaf: ReplicaInventoryId::from_bytes(
                *purpose(b"resource-replica-inventory-empty-v1")
                    .finalize()
                    .as_bytes(),
            ),
            leaf: purpose(b"resource-replica-inventory-fact-v1"),
            branch: purpose(b"resource-replica-inventory-branch-v1"),
        }
    }

    pub fn leaf(&self, fact: FactId) -> ReplicaInventoryId {
        let mut hash = self.leaf.clone();
        hash.update(fact.object_id().as_bytes());
        ReplicaInventoryId::from_bytes(*hash.finalize().as_bytes())
    }
}

impl Hashing for InventoryHashing {
    type Hash = ReplicaInventoryId;

    fn empty_leaf(&self) -> ReplicaInventoryId {
        self.empty_leaf
    }

    fn branch(
        &self,
        depth: usize,
        left: ReplicaInventoryId,
        right: ReplicaInventoryId,
    ) -> ReplicaInventoryId {
        let mut hash = self.branch.clone();
        let depth_u16 = u16::try_from(depth).unwrap_or(u16::MAX);
        hash.update(&depth_u16.to_be_bytes());
        hash.update(left.as_bytes());
        hash.update(right.as_bytes());
        ReplicaInventoryId::from_bytes(*hash.finalize().as_bytes())
    }
}

impl Tree {
    pub fn new(scope: InventoryScope, facts: &CanonicalSet<FactId>) -> Self {
        let hashing = InventoryHashing::new(scope);
        let entries: Vec<_> = facts
            .as_slice()
            .iter()
            .map(|fact| (*fact.object_id().as_bytes(), hashing.leaf(*fact)))
            .collect();
        Self(sparse::Tree::new(hashing, &entries))
    }

    pub fn root(&self) -> ReplicaInventoryId {
        self.0.root()
    }

    pub fn root_at(&self, prefix: InventoryPrefix) -> ReplicaInventoryId {
        self.0.root_at(prefix.bits(), usize::from(prefix.depth()))
    }

    pub fn probe(&self, prefix: InventoryPrefix) -> InventoryProof {
        let proof = self.0.probe(prefix.bits(), usize::from(prefix.depth()));
        let node = match proof.subtree {
            Subtree::Empty => InventoryNode::Empty,
            Subtree::Leaf { key } => {
                InventoryNode::Leaf(FactId::from_object_id(ObjectId::from_bytes(key)))
            }
            Subtree::Branch {
                key,
                depth,
                left,
                right,
            } => InventoryNode::Branch {
                split: InventoryPrefix::for_fact(
                    FactId::from_object_id(ObjectId::from_bytes(key)),
                    u16::try_from(depth).unwrap_or(u16::MAX),
                )
                .unwrap_or_else(|_| unreachable!("branch depth < 256 is a valid prefix depth")),
                left,
                right,
            },
        };
        InventoryProof {
            prefix,
            node,
            siblings: proof
                .siblings
                .into_iter()
                .map(|sibling| InventorySibling {
                    depth: sibling.depth,
                    root: sibling.root,
                })
                .collect(),
        }
    }
}

pub(super) fn subtree_root(
    hashing: &InventoryHashing,
    empty: &[ReplicaInventoryId; 257],
    prefix: InventoryPrefix,
    node: &InventoryNode,
) -> Result<ReplicaInventoryId, DecodeError> {
    node.check_prefix(prefix)?;
    let (key, root, from) = match *node {
        InventoryNode::Empty => return Ok(empty[usize::from(prefix.depth())]),
        InventoryNode::Leaf(fact) => (*fact.object_id().as_bytes(), hashing.leaf(fact), 256),
        InventoryNode::Branch { split, left, right } => {
            let depth = usize::from(split.depth());
            if left == empty[depth + 1] || right == empty[depth + 1] {
                return Err(DecodeError::NonCanonical);
            }
            (*split.bits(), hashing.branch(depth, left, right), depth)
        }
    };
    Ok(sparse::fold(
        hashing,
        empty,
        &key,
        root,
        from,
        usize::from(prefix.depth()),
    ))
}
