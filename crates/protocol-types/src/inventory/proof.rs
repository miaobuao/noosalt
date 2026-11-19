use super::tree::{InventoryHashing, subtree_root};
use super::{InventoryCommitment, InventoryPrefix};
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::sparse::{self, Sibling};
use crate::{FactId, ReplicaInventoryId};

/// The first non-unary node below a requested prefix. A leaf reveals just one
/// ID; a branch skips an implicit unary path and advertises its two children.
/// These are untrusted claims until checked against a pinned commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InventoryNode {
    Empty,
    Leaf(FactId),
    Branch {
        split: InventoryPrefix,
        left: ReplicaInventoryId,
        right: ReplicaInventoryId,
    },
}

impl InventoryNode {
    pub(super) fn check_prefix(&self, prefix: InventoryPrefix) -> Result<(), DecodeError> {
        let valid = match *self {
            Self::Empty => true,
            Self::Leaf(fact) => prefix.contains(fact),
            Self::Branch { split, .. } => prefix.contains_prefix(split) && split.depth() < 256,
        };
        if !valid {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for InventoryNode {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Empty => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::Leaf(fact) => {
                encoder.array(2);
                encoder.unsigned(1);
                fact.encode(encoder);
            }
            Self::Branch { split, left, right } => {
                encoder.array(4);
                encoder.unsigned(2);
                split.encode(encoder);
                left.encode(encoder);
                right.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match (decoder.array_len()?, decoder.unsigned()?) {
            (1, 0) => Ok(Self::Empty),
            (2, 1) => Ok(Self::Leaf(FactId::decode(decoder)?)),
            (4, 2) => {
                let split = InventoryPrefix::decode(decoder)?;
                if split.depth() == 256 {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Branch {
                    split,
                    left: ReplicaInventoryId::decode(decoder)?,
                    right: ReplicaInventoryId::decode(decoder)?,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventorySibling {
    /// A strict ancestor bit depth, with an omitted empty sibling.
    pub depth: u8,
    pub root: ReplicaInventoryId,
}

/// An authenticated compressed subtree or absence. Verification checks data
/// only; it never opens a session, confirms history or validates an original.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryProof {
    pub prefix: InventoryPrefix,
    pub node: InventoryNode,
    pub siblings: Vec<InventorySibling>,
}

impl InventoryProof {
    /// Check the exact requested prefix against a previously pinned scope and
    /// root, returning its subtree hash for difference pruning. The expected
    /// commitment must not be replaced with one supplied alongside this proof.
    pub fn verify(
        &self,
        expected: &InventoryCommitment,
        prefix: InventoryPrefix,
    ) -> Result<ReplicaInventoryId, DecodeError> {
        if prefix != self.prefix {
            return Err(DecodeError::InvalidValue);
        }
        let hashing = InventoryHashing::new(expected.scope);
        let empty = sparse::empty_roots(&hashing);
        sparse::verify(
            &hashing,
            &empty,
            expected.root,
            prefix.bits(),
            usize::from(prefix.depth()),
            || subtree_root(&hashing, &empty, prefix, &self.node),
            self.siblings.iter().map(|sibling| Sibling {
                depth: sibling.depth,
                root: sibling.root,
            }),
        )
    }
}

impl WireValue for InventoryProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.prefix.encode(encoder);
        self.node.encode(encoder);
        encoder.array(self.siblings.len() as u64);
        for sibling in &self.siblings {
            encoder.array(2);
            encoder.unsigned(u64::from(sibling.depth));
            sibling.root.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let prefix = InventoryPrefix::decode(decoder)?;
        let node = InventoryNode::decode(decoder)?;
        node.check_prefix(prefix)?;
        let mut siblings: Vec<InventorySibling> = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let depth = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
            if u16::from(depth) >= prefix.depth()
                || siblings.last().is_some_and(|last| last.depth >= depth)
            {
                return Err(DecodeError::NonCanonical);
            }
            siblings.push(InventorySibling {
                depth,
                root: ReplicaInventoryId::decode(decoder)?,
            });
        }
        Ok(Self {
            prefix,
            node,
            siblings,
        })
    }
}
