//! Scope-bound inventory claims for finding differences, never a history,
//! completeness, metadata-validation or access credential.

use std::sync::{Arc, OnceLock};

use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{
    CanonicalSet, DomainControlId, FactId, ProtocolProfileId, ReplicaInventoryId, ResourceKind,
    ResourceRef,
};

mod prefix;
pub use prefix::InventoryPrefix;
mod proof;
pub use proof::{InventoryNode, InventoryProof, InventorySibling};
mod tree;
use tree::Tree;

/// Deterministic comparison context. A unique signed control head, not a
/// process-local generation or random session/snapshot ID, binds the scope.
/// Endpoint permissions must still be checked outside these public values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryScope {
    pub profile: ProtocolProfileId,
    pub target: ResourceRef,
    pub kind: ResourceKind,
    pub control: DomainControlId,
}

impl WireValue for InventoryScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.profile.encode(encoder);
        self.target.encode(encoder);
        self.kind.encode(encoder);
        self.control.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            profile: ProtocolProfileId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            kind: ResourceKind::decode(decoder)?,
            control: DomainControlId::decode(decoder)?,
        })
    }
}

/// A peer's fixed-set claim. A matching root says nothing about original
/// availability, causal eligibility, current membership or durable retention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryCommitment {
    pub scope: InventoryScope,
    pub root: ReplicaInventoryId,
}

impl InventoryCommitment {
    pub fn same_inventory(self, other: Self) -> Result<bool, DecodeError> {
        if self.scope != other.scope {
            return Err(DecodeError::InvalidValue);
        }
        Ok(self.root == other.root)
    }
}

impl WireValue for InventoryCommitment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.scope.encode(encoder);
        self.root.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            scope: InventoryScope::decode(decoder)?,
            root: ReplicaInventoryId::decode(decoder)?,
        })
    }
}

/// An immutable candidate ID set with a shared lazy tree. Construction does
/// not qualify its inputs or authorize publishing its commitment or probes.
#[derive(Clone)]
pub struct InventoryIndex(Arc<Index>);

struct Index {
    scope: InventoryScope,
    facts: CanonicalSet<FactId>,
    tree: OnceLock<Box<Tree>>,
}

impl InventoryIndex {
    pub fn new(scope: InventoryScope, facts: CanonicalSet<FactId>) -> Self {
        Self(Arc::new(Index {
            scope,
            facts,
            tree: OnceLock::new(),
        }))
    }

    pub fn scope(&self) -> InventoryScope {
        self.0.scope
    }

    pub fn facts(&self) -> &CanonicalSet<FactId> {
        &self.0.facts
    }

    pub fn commitment(&self) -> InventoryCommitment {
        InventoryCommitment {
            scope: self.0.scope,
            root: self.tree().root(),
        }
    }

    pub fn probe(&self, prefix: InventoryPrefix) -> InventoryProof {
        self.tree().probe(prefix)
    }

    /// Local data lookup, not remote proof verification or publication rights.
    pub fn subtree_root(&self, prefix: InventoryPrefix) -> ReplicaInventoryId {
        self.tree().root_at(prefix)
    }

    fn tree(&self) -> &Tree {
        self.0
            .tree
            .get_or_init(|| Box::new(Tree::new(self.0.scope, &self.0.facts)))
    }
}
