//! Authenticated resource partitions. Hash proofs establish exact claims only,
//! never author qualification, metadata validity or permission to read content.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{AccessDomainId, CanonicalSet, FactId, HistorySealId, ResourceId};

mod tree;
use tree::Tree;

/// A signed commitment to additions, not a replacement for preceding history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistorySeal {
    pub root: HistorySealId,
}

impl HistorySeal {
    pub fn empty(domain: AccessDomainId) -> Self {
        Self {
            root: tree::empty_roots(domain)[0],
        }
    }

    pub fn is_empty(self, domain: AccessDomainId) -> bool {
        self == Self::empty(domain)
    }
}

impl WireValue for HistorySeal {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.root.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            root: HistorySealId::decode(decoder)?,
        })
    }
}

/// Candidate evidence for a commitment. Clones share immutable claims and
/// derived tree nodes; decoding never restores validation or a capability.
#[derive(Clone)]
pub struct HistorySealIndex(Arc<Index>);

struct Index {
    domain: AccessDomainId,
    claims: BTreeMap<ResourceId, CanonicalSet<FactId>>,
    tree: OnceLock<Box<Tree>>,
}

impl std::fmt::Debug for HistorySealIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistorySealIndex")
            .field("domain", &self.0.domain)
            .field("claims", &self.0.claims)
            .finish()
    }
}

impl PartialEq for HistorySealIndex {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.domain == other.0.domain && self.0.claims == other.0.claims)
    }
}

impl Eq for HistorySealIndex {}

impl HistorySealIndex {
    pub fn new(
        domain: AccessDomainId,
        claims: BTreeMap<ResourceId, CanonicalSet<FactId>>,
    ) -> Result<Self, DecodeError> {
        if claims.values().any(|facts| facts.as_slice().is_empty()) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(Arc::new(Index {
            domain,
            claims,
            tree: OnceLock::new(),
        })))
    }

    pub fn empty(domain: AccessDomainId) -> Self {
        Self(Arc::new(Index {
            domain,
            claims: BTreeMap::new(),
            tree: OnceLock::new(),
        }))
    }

    pub fn domain(&self) -> AccessDomainId {
        self.0.domain
    }

    pub fn claims(&self) -> &BTreeMap<ResourceId, CanonicalSet<FactId>> {
        &self.0.claims
    }

    pub fn facts(&self) -> impl Iterator<Item = FactId> + '_ {
        self.0
            .claims
            .values()
            .flat_map(|facts| facts.as_slice().iter().copied())
    }

    pub fn commitment(&self) -> HistorySeal {
        HistorySeal {
            root: self.tree().root(),
        }
    }

    pub fn prove(&self, resource: ResourceId) -> ResourceSealProof {
        self.tree().prove(resource, &self.0.claims)
    }

    fn tree(&self) -> &Tree {
        self.0
            .tree
            .get_or_init(|| Box::new(Tree::new(self.0.domain, &self.0.claims)))
    }
}

impl WireValue for HistorySealIndex {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.0.domain.encode(encoder);
        encoder.array(self.0.claims.len() as u64);
        for (resource, facts) in &self.0.claims {
            encoder.array(2);
            resource.encode(encoder);
            facts.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let mut claims = BTreeMap::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let resource = ResourceId::decode(decoder)?;
            if claims
                .last_key_value()
                .is_some_and(|(last, _)| *last >= resource)
            {
                return Err(DecodeError::NonCanonical);
            }
            claims.insert(resource, CanonicalSet::decode(decoder)?);
        }
        Self::new(domain, claims)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealSibling {
    /// The zero-based bit in the 256-bit resource identifier.
    pub depth: u8,
    pub root: HistorySealId,
}

/// Exact additions for one resource, or an authenticated absence. Omitted
/// siblings are empty subtrees, not undisclosed resource metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceSealProof {
    pub resource: ResourceId,
    pub facts: CanonicalSet<FactId>,
    pub siblings: Vec<SealSibling>,
}

impl ResourceSealProof {
    pub fn verify(&self, domain: AccessDomainId, seal: HistorySeal) -> Result<(), DecodeError> {
        tree::verify(domain, seal, self)
    }
}

impl WireValue for ResourceSealProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.resource.encode(encoder);
        self.facts.encode(encoder);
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
        let resource = ResourceId::decode(decoder)?;
        let facts = CanonicalSet::decode(decoder)?;
        let mut siblings: Vec<SealSibling> = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let depth = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
            if siblings.last().is_some_and(|last| last.depth >= depth) {
                return Err(DecodeError::NonCanonical);
            }
            siblings.push(SealSibling {
                depth,
                root: HistorySealId::decode(decoder)?,
            });
        }
        Ok(Self {
            resource,
            facts,
            siblings,
        })
    }
}
