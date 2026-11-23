#![allow(
    dead_code,
    reason = "shared integration-test harness module; not every test binary uses every helper"
)]

use std::cell::Cell;
use std::collections::BTreeMap;

use peer_workflows::ResourceSession;
use protocol_crypto::DomainIndexKey;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::{CanonicalSet, LocalStoreId, ObjectId};
use replica_kernel::files::{FileContentRef, FileVersion, OpenedResourceFact, ResourceMetadata};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};

use crate::resources::{DOMAIN, STORE, seal};
use crate::support::{Actor, Entropy};

pub fn index() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

pub struct Body {
    pub content: FileContentRef,
    pub ordered: Vec<CipherObjectV1>,
}

impl Body {
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut entropy = Entropy(0x20);
        let mut descriptors = Vec::new();
        let mut chunks = Vec::new();
        for part in parts {
            let chunk = seal_chunk(&index(), part, &mut entropy).unwrap();
            descriptors.push(chunk.descriptor);
            chunks.push(chunk.object);
        }
        let root = seal_manifest(
            DOMAIN,
            &if parts.is_empty() {
                ManifestNode::EmptyRoot
            } else {
                ManifestNode::Leaf(descriptors)
            },
            ManifestPosition::Root,
            &mut entropy,
        )
        .unwrap();
        let content = FileContentRef::new(root.descriptor).unwrap();
        let mut ordered = vec![root.object];
        ordered.extend(chunks);
        Self { content, ordered }
    }

    pub fn ids(&self) -> CanonicalSet<ObjectId> {
        CanonicalSet::new(self.ordered.iter().map(|o| o.id()).collect())
    }

    pub fn cache(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &mut impl ObjectRepository,
    ) {
        for object in &self.ordered {
            session
                .cache_object(objects, object, &mut Entropy(0x70))
                .unwrap();
        }
    }

    pub fn retain(
        &self,
        session: &mut ResourceSession<impl Repository>,
        actor: &Actor,
        parents: Vec<protocol_types::FactId>,
    ) -> OpenedResourceFact {
        let is_genesis = parents.is_empty();
        let fact = seal(
            session.kernel().unwrap(),
            actor,
            parents,
            ResourceMetadata::File(FileVersion {
                content: self.content.clone(),
                adopted_from: None,
                write_policy: is_genesis
                    .then_some(protocol_types::ResourceWritePolicy::DomainEditors),
            }),
            0x71,
        );
        session
            .retain_history_candidate(fact.original(), &mut Entropy(0x72))
            .unwrap();
        fact
    }
}

/// Counted deterministic memory adapter, never durable-storage evidence.
pub struct Objects {
    pub bytes: BTreeMap<ObjectId, CipherObjectV1>,
    pub reads: Cell<usize>,
    pub recoveries: usize,
    pub namespace: LocalStoreId,
    pub publication_error: Option<RepositoryError>,
}

impl Default for Objects {
    fn default() -> Self {
        Self {
            bytes: BTreeMap::new(),
            reads: Cell::new(0),
            recoveries: 0,
            namespace: STORE,
            publication_error: None,
        }
    }
}

impl ObjectRepository for Objects {
    fn store_id(&self) -> LocalStoreId {
        self.namespace
    }
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recoveries += 1;
        Ok(())
    }
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.bytes.get(&id).cloned())
    }
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        if let Some(error) = self.publication_error.take() {
            return Err(error);
        }
        let id = object.id();
        self.bytes.entry(id).or_insert_with(|| object.clone());
        Ok(id)
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.bytes.remove(&id);
        Ok(())
    }
}
