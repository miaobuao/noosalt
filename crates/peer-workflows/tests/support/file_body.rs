use peer_workflows::ResourceSession;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::{CanonicalSet, FactId, ObjectId};
use replica_kernel::files::{
    FileContentRef, FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata,
};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::repository::{ObjectRepository, Repository};

use super::support::imports::index;
use super::support::*;

pub struct Body {
    pub content: FileContentRef,
    pub chunks: Vec<CipherObjectV1>,
    pub root: CipherObjectV1,
}

pub fn body(parts: &[&[u8]], entropy: &mut Entropy) -> Body {
    let mut chunks = Vec::new();
    let mut descriptors = Vec::new();
    for part in parts {
        let chunk = seal_chunk(&index(), part, entropy).unwrap();
        chunks.push(chunk.object);
        descriptors.push(chunk.descriptor);
    }
    let node = if parts.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        ManifestNode::Leaf(descriptors)
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    Body {
        content: FileContentRef::new(root.descriptor).unwrap(),
        chunks,
        root: root.object,
    }
}

pub fn cache(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    body: &Body,
    entropy: &mut Entropy,
) {
    for object in std::iter::once(&body.root).chain(&body.chunks) {
        session.cache_object(objects, object, entropy).unwrap();
    }
}

pub fn retain(
    session: &mut ResourceSession<impl Repository>,
    author: &Actor,
    parents: Vec<FactId>,
    content: FileContentRef,
    entropy: &mut Entropy,
) -> OpenedResourceFact {
    let kernel = session.kernel().unwrap();
    let is_genesis = parents.is_empty();
    let fact = seal_fact(
        kernel,
        author,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author: author.reference(kernel),
            policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::File(FileVersion {
                content,
                adopted_from: None,
                write_policy: is_genesis
                    .then_some(protocol_types::ResourceWritePolicy::DomainEditors),
            }),
            write_grant: None,
        },
    );
    session
        .retain_history_candidate(fact.original(), entropy)
        .unwrap();
    fact
}

pub fn selected(body: &Body) -> CanonicalSet<ObjectId> {
    CanonicalSet::new(
        std::iter::once(body.root.id())
            .chain(body.chunks.iter().map(CipherObjectV1::id))
            .collect(),
    )
}
