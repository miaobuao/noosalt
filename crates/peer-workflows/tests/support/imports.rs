use peer_workflows::{FileImportInput, FileImportOrigin, FileImportPhase, ResourceSession};
use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::{FactId, FileImportId, FileVersionId, ObjectId};
use replica_kernel::LocalWorkHandle;
use replica_kernel::objects::{
    FileBodyValidation, ManifestNode, ManifestPosition, open_chunk, open_manifest,
};
use replica_kernel::repository::{ObjectRepository, Repository};

use super::{Actor, DOMAIN, target};

pub const IMPORT: FileImportId = FileImportId::from_bytes([0x91; 32]);
pub const BYTES: &[u8] = b"private sequential input\0\xff\x80, acknowledged prefixes must survive";

pub fn index() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

pub fn input(index: &DomainIndexKey) -> FileImportInput<'_> {
    FileImportInput {
        target: target(),
        origin: FileImportOrigin::Whole { base: None },
        index,
    }
}

pub fn range_origin() -> FileImportOrigin {
    FileImportOrigin::ByteRange {
        base: FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x93; 32]))),
        start: 1_u64 << 63,
        end: u64::MAX,
    }
}

pub fn range_input(index: &DomainIndexKey) -> FileImportInput<'_> {
    FileImportInput {
        origin: range_origin(),
        ..input(index)
    }
}

pub fn handle(session: &ResourceSession<impl Repository>, actor: &Actor) -> LocalWorkHandle {
    let kernel = session.kernel().unwrap();
    kernel.open_local_work(&actor.caller(kernel)).unwrap()
}

pub fn drain(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    owner: &LocalWorkHandle,
    entropy: &mut impl EntropySource,
) {
    while session
        .advance_file_import(objects, owner, IMPORT, entropy)
        .unwrap()
        .is_some()
    {}
}

pub fn assert_body(
    session: &ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    owner: &LocalWorkHandle,
    expected: &[u8],
) {
    let result = session
        .read_file_import_result(objects, owner, IMPORT)
        .unwrap();
    assert_eq!(result.status.phase, FileImportPhase::Constructed);
    let mut validation = FileBodyValidation::new(result.root, &result.index).unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.read(binding.object_id).unwrap().unwrap())
            .unwrap();
    }
    let proof = validation.finish().unwrap();
    assert_eq!(proof.root().content_length(), expected.len() as u64);
    assert_eq!(proof.validated_contexts(), result.status.pieces);
    let root = objects
        .read(proof.root().binding().object_id)
        .unwrap()
        .unwrap();
    let node = open_manifest(&root, proof.root(), ManifestPosition::Root).unwrap();
    let mut bytes = Vec::new();
    match node.node() {
        ManifestNode::EmptyRoot => {}
        ManifestNode::Leaf(chunks) => {
            for chunk in chunks {
                bytes.extend_from_slice(
                    open_chunk(
                        &objects.read(chunk.binding().object_id).unwrap().unwrap(),
                        chunk,
                        &result.index,
                    )
                    .unwrap()
                    .as_bytes(),
                );
            }
        }
        ManifestNode::Branch(_) => panic!("these small byte fixtures require only a root leaf"),
    }
    assert_eq!(bytes, expected);
}
