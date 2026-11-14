use std::ops::Range;

use resource_core::files::{FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata};
use resource_core::objects::{
    FileRangeReader, ManifestNode, ManifestPosition, seal_chunk, seal_manifest,
};
use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_core::{Caller, LocalWorkHandle, RuleError};
use resource_crypto::{EntropySource, EntropyUnavailable};
use resource_service::{
    FileContentRef, FileEditAssembly, FileEditResult, FileImportInput, FileImportOrigin,
    IntentError, ResourceSession,
};
use resource_types::{CanonicalSet, FactId, FileVersionId, LocalStoreId, ObjectWorkId};

mod support;
use support::imports::{IMPORT, handle, index};
use support::objects::CountObjects;
use support::*;

#[path = "file_edit/commit.rs"]
mod commit;
#[cfg(target_os = "linux")]
#[path = "file_edit/crashes.rs"]
mod crashes;
#[path = "file_edit/faults.rs"]
mod faults;
#[path = "file_edit/guards.rs"]
mod guards;

struct NoEntropy;

impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

fn baseline(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    author: &Actor,
    bytes: &[u8],
) -> OpenedResourceFact {
    let mut entropy = Entropy(0x40);
    let node = if bytes.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        let chunk = seal_chunk(&index(), bytes, &mut entropy).unwrap();
        session
            .cache_object(objects, &chunk.object, &mut entropy)
            .unwrap();
        ManifestNode::Leaf(vec![chunk.descriptor])
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, &mut entropy).unwrap();
    session
        .cache_object(objects, &root.object, &mut entropy)
        .unwrap();
    retain(
        session,
        author,
        vec![],
        FileContentRef::new(root.descriptor).unwrap(),
    )
}

fn retain(
    session: &mut ResourceSession<impl Repository>,
    author: &Actor,
    parents: Vec<FactId>,
    content: FileContentRef,
) -> OpenedResourceFact {
    let kernel = session.kernel().unwrap();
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
            }),
        },
    );
    session
        .retain_history_candidate(fact.original(), &mut Entropy(0x49))
        .unwrap();
    fact
}

fn preserve(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    owner: &LocalWorkHandle,
    version: FactId,
    range: Range<u64>,
    bytes: &[u8],
) {
    let key = index();
    let mut entropy = Entropy(0x50);
    session
        .begin_file_import(
            owner,
            IMPORT,
            &FileImportInput {
                target: target(),
                origin: FileImportOrigin::ByteRange {
                    base: FileVersionId::from_fact_id(version),
                    start: range.start,
                    end: range.end,
                },
                index: &key,
            },
            &mut entropy,
        )
        .unwrap();
    let mut offset = 0;
    while offset < bytes.len() {
        let appended = session
            .append_file_import(owner, IMPORT, offset as u64, &bytes[offset..], &mut entropy)
            .unwrap();
        assert!(appended.accepted > 0);
        offset += appended.accepted;
        support::imports::drain(session, objects, owner, &mut entropy);
    }
    session
        .finish_file_import(owner, IMPORT, &mut entropy)
        .unwrap();
    support::imports::drain(session, objects, owner, &mut entropy);
}

fn drain(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    owner: &LocalWorkHandle,
    assembly: &FileEditAssembly,
) {
    while session
        .advance_file_edit(objects, caller, owner, assembly, &mut Entropy(0x80))
        .unwrap()
        .is_some()
    {}
}

fn bytes(objects: &impl ObjectRepository, result: &FileEditResult) -> Vec<u8> {
    let mut reader = FileRangeReader::new(
        result.root.clone(),
        &result.index,
        0..result.root.content_length(),
    )
    .unwrap();
    let mut bytes = Vec::new();
    while let Some(request) = reader.next_object() {
        if let Some(fragment) = reader
            .supply(&objects.read(request.object_id).unwrap().unwrap())
            .unwrap()
        {
            assert_eq!(fragment.offset(), bytes.len() as u64);
            bytes.extend_from_slice(fragment.as_bytes());
        }
    }
    reader.finish().unwrap();
    bytes
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edits_reopen_every_step_and_keep_input_baseline_and_object_work_separate_from_saving() {
    let alice = Actor::new(10);
    for (original, range, replacement, expected) in [
        (&b"abcdef"[..], 2..4, &b"\0\xff"[..], &b"ab\0\xffef"[..]),
        (b"", 0..0, b"new", b"new"),
        (b"abcdef", 0..6, b"", b""),
        (b"abcdef", 6..6, b"tail", b"abcdeftail"),
    ] {
        let repository = TestRepository::default();
        let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
        let mut objects = CountObjects::default();
        let fact = baseline(&mut session, &mut objects, &alice, original);
        let owner = handle(&session, &alice);
        preserve(
            &mut session,
            &mut objects,
            &owner,
            fact.id(),
            range,
            replacement,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let assembly = session
            .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
            .unwrap();
        assert_eq!(assembly.id(), IMPORT);
        assert_eq!(
            session.file_edit_ids(&owner).unwrap().collect::<Vec<_>>(),
            vec![IMPORT]
        );
        let mut assembly = assembly;
        let mut caller = caller;
        let mut owner = owner;
        loop {
            let recoveries = objects.recoveries;
            let before = session.file_edit_status(&owner, IMPORT).unwrap();
            let advanced = session
                .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut Entropy(0x70))
                .unwrap();
            let after = session.file_edit_status(&owner, IMPORT).unwrap();
            if before.pieces == after.pieces {
                assert_eq!(objects.recoveries, recoveries);
            }
            if advanced.is_none() {
                break;
            }
            assert_eq!(after.revision.get(), before.revision.get() + 1);
            session.cancel_file_edit(assembly).unwrap();
            session = ResourceSession::open(
                session.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x90),
            )
            .unwrap();
            caller = alice.caller(session.kernel().unwrap());
            owner = handle(&session, &alice);
            assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), after);
            let records = repository.records.borrow().clone();
            assembly = session
                .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
                .unwrap();
            assert_eq!(*repository.records.borrow(), records);
        }
        let result = session
            .finish_file_edit(&objects, &caller, &owner, assembly)
            .unwrap();
        assert_eq!(bytes(&objects, &result), expected);
        assert_eq!(result.status.input_length, replacement.len() as u64);
        assert_eq!(result.status.consumed_input, replacement.len() as u64);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
        support::imports::assert_body(&session, &mut objects, &owner, replacement);
        let root = match &fact.body().metadata {
            ResourceMetadata::File(v) => v.content.root_id(),
            _ => unreachable!(),
        };
        assert!(session.retention().unwrap().is_protected(root));
        assert!(
            session
                .retention()
                .unwrap()
                .is_protected(result.root.binding().object_id)
        );
        let all = CanonicalSet::new(objects.inner.bytes.borrow().keys().copied().collect());
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&all)
                .unwrap()
                .objects()
                .len(),
            0
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_partially_consumed_input_chunk_survives_restart_without_replaying_or_losing_its_suffix() {
    use resource_core::objects::MAX_CHUNK_BYTES;
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
    let owner = handle(&session, &alice);
    let replacement = vec![0; MAX_CHUNK_BYTES as usize + 1];
    preserve(
        &mut session,
        &mut objects,
        &owner,
        fact.id(),
        2..4,
        &replacement,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    let partial = loop {
        let status = session
            .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut Entropy(0x70))
            .unwrap()
            .unwrap();
        if status.consumed_input > 0 {
            break status;
        }
    };
    assert_eq!(partial.consumed_input, MAX_CHUNK_BYTES - 2);
    assert_eq!(partial.pieces, 0);
    session.cancel_file_edit(assembly).unwrap();
    session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let owner = handle(&session, &alice);
    assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), partial);
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
        .unwrap();
    drain(&mut session, &mut objects, &caller, &owner, &assembly);
    let result = session
        .finish_file_edit(&objects, &caller, &owner, assembly)
        .unwrap();
    let mut expected = b"ab".to_vec();
    expected.extend_from_slice(&replacement);
    expected.extend_from_slice(b"ef");
    assert_eq!(bytes(&objects, &result), expected);
}
