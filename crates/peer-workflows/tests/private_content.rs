use peer_workflows::{
    FileContentRef, FileOperationStage, FileWriteIntent, IntentError, ResourceSession,
};
use protocol_crypto::ObjectKey;
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, OperationId};
use replica_kernel::RuleError;
use replica_kernel::authority::Role;
use replica_kernel::files::ResourceMetadata;
use replica_kernel::objects::{
    FileBodyValidation, ManifestDescriptor, ManifestNode, ManifestPosition, open_chunk,
    open_manifest,
};
use zeroize::Zeroizing;

use crate::support;
use support::imports::{BYTES, IMPORT, drain, handle, index, input};
use support::objects::TestObjects;
use support::*;

const OPERATION: OperationId = OperationId::from_bytes([0x85; 32]);

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn committed_metadata_recovers_the_actual_private_body_without_the_authors_work_directory() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let mut entropy = Entropy(0x60);
    session
        .begin_file_import(&owner, IMPORT, &input(&index()), &mut entropy)
        .unwrap();
    session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut entropy)
        .unwrap();
    session
        .finish_file_import(&owner, IMPORT, &mut entropy)
        .unwrap();
    drain(&mut session, &mut objects, &owner, &mut entropy);
    let result = session
        .read_file_import_result(&mut objects, &owner, IMPORT)
        .unwrap();
    let content = FileContentRef::new(result.root).unwrap();
    let request = FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
        content,
    };
    let caller = alice.caller(session.kernel().unwrap());
    let mut service = service();
    service
        .submit(&mut session, &caller, OPERATION, request, &mut entropy)
        .unwrap();
    service
        .prepare(&mut session, &caller, OPERATION, &mut entropy)
        .unwrap();
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    let status = service
        .commit(&mut session, &caller, OPERATION, prepared, &mut entropy)
        .unwrap();
    assert_eq!(status.stage, FileOperationStage::MetadataCommitted);
    drop(service);
    drop(result.index);
    let session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let reader = bob.caller(session.kernel().unwrap());
    let work = session.kernel().unwrap().open_local_work(&reader).unwrap();
    assert_eq!(session.file_import_ids(&work).unwrap().count(), 0);
    assert!(matches!(
        session.read_file_import_result(&mut objects, &work, IMPORT),
        Err(IntentError::UnknownFileImport)
    ));
    let read = session
        .kernel()
        .unwrap()
        .open_read(&reader, DOMAIN, RESOURCE, &[])
        .unwrap();
    let fact = session
        .kernel()
        .unwrap()
        .read_fact(&read, status.metadata.unwrap())
        .unwrap();
    let ResourceMetadata::File(version) = &fact.body().metadata else {
        unreachable!()
    };
    let key = index();
    let mut validation =
        FileBodyValidation::new(version.content.clone().into_root(), &key).unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.bytes.borrow()[&binding.object_id])
            .unwrap();
    }
    let validated = validation.finish().unwrap();
    assert_eq!(validated.root().content_length(), BYTES.len() as u64);
    let root = &objects.bytes.borrow()[&version.content.root_id()];
    let root = open_manifest(root, validated.root(), ManifestPosition::Root).unwrap();
    let ManifestNode::Leaf(chunks) = root.node() else {
        unreachable!()
    };
    assert_eq!(chunks.len(), 1);
    assert_eq!(
        open_chunk(
            &objects.bytes.borrow()[&chunks[0].binding().object_id],
            &chunks[0],
            &key
        )
        .unwrap()
        .as_bytes(),
        BYTES
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn changing_only_the_root_key_conflicts_and_foreign_domain_content_never_gets_registered() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut service = service();
    let caller = alice.caller(session.kernel().unwrap());
    let original = content(protocol_types::ObjectId::from_bytes([0x82; 32]), u64::MAX);
    let request = FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
        content: original.clone(),
    };
    let mut entropy = Entropy(0x60);
    let status = service
        .submit(&mut session, &caller, OPERATION, request, &mut entropy)
        .unwrap();
    for foreign in [false, true] {
        let mut binding = original.root().binding();
        if foreign {
            binding.domain_id = AccessDomainId::from_bytes([0x99; 32]);
        }
        let changed = FileContentRef::new(
            ManifestDescriptor::new(
                binding,
                ObjectKey::from_bytes([0x56; 32]),
                original.root().height(),
                original.length(),
            )
            .unwrap(),
        )
        .unwrap();
        let request = FileWriteIntent::Create {
            target: target(),
            profile: PROFILE,
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content: changed,
        };
        if foreign {
            let id = OperationId::from_bytes([0x86; 32]);
            assert_eq!(
                service.submit(&mut session, &caller, id, request.clone(), &mut entropy),
                Err(IntentError::Rule(RuleError::InvalidResourceMetadata))
            );
            assert_eq!(
                service.observe(&session, &caller, id),
                Err(IntentError::UnknownOperation)
            );
            assert!(
                FileWriteIntent::from_canonical_bytes(&Zeroizing::new(
                    request.to_canonical_bytes()
                ))
                .is_err()
            );
        } else {
            assert_ne!(request.digest(), status.request);
            assert_eq!(
                service.submit(&mut session, &caller, OPERATION, request, &mut entropy),
                Err(IntentError::OperationConflict)
            );
            assert_eq!(service.observe(&session, &caller, OPERATION), Ok(status));
        }
    }
}
