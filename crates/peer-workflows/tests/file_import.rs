use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{
    FileImportInput, FileImportOrigin, FileImportPhase, IntentError, ResourceSession,
};
use protocol_crypto::{CryptoError, DomainIndexKey, EntropySource, EntropyUnavailable};
use protocol_types::*;
use replica_kernel::LocalWorkHandle;
use replica_kernel::RuleError;
use replica_kernel::objects::{FileBodyValidation, MAX_CHUNK_BYTES, ObjectError};
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};

#[path = "support/cases.rs"]
mod cases;
mod support;
use cases::test_cases;
use support::imports::*;
use support::objects::TestObjects;
use support::*;

#[path = "file_import/faults.rs"]
mod faults;
#[path = "file_import/guards.rs"]
mod guards;

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn empty_and_arbitrary_binary_imports_recover_without_a_shared_fact_or_zero_length_chunk() {
    let alice = Actor::new(10);
    for bytes in [&b""[..], BYTES] {
        let (mut session, _) = setup(&[&alice]);
        let mut objects = TestObjects::default();
        let owner = handle(&session, &alice);
        let key = index();
        let created = session
            .begin_file_import(&owner, IMPORT, &input(&key), &mut Entropy(0x50))
            .unwrap();
        assert_eq!(created.received, 0);
        assert!(!created.ready);
        assert!(matches!(
            session.read_file_import_result(&mut objects, &owner, IMPORT),
            Err(IntentError::IncompleteFileImport)
        ));
        let appended = session
            .append_file_import(&owner, IMPORT, 0, bytes, &mut Entropy(0x60))
            .unwrap();
        assert_eq!(appended.accepted, bytes.len());
        assert_eq!(appended.status.phase, FileImportPhase::Receiving);
        assert_eq!(objects.publications.get(), 0);
        session
            .finish_file_import(&owner, IMPORT, &mut Entropy(0x70))
            .unwrap();
        drop(key);
        let mut session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        assert!(matches!(
            session.file_import_status(&owner, IMPORT),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        let owner = handle(&session, &alice);
        drain(&mut session, &mut objects, &owner, &mut Entropy(0xa0));
        assert_body(&session, &mut objects, &owner, bytes);
        let status = session.file_import_status(&owner, IMPORT).unwrap();
        assert_eq!(status.pieces, if bytes.is_empty() { 1 } else { 2 });
        assert_eq!(status.incorporated, bytes.len() as u64);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        assert_eq!(
            session.file_import_ids(&owner).unwrap().collect::<Vec<_>>(),
            [IMPORT]
        );
        assert_eq!(
            session.finish_file_import(&owner, IMPORT, &mut NoEntropy),
            Ok(status)
        );
        assert_eq!(
            session.advance_pending_file_import(&mut objects, &owner, &mut NoEntropy),
            Ok(None)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bounded_prefix_retries_survive_piece_progress_and_never_turn_construction_into_availability() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let key = index();
    let request = FileImportInput {
        origin: FileImportOrigin::Whole {
            base: Some(FileVersionId::from_fact_id(FactId::from_object_id(
                ObjectId::from_bytes([0x80; 32]),
            ))),
        },
        ..input(&key)
    };
    let initial = session
        .begin_file_import(&owner, IMPORT, &request, &mut Entropy(0x50))
        .unwrap();
    let mut state = 0x1234_5678_u32;
    let bytes: Vec<_> = (0..5 * 1024 * 1024 + 17)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    assert!(matches!(
        session.append_file_import(&owner, IMPORT, 0, &bytes, &mut NoEntropy),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    ));
    assert_eq!(session.file_import_status(&owner, IMPORT), Ok(initial));
    let first = session
        .append_file_import(&owner, IMPORT, 0, &bytes, &mut Entropy(0x60))
        .unwrap();
    assert_eq!(first.accepted as u64, MAX_CHUNK_BYTES);
    assert!(first.status.ready);
    let mut retry = bytes[..first.accepted].to_vec();
    retry.push(0xff);
    assert_eq!(
        session.append_file_import(&owner, IMPORT, 0, &retry, &mut NoEntropy),
        Ok(first.clone())
    );
    retry[0] ^= 1;
    assert_eq!(
        session.append_file_import(&owner, IMPORT, 0, &retry, &mut NoEntropy),
        Err(IntentError::FileImportConflict)
    );
    assert!(matches!(
        session.append_file_import(
            &owner,
            IMPORT,
            first.status.received,
            b"next",
            &mut NoEntropy
        ),
        Err(IntentError::Object(ObjectError::PendingOutput))
    ));
    assert_eq!(
        session.append_file_import(&owner, IMPORT, u64::MAX, b"next", &mut NoEntropy),
        Err(IntentError::FileImportOffsetMismatch {
            expected: first.status.received,
            actual: u64::MAX
        })
    );
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let owner = handle(&session, &alice);
    let mut entropy = Entropy(0xa0);
    drain(&mut session, &mut objects, &owner, &mut entropy);
    let retried = session
        .append_file_import(&owner, IMPORT, 0, &bytes, &mut NoEntropy)
        .unwrap();
    assert_eq!(retried.accepted, first.accepted);
    assert_eq!(retried.status.received, first.status.received);
    assert!(retried.status.pieces > 0);
    let mut cursor = first.accepted;
    let mut last_offset = 0;
    let mut last_accepted = 0;
    let mut short_read = true;
    while cursor < bytes.len() {
        drain(&mut session, &mut objects, &owner, &mut entropy);
        let end = if short_read {
            (cursor + 17).min(bytes.len())
        } else {
            bytes.len()
        };
        last_offset = cursor;
        let appended = session
            .append_file_import(
                &owner,
                IMPORT,
                cursor as u64,
                &bytes[cursor..end],
                &mut entropy,
            )
            .unwrap();
        last_accepted = appended.accepted;
        cursor += appended.accepted;
        short_read = false;
    }
    assert_eq!(cursor, bytes.len());
    assert_eq!(
        session.file_import_status(&owner, IMPORT).unwrap().phase,
        FileImportPhase::Receiving
    );
    session
        .finish_file_import(&owner, IMPORT, &mut entropy)
        .unwrap();
    let mut session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let owner = handle(&session, &alice);
    drain(&mut session, &mut objects, &owner, &mut entropy);
    assert_body(&session, &mut objects, &owner, &bytes);
    let status = session.file_import_status(&owner, IMPORT).unwrap();
    assert_eq!(
        session.append_file_import(&owner, IMPORT, 0, &bytes, &mut NoEntropy),
        Err(IntentError::FileImportOffsetMismatch {
            expected: status.received,
            actual: 0
        })
    );
    let retry = session
        .append_file_import(
            &owner,
            IMPORT,
            last_offset as u64,
            &bytes[last_offset..],
            &mut NoEntropy,
        )
        .unwrap();
    assert_eq!(retry.accepted, last_accepted);
    assert_eq!(retry.status, status);
    assert_eq!(
        session.begin_file_import(&owner, IMPORT, &request, &mut NoEntropy),
        Ok(status.clone())
    );
    let wrong_index = DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]);
    for changed in [
        FileImportInput {
            origin: FileImportOrigin::Whole { base: None },
            target: request.target,
            index: request.index,
        },
        FileImportInput {
            index: &wrong_index,
            target: request.target,
            origin: request.origin.clone(),
        },
        FileImportInput {
            target: ResourceRef {
                resource: ResourceId::from_bytes([1; 32]),
                ..target()
            },
            origin: request.origin.clone(),
            index: request.index,
        },
    ] {
        assert_eq!(
            session.begin_file_import(&owner, IMPORT, &changed, &mut NoEntropy),
            Err(IntentError::FileImportConflict)
        );
    }
    assert!(matches!(
        session.append_file_import(&owner, IMPORT, status.received, b"late", &mut NoEntropy),
        Err(IntentError::Object(ObjectError::InputFinished))
    ));
    let data = session
        .object_work_status(&owner, ObjectWorkId::for_file_import(IMPORT, 0))
        .unwrap()
        .object;
    objects.bytes.borrow_mut().remove(&data);
    let result = session
        .read_file_import_result(&mut objects, &owner, IMPORT)
        .unwrap();
    let mut validation = FileBodyValidation::new(result.root, &result.index).unwrap();
    while let Some(binding) = validation.next_object() {
        let Some(object) = objects.read(binding.object_id).unwrap() else {
            break;
        };
        validation.supply(&object).unwrap();
    }
    assert!(matches!(
        validation.finish(),
        Err(ObjectError::IncompleteValidation)
    ));
    objects.bytes.borrow_mut().remove(&status.root.unwrap());
    assert!(matches!(
        session.read_file_import_result(&mut objects, &owner, IMPORT),
        Err(IntentError::MissingWorkObject)
    ));
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn range_input_is_preserved_without_a_baseline_and_retries_bind_the_full_private_request() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, _) = setup(&[&alice, &bob]);
    let owner = handle(&session, &bob);
    let key = index();
    let base = range_origin().base().unwrap();
    let request = FileImportInput {
        origin: FileImportOrigin::ByteRange {
            base,
            start: u64::MAX,
            end: u64::MAX,
        },
        ..input(&key)
    };
    let invalid = FileImportInput {
        origin: FileImportOrigin::ByteRange {
            base,
            start: 1,
            end: 0,
        },
        ..request
    };
    assert_eq!(
        session.begin_file_import(&owner, IMPORT, &invalid, &mut NoEntropy),
        Err(IntentError::Object(ObjectError::InvalidRange))
    );
    assert_eq!(session.file_import_ids(&owner).unwrap().count(), 0);
    session
        .begin_file_import(&owner, IMPORT, &request, &mut Entropy(0x50))
        .unwrap();
    let append = session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x60))
        .unwrap();
    assert_eq!(append.accepted, BYTES.len());
    assert_eq!(append.status.origin, request.origin);
    assert_eq!(
        session.append_file_import(&owner, IMPORT, 0, BYTES, &mut NoEntropy),
        Ok(append.clone())
    );
    for origin in [
        FileImportOrigin::Whole { base: Some(base) },
        FileImportOrigin::ByteRange {
            base,
            start: u64::MAX - 1,
            end: u64::MAX,
        },
        FileImportOrigin::ByteRange {
            base,
            start: 0,
            end: 0,
        },
        FileImportOrigin::ByteRange {
            base: FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes(
                [0x94; 32],
            ))),
            start: u64::MAX,
            end: u64::MAX,
        },
    ] {
        assert_eq!(
            session.begin_file_import(
                &owner,
                IMPORT,
                &FileImportInput { origin, ..request },
                &mut NoEntropy
            ),
            Err(IntentError::FileImportConflict)
        );
        assert_eq!(
            session.file_import_status(&owner, IMPORT),
            Ok(append.status.clone())
        );
    }
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let owner = handle(&session, &bob);
    assert_eq!(
        session.file_import_status(&owner, IMPORT),
        Ok(append.status)
    );
    assert!(matches!(
        session.kernel().unwrap().open_file_read(
            &bob.caller(session.kernel().unwrap()),
            replica_kernel::FileReadRequest {
                target: target(),
                version: base.fact_id(),
                proofs: &[]
            }
        ),
        Err(RuleError::NotAuthorized)
    ));
    let mut objects = TestObjects::default();
    assert!(objects.bytes.borrow().is_empty());
    session
        .finish_file_import(&owner, IMPORT, &mut Entropy(0xa0))
        .unwrap();
    drain(&mut session, &mut objects, &owner, &mut Entropy(0xb0));
    assert_body(&session, &mut objects, &owner, BYTES);
    let result = session
        .read_file_import_result(&mut objects, &owner, IMPORT)
        .unwrap();
    assert_eq!(result.status.origin, request.origin);
    assert_eq!(result.root.content_length(), BYTES.len() as u64);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
}
