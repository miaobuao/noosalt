use protocol_crypto::{CryptoError, EntropySource, EntropyUnavailable};
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordBinding, LocalRecordPurpose, RecordRevision};
use protocol_types::{AccessDomainId, LocalStoreId};
use replica_kernel::authority::Role;
use replica_kernel::objects::{FileRangeReader, ManifestDescriptor};
use zeroize::Zeroizing;

use super::*;

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

fn restore(bytes: &[u8]) -> FileReadCheckpoint {
    let state = FileReadCheckpoint::from_canonical_bytes(bytes).unwrap();
    assert_eq!(&*Zeroizing::new(state.to_canonical_bytes()), bytes);
    state
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn suspended_reads_release_leases_and_resume_exact_progress_without_rereading_missing_parents() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"\0a", b"\xff", b"bc"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
            &key,
            1..4,
        )
        .unwrap();
    assert!(
        matches!(session.read_file_range(&objects, &caller, &mut stream), Ok(FileReadStep::Progress(id)) if id == body.root.id())
    );
    objects.inner.bytes.borrow_mut().remove(&body.root.id());
    let later = retain(
        &mut session,
        &alice,
        vec![fact.id()],
        body.content.clone(),
        &mut entropy,
    );
    assert_ne!(later.id(), fact.id());
    let records = repository.records.borrow().clone();
    let all = selected(&body);
    let mut bytes = Vec::new();
    let completed = loop {
        let position = stream.position();
        let reads = objects.reads.get();
        let state = session
            .suspend_file_range(&objects, &caller, stream, &mut entropy)
            .unwrap();
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&all)
                .unwrap()
                .objects()
                .len(),
            4
        );
        let encoded = Zeroizing::new(state.to_canonical_bytes());
        stream = session
            .resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key)
            .unwrap();
        assert_eq!(stream.target(), target());
        assert_eq!(stream.version(), fact.id());
        assert_eq!(stream.range(), 1..4);
        assert_eq!(stream.position(), position);
        assert_eq!(objects.reads.get(), reads);
        match session
            .read_file_range(&objects, &caller, &mut stream)
            .unwrap()
        {
            FileReadStep::Fragment(fragment) => {
                assert_eq!(fragment.offset(), 1 + bytes.len() as u64);
                bytes.extend_from_slice(fragment.as_bytes());
                assert_eq!(objects.reads.get(), reads + 1);
            }
            FileReadStep::Complete => {
                assert_eq!(objects.reads.get(), reads);
                let state = session
                    .suspend_file_range(&objects, &caller, stream, &mut entropy)
                    .unwrap();
                break Zeroizing::new(state.to_canonical_bytes());
            }
            FileReadStep::Progress(_) => {
                panic!("the authenticated parent must not be requested again")
            }
        }
    };
    assert_eq!(bytes, b"a\xffb");
    assert_eq!(objects.reads.get(), 4);
    session.recover(&mut entropy).unwrap();
    let reads = objects.reads.get();
    assert!(matches!(
        session.resume_file_range(&mut objects, &caller, restore(&completed), &[], &key),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let fresh = alice.caller(session.kernel().unwrap());
    let mut stream = session
        .resume_file_range(&mut objects, &fresh, restore(&completed), &[], &key)
        .unwrap();
    assert!(matches!(
        session.read_file_range(&objects, &fresh, &mut stream),
        Ok(FileReadStep::Complete)
    ));
    session.finish_file_range(&objects, &fresh, stream).unwrap();
    assert_eq!(objects.reads.get(), reads);
    assert_eq!(*repository.records.borrow(), records);
    let plan = session.retention().unwrap().evaluate(&all).unwrap();
    assert_eq!(plan.objects().len(), 4);
    session.begin_collection(plan, &mut entropy).unwrap();
    assert!(matches!(
        session.resume_file_range(&mut objects, &fresh, restore(&completed), &[], &key),
        Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
    ));
    assert_eq!(objects.reads.get(), reads);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn read_recovery_rechecks_subject_exact_context_and_current_permission_even_when_complete() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..3 {
        let repository = TestRepository::default();
        let (mut session, manager) =
            setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
        set_member_ready(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            1,
        );
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let body = body(&[b"private"], &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut session,
            &alice,
            vec![],
            body.content.clone(),
            &mut entropy,
        );
        let caller = bob.caller(session.kernel().unwrap());
        let range = if mode == 0 { 0..0 } else { 0..1 };
        let mut stream = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                range.clone(),
            )
            .unwrap();
        if mode == 1 {
            assert!(matches!(
                session.read_file_range(&objects, &caller, &mut stream),
                Ok(FileReadStep::Progress(_))
            ));
        } else if mode == 2 {
            assert_eq!(drain(&session, &objects, &caller, &mut stream).0, b"p");
        }
        let state = session
            .suspend_file_range(&objects, &caller, stream, &mut entropy)
            .unwrap();
        let encoded = Zeroizing::new(state.to_canonical_bytes());
        let other = alice.caller(session.kernel().unwrap());
        let reads = objects.reads.get();
        let recoveries = objects.recoveries;
        assert!(matches!(
            session.resume_file_range(&mut objects, &other, restore(&encoded), &[], &key),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        for foreign in [false, true] {
            let wrong = DomainIndexKey::from_bytes(
                if foreign {
                    AccessDomainId::from_bytes([99; 32])
                } else {
                    DOMAIN
                },
                [99; 32],
            );
            assert!(
                matches!(session.resume_file_range(&mut objects, &caller, restore(&encoded), &[], &wrong), Err(IntentError::Rule(RuleError::Crypto(error))) if error == if foreign { CryptoError::DomainMismatch } else { CryptoError::IndexCommitmentMismatch })
            );
        }
        for offset in [6, encoded.len() - 1] {
            let mut changed = Zeroizing::new(encoded.to_vec());
            changed[offset] ^= 1;
            assert!(matches!(
                session.resume_file_range(&mut objects, &caller, restore(&changed), &[], &key),
                Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
            ));
        }
        for secret in [
            body.content.root().key().expose_secret(),
            key.expose_secret(),
        ] {
            assert!(!encoded.windows(secret.len()).any(|window| window == secret));
        }
        let record = repository
            .records
            .borrow()
            .values()
            .next()
            .unwrap()
            .value
            .clone();
        let mut encoder = Encoder::default();
        encoder.array(2);
        SchemaVersion.encode(&mut encoder);
        record.encode(&mut encoder);
        assert!(matches!(
            session.resume_file_range(
                &mut objects,
                &caller,
                restore(&encoder.into_bytes()),
                &[],
                &key
            ),
            Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
        ));
        let root = body.content.root();
        let substituted = ManifestDescriptor::new(
            root.binding(),
            protocol_crypto::ObjectKey::from_bytes([99; 32]),
            root.height(),
            root.content_length(),
        )
        .unwrap();
        let reader =
            FileRangeReader::new(substituted, &key, if mode == 0 { 0..0 } else { 0..1 }).unwrap();
        let mut encoder = Encoder::default();
        encoder.array(5);
        SchemaVersion.encode(&mut encoder);
        bob.subject.encode(&mut encoder);
        target().encode(&mut encoder);
        fact.id().encode(&mut encoder);
        reader.checkpoint().encode(&mut encoder);
        let private = Zeroizing::new(encoder.into_bytes());
        let purpose = LocalRecordPurpose::FileReadCheckpoint;
        let key_store = store_key();
        let protected = protocol_crypto::seal_local_record(
            &key_store,
            LocalRecordBinding {
                store: STORE,
                record: key_store.record_id(STORE, purpose, b"file-read-checkpoint-v1"),
                revision: RecordRevision::FIRST,
                purpose,
            },
            &private,
            &mut entropy,
        )
        .unwrap();
        let mut encoder = Encoder::default();
        encoder.array(2);
        SchemaVersion.encode(&mut encoder);
        protected.encode(&mut encoder);
        assert!(matches!(
            session.resume_file_range(
                &mut objects,
                &caller,
                restore(&encoder.into_bytes()),
                &[],
                &key
            ),
            Err(IntentError::InvalidFileReadCheckpoint)
        ));
        objects.inner.namespace = Some(LocalStoreId::from_bytes([99; 32]));
        assert!(matches!(
            session.resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key),
            Err(IntentError::InvalidStore)
        ));
        objects.inner.namespace = None;
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            2
        );
        objects.inner.fault.set(Some(Fault::RecoveryBarrier));
        assert!(matches!(
            session.resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        ));
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            2
        );
        if mode == 0 {
            let stream = session
                .resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key)
                .unwrap();
            assert!(matches!(
                session.suspend_file_range(&objects, &caller, stream, &mut NoEntropy),
                Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
            ));
            assert_eq!(
                session
                    .retention()
                    .unwrap()
                    .evaluate(&selected(&body))
                    .unwrap()
                    .objects()
                    .len(),
                2
            );
        }
        let stream = session
            .resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key)
            .unwrap();
        set_member(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            None,
            vec![fact.id()],
            2,
        );
        let recoveries = objects.recoveries;
        assert!(matches!(
            session.resume_file_range(&mut objects, &caller, restore(&encoded), &[], &key),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
        let current = bob.caller(session.kernel().unwrap());
        assert!(matches!(
            session.resume_file_range(&mut objects, &current, restore(&encoded), &[], &key),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
        assert!(matches!(
            session.suspend_file_range(&objects, &caller, stream, &mut entropy),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            2
        );
    }
}
