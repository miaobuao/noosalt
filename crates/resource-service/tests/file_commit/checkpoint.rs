use resource_crypto::{EntropySource, EntropyUnavailable};
use resource_service::{FileCommitCheckpoint, FileReadCheckpoint};
use resource_types::codec::WireValue;
use resource_types::{AccessDomainId, RetentionRootId};

use super::*;

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

fn restore(bytes: &[u8]) -> FileCommitCheckpoint {
    let state = FileCommitCheckpoint::from_canonical_bytes(bytes).unwrap();
    assert_eq!(state.to_canonical_bytes(), bytes);
    state
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authentic_progress_cannot_replace_the_private_root_hidden_in_its_original_ciphertext() {
    use resource_core::objects::ManifestDescriptor;
    use resource_crypto::{ObjectKey, open_local_record, seal_local_record};
    use resource_types::codec::{Decoder, Encoder, SchemaVersion};
    use resource_types::local::{
        EncryptedLocalRecordV1, LocalRecordBinding, LocalRecordPurpose, RecordRevision,
    };
    use zeroize::Zeroizing;

    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let descriptor = content.root();
    let expected = Zeroizing::new(descriptor.to_canonical_bytes());
    let replacements = [true, false].map(|change_key| {
        ManifestDescriptor::new(
            descriptor.binding(),
            ObjectKey::from_bytes(if change_key {
                [0xff; 32]
            } else {
                *descriptor.key().expose_secret()
            }),
            descriptor.height(),
            descriptor.content_length() + u64::from(!change_key),
        )
        .unwrap()
    });
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    let checkpoint = service
        .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
        .unwrap();
    let encoded = checkpoint.to_canonical_bytes();
    let mut decoder = Decoder::new(&encoded);
    decoder.array(2).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    let protected = EncryptedLocalRecordV1::decode(&mut decoder).unwrap();
    decoder.finish().unwrap();
    let purpose = LocalRecordPurpose::FileCommitCheckpoint;
    let binding = LocalRecordBinding {
        store: STORE,
        record: store_key().record_id(STORE, purpose, b"file-commit-checkpoint-v1"),
        purpose,
        revision: RecordRevision::FIRST,
    };
    let opened = open_local_record(&store_key(), binding, &protected).unwrap();
    let offsets: Vec<_> = opened
        .as_bytes()
        .windows(expected.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == expected.as_slice()).then_some(offset))
        .collect();
    assert_eq!(offsets.len(), 1);
    let reads = objects.reads.get();
    let recoveries = objects.recoveries;
    for descriptor in replacements {
        let mut changed = Zeroizing::new(opened.as_bytes().to_vec());
        changed.splice(
            offsets[0]..offsets[0] + expected.len(),
            Zeroizing::new(descriptor.to_canonical_bytes())
                .iter()
                .copied(),
        );
        let protected = seal_local_record(&store_key(), binding, &changed, &mut entropy).unwrap();
        let mut encoder = Encoder::default();
        encoder.array(2);
        SchemaVersion.encode(&mut encoder);
        protected.encode(&mut encoder);
        let checkpoint = FileCommitCheckpoint::from_canonical_bytes(&encoder.into_bytes()).unwrap();
        assert!(matches!(
            service.resume_file_commit(&mut session, &mut objects, &caller, checkpoint, &key),
            Err(IntentError::InvalidFileCommitCheckpoint)
        ));
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn suspended_body_checks_survive_restart_without_rechecking_objects_or_losing_durable_protection() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let root = content.root_id();
    let all = CanonicalSet::new(objects.inner.bytes.borrow().keys().copied().collect());
    let (mut service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let fact = prepared.fact().id();
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    let protection =
        RetentionRootId::for_file_commit(alice.subject.user, alice.subject.device, OPERATION);
    assert!(
        session
            .retention()
            .unwrap()
            .protection_root(protection)
            .is_none()
    );
    let mut caller = caller;
    let mut count = 0;
    let completed = loop {
        let reads = objects.reads.get();
        let checkpoint = service
            .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
            .unwrap();
        assert!(session.retention().unwrap().is_protected(root));
        assert_eq!(
            session
                .retention()
                .unwrap()
                .protection_root(protection)
                .unwrap()
                .objects
                .as_slice(),
            [root]
        );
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
        let encoded = checkpoint.to_canonical_bytes();
        let records = repository.records.borrow().clone();
        drop(session.into_repository());
        session =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut entropy).unwrap();
        service.clear_plans();
        assert!(matches!(
            service.resume_file_commit(
                &mut session,
                &mut objects,
                &caller,
                restore(&encoded),
                &key,
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        caller = alice.caller(session.kernel().unwrap());
        validation = service
            .resume_file_commit(&mut session, &mut objects, &caller, restore(&encoded), &key)
            .unwrap();
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(*repository.records.borrow(), records);
        if service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap()
            .is_none()
        {
            break encoded;
        }
        count += 1;
        assert_eq!(objects.reads.get(), reads + 1);
    };
    assert_eq!(count, 2);
    assert_eq!(objects.reads.get(), 2);
    let status = service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(status.metadata, Some(fact));
    assert_eq!(status.stage, FileOperationStage::MetadataCommitted);
    let before = repository.records.borrow().clone();
    let validation = service
        .resume_file_commit(
            &mut session,
            &mut objects,
            &caller,
            restore(&completed),
            &key,
        )
        .unwrap();
    assert_eq!(
        service.commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut entropy
        ),
        Ok(status)
    );
    assert_eq!(*repository.records.borrow(), before);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_checkpoint_authentication_subject_index_namespace_and_current_edit_permission_precede_io() {
    use resource_core::authority::Role;
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    while service
        .advance_file_commit(&session, &objects, &caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    let checkpoint = service
        .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
        .unwrap();
    let encoded = checkpoint.to_canonical_bytes();
    let reads = objects.reads.get();
    let recoveries = objects.recoveries;
    let other = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        service.resume_file_commit(&mut session, &mut objects, &other, restore(&encoded), &key,),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));
    for foreign in [false, true] {
        let wrong = DomainIndexKey::from_bytes(
            if foreign {
                AccessDomainId::from_bytes([0xff; 32])
            } else {
                DOMAIN
            },
            [0xff; 32],
        );
        assert!(matches!(
            service.resume_file_commit(
                &mut session,
                &mut objects,
                &caller,
                restore(&encoded),
                &wrong,),
            Err(IntentError::Rule(RuleError::Crypto(error))) if error == if foreign { CryptoError::DomainMismatch } else { CryptoError::IndexCommitmentMismatch }
        ));
    }
    for offset in [6, encoded.len() - 1] {
        let mut changed = encoded.clone();
        changed[offset] ^= 1;
        assert!(matches!(
            service.resume_file_commit(
                &mut session,
                &mut objects,
                &caller,
                restore(&changed),
                &key,
            ),
            Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
        ));
    }
    let read = FileReadCheckpoint::from_canonical_bytes(&encoded).unwrap();
    assert!(matches!(
        session.resume_file_range(&mut objects, &caller, read, &[], &key),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
    assert!(matches!(
        service.resume_file_commit(&mut session, &mut objects, &caller, restore(&encoded), &key,),
        Err(IntentError::InvalidStore)
    ));
    objects.inner.namespace = None;
    assert_eq!(objects.reads.get(), reads);
    assert_eq!(objects.recoveries, recoveries);
    let mut foreign = ResourceSession::create(
        TestRepository::default(),
        LocalStoreId::from_bytes([0xfe; 32]),
        store_key(),
        &mut entropy,
    )
    .unwrap();
    bootstrap_ready(&mut foreign, &[&alice], &mut entropy);
    let fresh = alice.caller(foreign.kernel().unwrap());
    assert!(matches!(
        service.resume_file_commit(&mut foreign, &mut objects, &fresh, restore(&encoded), &key,),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    // Complete progress is not allowed to sign/commit across later control.
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    assert!(
        service
            .resume_file_commit(&mut session, &mut objects, &caller, restore(&encoded), &key,)
            .is_err()
    );
    assert_eq!(objects.reads.get(), reads);
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn completed_commit_snapshots_do_not_restore_a_locked_retired_or_pre_recovery_caller() {
    use resource_core::ControlTransition;
    use resource_core::identity::{DeviceChanges, DeviceRegistration};
    use resource_types::EndpointId;
    use resource_types::control::ControlScope;
    let alice = Actor::new(10);
    for mode in 0..3 {
        let (mut session, _) = setup_ready(&[&alice]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        while service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap()
            .is_some()
        {}
        let checkpoint = service
            .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
            .unwrap();
        let encoded = checkpoint.to_canonical_bytes();
        match mode {
            0 => session.lock().unwrap(),
            1 => session.recover(&mut entropy).unwrap(),
            _ => {
                let next = DeviceSigningKey::generate(&mut entropy).unwrap();
                let subject = Subject {
                    user: alice.subject.user,
                    device: next.device_id(),
                };
                let manager =
                    ManagementSigningKey::generate(ControlScope::User(subject.user), &mut entropy)
                        .unwrap();
                let retirement = user_record(
                    &alice,
                    alice.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                subject.user,
                                EndpointId::from_bytes([0x94; 32]),
                                [0x95; 32],
                                &next,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![alice.subject.device]),
                        next_manager: Some(Appointment::new(1, subject, &manager).unwrap()),
                    },
                    3,
                );
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retirement)),
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
        let reads = objects.reads.get();
        let recoveries = objects.recoveries;
        assert!(matches!(
            service.resume_file_commit(
                &mut session,
                &mut objects,
                &caller,
                restore(&encoded),
                &key,
            ),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
            ))
        ));
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(objects.recoveries, recoveries);
        if mode == 1 {
            let fresh = alice.caller(session.kernel().unwrap());
            let validation = service
                .resume_file_commit(&mut session, &mut objects, &fresh, restore(&encoded), &key)
                .unwrap();
            service
                .cancel_file_commit(&mut session, validation)
                .unwrap();
            assert_eq!(objects.reads.get(), reads);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_reopens_a_host_saved_commit_snapshot_and_its_protected_body_without_reloading_the_parent()
{
    use resource_repository::{FileObjectRepository, SqliteRepository};
    use std::io::Write;
    use support::durable::{Scratch, assert_no_secrets};
    let scratch = Scratch::new("commit-checkpoint");
    let database = scratch.0.join("repository.sqlite");
    let object_root = scratch.0.join("objects");
    let snapshot = scratch.0.join("snapshot");
    let alice = Actor::new(10);
    let (mut session, _) = setup_repository_ready(
        SqliteRepository::create(&database).unwrap(),
        &[&alice],
        0xf0,
    );
    let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let root = content.clone();
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(root.root_id()))
    );
    let checkpoint = service
        .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
        .unwrap();
    let mut file = std::fs::File::create_new(&snapshot).unwrap();
    file.write_all(&checkpoint.to_canonical_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    drop(session.into_repository());
    drop(objects);
    assert_no_secrets(
        &scratch.0,
        &[
            BYTES,
            root.root().key().expose_secret(),
            key.expose_secret(),
            store_key().expose_secret(),
        ],
    );
    let mut session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let mut objects = FileObjectRepository::open(&object_root).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let checkpoint = restore(&std::fs::read(&snapshot).unwrap());
    let mut validation = service
        .resume_file_commit(&mut session, &mut objects, &caller, checkpoint, &key)
        .unwrap();
    let child = objects
        .read(root.root_id())
        .unwrap()
        .unwrap()
        .header
        .storage_children
        .as_slice()[0];
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(child))
    );
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(None)
    );
    let result = service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(result.stage, FileOperationStage::MetadataCommitted);
    assert_no_secrets(
        &scratch.0,
        &[
            BYTES,
            root.root().key().expose_secret(),
            key.expose_secret(),
            store_key().expose_secret(),
        ],
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_protection_or_failed_snapshot_sealing_never_releases_work_or_returns_a_commit_receipt()
{
    let alice = Actor::new(10);
    for mode in 0..4 {
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = setup_repository_ready(
            FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let root = content.root_id();
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        let validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        let failed = match mode {
            0 | 1 => {
                fault.set(Some(if mode == 0 {
                    Fault::BeforeCommit
                } else {
                    Fault::AfterCommit
                }));
                service.suspend_file_commit(
                    &mut session,
                    &objects,
                    &caller,
                    validation,
                    &mut entropy,
                )
            }
            2 => service.suspend_file_commit(
                &mut session,
                &objects,
                &caller,
                validation,
                &mut NoEntropy,
            ),
            _ => {
                // First suspend installs protection; the second fails only
                // sealing its snapshot, so cleanup must release the lease.
                let checkpoint = service
                    .suspend_file_commit(&mut session, &objects, &caller, validation, &mut entropy)
                    .unwrap();
                let validation = service
                    .resume_file_commit(&mut session, &mut objects, &caller, checkpoint, &key)
                    .unwrap();
                service.suspend_file_commit(
                    &mut session,
                    &objects,
                    &caller,
                    validation,
                    &mut NoEntropy,
                )
            }
        };
        assert!(failed.is_err());
        if mode < 3 {
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut entropy).unwrap();
        }
        let caller = alice.caller(session.kernel().unwrap());
        assert!(session.retention().unwrap().is_protected(root));
        assert_eq!(
            service.observe(&session, &caller, OPERATION).unwrap().stage,
            FileOperationStage::Planned
        );
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        let prepared = service
            .prepare_admission(
                &mut session,
                &caller,
                OPERATION,
                &alice.device,
                &mut Entropy(0x91),
            )
            .unwrap();
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        while service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap()
            .is_some()
        {}
        assert_eq!(
            service
                .commit_validated_file(
                    &mut session,
                    &mut objects,
                    &caller,
                    validation,
                    &mut entropy
                )
                .unwrap()
                .stage,
            FileOperationStage::MetadataCommitted
        );
    }
}
