use resource_core::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};

use super::*;

fn prepare(session: &mut ResourceSession<impl Repository>, actor: &Actor) -> LocalWorkHandle {
    let owner = handle(session, actor);
    let mut entropy = Entropy(0x30);
    session
        .begin_file_import(&owner, IMPORT, &input(&index()), &mut entropy)
        .unwrap();
    session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut entropy)
        .unwrap();
    session
        .finish_file_import(&owner, IMPORT, &mut entropy)
        .unwrap();
    owner
}

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}

impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.remaining = self.remaining.checked_sub(1).ok_or(EntropyUnavailable)?;
        self.entropy.fill_256_bits(output)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn input_acknowledgements_are_atomic_and_recovery_preserves_unacknowledged_pending_effects() {
    let alice = Actor::new(10);
    for stage in 0..3 {
        for committed in [false, true] {
            let repository = TestRepository::default();
            let fault = Rc::new(Cell::new(None));
            let (mut session, _) = setup_repository(
                FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                &[&alice],
                0xf0,
            );
            let owner = handle(&session, &alice);
            if stage > 0 {
                session
                    .begin_file_import(&owner, IMPORT, &range_input(&index()), &mut Entropy(0x50))
                    .unwrap();
            }
            if stage > 1 {
                session
                    .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x60))
                    .unwrap();
            }
            fault.set(Some(if committed {
                Fault::AfterCommit
            } else {
                Fault::BeforeCommit
            }));
            let failed = match stage {
                0 => session.begin_file_import(
                    &owner,
                    IMPORT,
                    &range_input(&index()),
                    &mut Entropy(0x70),
                ),
                1 => session
                    .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x70))
                    .map(|append| append.status),
                _ => session.finish_file_import(&owner, IMPORT, &mut Entropy(0x70)),
            };
            assert!(matches!(failed, Err(IntentError::Repository(_))));
            assert!(matches!(
                session.file_import_status(&owner, IMPORT),
                Err(IntentError::RecoveryRequired)
            ));
            let reopened =
                ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
            let fresh = handle(&reopened, &alice);
            if stage == 0 && !committed {
                assert_eq!(reopened.file_import_ids(&fresh).unwrap().count(), 0);
            } else {
                let status = reopened.file_import_status(&fresh, IMPORT).unwrap();
                assert_eq!(
                    status.received,
                    if stage == 2 || (stage == 1 && committed) {
                        BYTES.len() as u64
                    } else {
                        0
                    }
                );
                assert_eq!(
                    status.phase == FileImportPhase::Closing,
                    stage == 2 && committed
                );
            }
            fault.set(Some(Fault::RecoveryBarrier));
            assert!(matches!(
                session.recover(&mut Entropy(0xa0)),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            ));
            session.recover(&mut Entropy(0xb0)).unwrap();
            assert!(matches!(
                session.file_import_status(&owner, IMPORT),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            let owner = handle(&session, &alice);
            let retried = session
                .begin_file_import(&owner, IMPORT, &range_input(&index()), &mut NoEntropy)
                .unwrap();
            assert_eq!(
                retried.received,
                if stage == 0 { 0 } else { BYTES.len() as u64 }
            );
            session
                .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0xc0))
                .unwrap();
            session
                .finish_file_import(&owner, IMPORT, &mut Entropy(0xd0))
                .unwrap();
            let mut objects = TestObjects::default();
            drain(&mut session, &mut objects, &owner, &mut Entropy(0xe0));
            assert_body(&session, &mut objects, &owner, BYTES);
        }
    }
    for remaining in [0, 1] {
        let (mut session, _) = setup(&[&alice]);
        let owner = handle(&session, &alice);
        session
            .begin_file_import(&owner, IMPORT, &range_input(&index()), &mut Entropy(0x50))
            .unwrap();
        let failed = session.append_file_import(
            &owner,
            IMPORT,
            0,
            BYTES,
            &mut FailAfter {
                remaining,
                entropy: Entropy(0x60),
            },
        );
        assert!(matches!(
            failed,
            Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
        ));
        if remaining == 0 {
            assert_eq!(
                session.file_import_status(&owner, IMPORT).unwrap().received,
                0
            );
        } else {
            assert!(matches!(
                session.file_import_status(&owner, IMPORT),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut Entropy(0x90)).unwrap();
            let owner = handle(&session, &alice);
            assert_eq!(
                session
                    .append_file_import(&owner, IMPORT, 0, BYTES, &mut NoEntropy)
                    .unwrap()
                    .accepted,
                BYTES.len()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_piece_transaction_seam_resumes_the_same_ciphertext_before_advancing_the_cursor() {
    let alice = Actor::new(10);
    for manifest in [false, true] {
        for seam in 1..=4 {
            for committed in [false, true] {
                let repository = TestRepository::default();
                let fault = Rc::new(Cell::new(None));
                let (mut session, _) = setup_repository(
                    FaultAtRepository {
                        inner: repository.clone(),
                        remaining: fault.clone(),
                    },
                    &[&alice],
                    0xf0,
                );
                let mut objects = TestObjects::default();
                let owner = prepare(&mut session, &alice);
                let ordinal = u64::from(manifest);
                let expected = if manifest {
                    session
                        .advance_file_import(&mut objects, &owner, IMPORT, &mut Entropy(0x40))
                        .unwrap()
                        .unwrap();
                    let chunk = session
                        .read_chunk_work(
                            &mut objects,
                            &owner,
                            ObjectWorkId::for_file_import(IMPORT, 0),
                            &index(),
                        )
                        .unwrap();
                    seal_manifest(
                        DOMAIN,
                        &ManifestNode::Leaf(vec![chunk.descriptor]),
                        ManifestPosition::Root,
                        &mut Entropy(0x60),
                    )
                    .unwrap()
                    .object
                } else {
                    seal_chunk(&index(), BYTES, &mut Entropy(0x60))
                        .unwrap()
                        .object
                };
                fault.set(Some((seam, committed)));
                assert!(matches!(
                    session.advance_file_import(&mut objects, &owner, IMPORT, &mut Entropy(0x60)),
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
                assert!(matches!(
                    session.file_import_status(&owner, IMPORT),
                    Err(IntentError::RecoveryRequired)
                ));
                let reopened =
                    ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90))
                        .unwrap();
                let fresh = handle(&reopened, &alice);
                let durable = reopened.file_import_status(&fresh, IMPORT).unwrap();
                assert_eq!(durable.pieces, ordinal + u64::from(seam == 4 && committed));
                assert_eq!(durable.received, BYTES.len() as u64);
                let work = ObjectWorkId::for_file_import(IMPORT, ordinal);
                if seam == 1 && !committed {
                    assert_eq!(
                        reopened.object_work_status(&fresh, work),
                        Err(IntentError::UnknownObjectWork)
                    );
                } else {
                    assert_eq!(
                        reopened.object_work_status(&fresh, work).unwrap().object,
                        expected.id()
                    );
                }
                session.recover(&mut Entropy(0xa0)).unwrap();
                assert!(matches!(
                    session.file_import_status(&owner, IMPORT),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                ));
                let owner = handle(&session, &alice);
                drain(&mut session, &mut objects, &owner, &mut Entropy(0xb0));
                assert_eq!(objects.read(expected.id()), Ok(Some(expected)));
                assert_eq!(session.object_work_ids(&owner).unwrap().count(), 2);
                assert_body(&session, &mut objects, &owner, BYTES);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn publication_and_late_entropy_failures_preserve_the_fixed_ordinal_and_pending_input() {
    let alice = Actor::new(10);
    for fault in [
        Fault::BeforeCommit,
        Fault::AfterCommit,
        Fault::RecoveryBarrier,
    ] {
        let (mut session, _) = setup(&[&alice]);
        let owner = prepare(&mut session, &alice);
        let mut objects = TestObjects::default();
        objects.fault.set(Some(fault));
        assert!(matches!(
            session.advance_file_import(&mut objects, &owner, IMPORT, &mut Entropy(0x60)),
            Err(IntentError::Repository(_))
        ));
        let before = session.file_import_status(&owner, IMPORT).unwrap();
        assert_eq!(before.pieces, 0);
        assert_eq!(before.incorporated, 0);
        let original = session
            .object_work_status(&owner, ObjectWorkId::for_file_import(IMPORT, 0))
            .unwrap();
        assert!(session.retention().unwrap().is_protected(original.object));
        let mut session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let owner = handle(&session, &alice);
        drain(&mut session, &mut objects, &owner, &mut Entropy(0xa0));
        assert_eq!(
            session
                .object_work_status(&owner, original.id)
                .unwrap()
                .object,
            original.object
        );
        assert_body(&session, &mut objects, &owner, BYTES);
    }
    for remaining in [10, 11] {
        let (mut session, _) = setup(&[&alice]);
        let owner = prepare(&mut session, &alice);
        let mut objects = TestObjects::default();
        let expected = seal_chunk(&index(), BYTES, &mut Entropy(0x60))
            .unwrap()
            .object;
        assert!(matches!(
            session.advance_file_import(
                &mut objects,
                &owner,
                IMPORT,
                &mut FailAfter {
                    remaining,
                    entropy: Entropy(0x60)
                }
            ),
            Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
        ));
        if remaining == 10 {
            assert_eq!(
                session.file_import_status(&owner, IMPORT).unwrap().pieces,
                0
            );
        } else {
            assert!(matches!(
                session.file_import_status(&owner, IMPORT),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut Entropy(0x90)).unwrap();
        }
        let owner = handle(&session, &alice);
        drain(&mut session, &mut objects, &owner, &mut Entropy(0xa0));
        assert_eq!(objects.read(expected.id()), Ok(Some(expected)));
        assert_body(&session, &mut objects, &owner, BYTES);
    }
}
