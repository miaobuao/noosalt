use std::cell::Cell;
use std::rc::Rc;

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_initial_and_source_read_commits_keep_the_session_closed_and_recover_exact_progress() {
    let alice = Actor::new(10);
    for initial in [false, true] {
        for committed in [false, true] {
            let repository = TestRepository::default();
            let fault = Rc::new(Cell::new(None));
            let (mut session, _) = setup_repository_ready(
                FaultRepository {
                    inner: repository,
                    fault: fault.clone(),
                },
                &[&alice],
                0xf0,
            );
            let mut objects = CountObjects::default();
            let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
            let owner = handle(&session, &alice);
            preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
            let caller = alice.caller(session.kernel().unwrap());
            let assembly = if initial {
                None
            } else {
                Some(
                    session
                        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
                        .unwrap(),
                )
            };
            fault.set(Some(if committed {
                Fault::AfterCommit
            } else {
                Fault::BeforeCommit
            }));
            let failed = if let Some(assembly) = assembly {
                session
                    .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut Entropy(0x70))
                    .map(|_| ())
            } else {
                session
                    .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x70))
                    .map(|_| ())
            };
            assert!(matches!(failed, Err(IntentError::Repository(_))));
            assert!(matches!(
                session.file_edit_ids(&owner),
                Err(IntentError::RecoveryRequired)
            ));
            fault.set(Some(Fault::RecoveryBarrier));
            assert!(session.recover(&mut Entropy(0x90)).is_err());
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut Entropy(0xa0)).unwrap();
            let owner = handle(&session, &alice);
            let status = session.file_edit_status(&owner, IMPORT).unwrap();
            assert_eq!(status.revision.get(), if initial { 1 } else { 2 });
            let caller = alice.caller(session.kernel().unwrap());
            let assembly = session
                .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
                .unwrap();
            drain(&mut session, &mut objects, &caller, &owner, &assembly);
            let result = session
                .finish_file_edit(&objects, &caller, &owner, assembly)
                .unwrap();
            assert_eq!(bytes(&objects, &result), b"abXYef");
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn each_edit_output_transaction_seam_reuses_the_original_object_and_dek_before_advancing() {
    let alice = Actor::new(10);
    for manifest in [false, true] {
        for seam in 1..=4 {
            for committed in [false, true] {
                let repository = TestRepository::default();
                let fault = Rc::new(Cell::new(None));
                let (mut session, _) = setup_repository_ready(
                    FaultAtRepository {
                        inner: repository.clone(),
                        remaining: fault.clone(),
                    },
                    &[&alice],
                    0xf0,
                );
                let mut objects = CountObjects::default();
                let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
                let owner = handle(&session, &alice);
                preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
                let caller = alice.caller(session.kernel().unwrap());
                let assembly = session
                    .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x50))
                    .unwrap();
                let start = objects.reads.get();
                // Original prefix, replacement spool and original suffix each
                // authenticate one root and one data chunk before output.
                while objects.reads.get() - start < 6 {
                    let status = session
                        .advance_file_edit(
                            &mut objects,
                            &caller,
                            &owner,
                            &assembly,
                            &mut Entropy(0x55),
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(status.pieces, 0);
                }
                let ordinal = u64::from(manifest);
                let expected = if manifest {
                    session
                        .advance_file_edit(
                            &mut objects,
                            &caller,
                            &owner,
                            &assembly,
                            &mut Entropy(0x58),
                        )
                        .unwrap()
                        .unwrap();
                    let chunk = session
                        .read_chunk_work(
                            &mut objects,
                            &owner,
                            ObjectWorkId::for_file_edit(IMPORT, 0),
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
                    seal_chunk(&index(), b"abXYef", &mut Entropy(0x60))
                        .unwrap()
                        .object
                };
                fault.set(Some((seam, committed)));
                assert!(matches!(
                    session.advance_file_edit(
                        &mut objects,
                        &caller,
                        &owner,
                        &assembly,
                        &mut Entropy(0x60)
                    ),
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
                assert!(matches!(
                    session.file_edit_status(&owner, IMPORT),
                    Err(IntentError::RecoveryRequired)
                ));
                drop(assembly);
                session = ResourceSession::open(
                    session.into_repository(),
                    STORE,
                    store_key(),
                    &mut Entropy(0x90),
                )
                .unwrap();
                let owner = handle(&session, &alice);
                let durable = session.file_edit_status(&owner, IMPORT).unwrap();
                assert_eq!(durable.pieces, ordinal + u64::from(seam == 4 && committed));
                let work = ObjectWorkId::for_file_edit(IMPORT, ordinal);
                if seam == 1 && !committed {
                    assert_eq!(
                        session.object_work_status(&owner, work),
                        Err(IntentError::UnknownObjectWork)
                    );
                } else {
                    assert_eq!(
                        session.object_work_status(&owner, work).unwrap().object,
                        expected.id()
                    );
                }
                let caller = alice.caller(session.kernel().unwrap());
                let assembly = session
                    .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
                    .unwrap();
                drain(&mut session, &mut objects, &caller, &owner, &assembly);
                let result = session
                    .finish_file_edit(&objects, &caller, &owner, assembly)
                    .unwrap();
                assert_eq!(bytes(&objects, &result), b"abXYef");
                if seam != 1 || committed {
                    assert_eq!(objects.read(expected.id()), Ok(Some(expected)));
                }
                assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
            }
        }
    }
}
