use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn abrupt_exit_recovers_original_rotation_across_all_four_transactions() {
    let alice = Actor::new(10);
    let mut baseline = setup_rotation(TestRepository::default(), &[&alice]);
    let caller = alice.caller(baseline.kernel().unwrap());
    let request = intent(&baseline);
    let expected = baseline
        .prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0x70),
        )
        .unwrap();
    let control = baseline
        .issue_prepared_domain_rotation_with_stored_key(&caller, OPERATION, &mut Entropy(0x80))
        .unwrap();
    let control_id = DomainControlId::from_object_id(control.object_id());
    for stage in 0..4 {
        for committed in [false, true] {
            let scratch = Scratch::new("domain-rotation");
            let database = scratch.0.join("repository.sqlite");
            let session = setup_rotation(SqliteRepository::create(&database).unwrap(), &[&alice]);
            drop(session.into_repository());
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "domain_rotation::durable::rotation_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_ROTATION_DATABASE", &database)
                .env("NOOSALT_TEST_ROTATION_STAGE", stage.to_string())
                .env(
                    "NOOSALT_TEST_ROTATION_COMMITTED",
                    if committed { "1" } else { "0" },
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut session = ResourceSession::open(
                SqliteRepository::open(&database).unwrap(),
                STORE,
                store_key(),
                &mut Entropy(0x90),
            )
            .unwrap();
            let caller = alice.caller(session.kernel().unwrap());
            let has_preparation = stage > 0 || committed;
            assert_eq!(
                session.domain_rotation_status(&caller, OPERATION),
                if has_preparation {
                    Ok(expected)
                } else {
                    Err(IntentError::UnknownOperation)
                }
            );
            let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
            let has_control = stage > 1 || stage == 1 && committed;
            assert_eq!(authority.has_control(control_id), has_control);
            if has_control {
                assert_eq!(
                    authority.is_control_ready(control_id).unwrap(),
                    stage > 2 || stage == 2 && committed
                );
            }
            if has_preparation {
                assert_eq!(
                    session.prepare_domain_rotation_with_stored_key(
                        &caller,
                        OPERATION,
                        request.clone(),
                        &mut FailAfter(0, Entropy(0x71))
                    ),
                    Ok(expected)
                );
            } else {
                session
                    .prepare_domain_rotation_with_stored_key(
                        &caller,
                        OPERATION,
                        request.clone(),
                        &mut Entropy(0x70),
                    )
                    .unwrap();
            }
            let ready = session
                .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0xa0))
                .unwrap();
            assert_eq!(
                session.crypto_ready_binding(&ready).unwrap().policy,
                control_id
            );
            assert_eq!(
                session.issue_prepared_domain_rotation_with_stored_key(
                    &caller,
                    OPERATION,
                    &mut FailAfter(0, Entropy(0xa1))
                ),
                Ok(control.clone())
            );
            let secret = phase_secret(session.kernel().unwrap(), &alice);
            assert_no_secrets(
                &scratch.0,
                &[
                    store_key().expose_secret(),
                    secret.expose_secret(),
                    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).expose_secret(),
                    &control.request.to_canonical_bytes(),
                    &alice.genesis.to_canonical_bytes(),
                ],
            );
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn rotation_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_ROTATION_DATABASE").unwrap());
    let stage = std::env::var("NOOSALT_TEST_ROTATION_STAGE")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let committed = std::env::var("NOOSALT_TEST_ROTATION_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((stage + 1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session);
    session
        .prepare_domain_rotation_with_stored_key(&caller, OPERATION, request, &mut Entropy(0x70))
        .unwrap();
    session
        .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x80))
        .unwrap();
    panic!("expected exit at a rotation transaction, not a completed result")
}
