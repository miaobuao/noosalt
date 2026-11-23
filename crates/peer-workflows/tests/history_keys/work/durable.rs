use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn abrupt_exit_recovers_original_history_grant_at_each_preparation_issuance_and_completion_transaction()
 {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let mut baseline = setup_work(TestRepository::default(), &alice, &bob, &fixture);
    let caller = alice.caller(baseline.kernel().unwrap());
    let request = intent(&baseline, &alice, &bob, &fixture);
    let expected = baseline
        .prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0xa0),
        )
        .unwrap();
    let record = baseline
        .issue_prepared_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa2))
        .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    for stage in 0..3 {
        for committed in [false, true] {
            let scratch = Scratch::new("history-grant-work");
            let database = scratch.0.join("repository.sqlite");
            let session = setup_work(
                SqliteRepository::create(&database).unwrap(),
                &alice,
                &bob,
                &fixture,
            );
            drop(session.into_repository());
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "history_keys::work::durable::history_grant_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_GRANT_WORK_DATABASE", &database)
                .env("NOOSALT_TEST_GRANT_WORK_STAGE", stage.to_string())
                .env(
                    "NOOSALT_TEST_GRANT_WORK_COMMITTED",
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
                &mut Entropy(0xb0),
            )
            .unwrap();
            let caller = alice.caller(session.kernel().unwrap());
            assert_eq!(
                session.history_key_grant_status(&caller, OPERATION),
                if stage > 0 || committed {
                    Ok(expected)
                } else {
                    Err(IntentError::UnknownOperation)
                }
            );
            let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
            let has_control = stage > 1 || stage == 1 && committed;
            assert_eq!(authority.has_control(control), has_control);
            if has_control {
                assert_eq!(
                    authority.is_control_ready(control).unwrap(),
                    stage == 2 && committed
                );
            }
            if stage > 0 || committed {
                assert_eq!(
                    session.prepare_history_key_grant_with_stored_keys(
                        &caller,
                        OPERATION,
                        request.clone(),
                        &mut FailAfter(0, Entropy(0xa1))
                    ),
                    Ok(expected)
                );
            } else {
                session
                    .prepare_history_key_grant_with_stored_keys(
                        &caller,
                        OPERATION,
                        request.clone(),
                        &mut Entropy(0xa0),
                    )
                    .unwrap();
            }
            let publication = session
                .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xc0))
                .unwrap();
            assert_eq!(
                session.issue_prepared_history_key_grant_with_stored_key(
                    &caller,
                    OPERATION,
                    &mut FailAfter(0, Entropy(0xc1))
                ),
                Ok(record.clone())
            );
            let DomainChange::GrantHistory { grant } = &record.request.body.action.change else {
                unreachable!()
            };
            assert_eq!(
                session
                    .kernel()
                    .unwrap()
                    .history_key_envelope(&publication, bob.subject)
                    .unwrap(),
                &grant.envelopes[0]
            );
            assert_no_secrets(
                &scratch.0,
                &[
                    fixture.secret.expose_secret(),
                    store_key().expose_secret(),
                    &request.to_canonical_bytes(),
                    &record.request.to_canonical_bytes(),
                ],
            );
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn history_grant_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_GRANT_WORK_DATABASE").unwrap());
    let stage = std::env::var("NOOSALT_TEST_GRANT_WORK_STAGE")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let committed = std::env::var("NOOSALT_TEST_GRANT_WORK_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((stage + 1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xb0)).unwrap();
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session, &alice, &bob, &fixture);
    session
        .prepare_history_key_grant_with_stored_keys(&caller, OPERATION, request, &mut Entropy(0xa0))
        .unwrap();
    session
        .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa2))
        .unwrap();
    panic!("expected abrupt exit at an original grant transaction")
}
