use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn sqlite_exit_keeps_history_receipt_and_original_material_atomic_and_encrypted() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    for committed in [false, true] {
        let scratch = Scratch::new("history-key-receipt");
        let database = scratch.0.join("repository.sqlite");
        let session = recipient(
            SqliteRepository::create(&database).unwrap(),
            &alice,
            &bob,
            &fixture,
        );
        drop(session.into_repository());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "history_keys::durable::history_receipt_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_HISTORY_DATABASE", &database)
            .env(
                "NOOSALT_TEST_HISTORY_COMMITTED",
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
        let caller = bob.caller(session.kernel().unwrap());
        let handle = session
            .kernel()
            .unwrap()
            .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
            .unwrap();
        let loaded = session.load_historical_phase_secret(&caller, &handle);
        if committed {
            assert!(loaded.unwrap().same_secret(&fixture.secret));
        } else {
            assert!(matches!(loaded, Err(IntentError::UnknownPhaseSecret)));
        }
        session
            .cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut Entropy(0x82),
            )
            .unwrap();
        session
            .retain_history_candidate(&fixture.candidate, &mut Entropy(0x85))
            .unwrap();
        drop(session.into_repository());
        let session = ResourceSession::open(
            SqliteRepository::open(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x91),
        )
        .unwrap();
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
        assert_no_secrets(
            &scratch.0,
            &[
                fixture.secret.expose_secret(),
                store_key().expose_secret(),
                &fixture.source.to_canonical_bytes(),
                &fixture.grant_record.to_canonical_bytes(),
            ],
        );
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn history_receipt_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_HISTORY_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_HISTORY_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let caller = bob.caller(session.kernel().unwrap());
    session
        .cache_historical_phase_secret(
            &caller,
            DOMAIN,
            fixture.grant,
            &bob.receiving,
            &mut Entropy(0x82),
        )
        .unwrap();
    panic!("expected exit at the original historical material transaction")
}
