use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

test_cases! {
    sqlite_exit_preserves_pending_evidence_and_exact_membership_completion {
        observation_before: (false, false),
        observation_after: (false, true),
        completion_before: (true, false),
        completion_after: (true, true),
    }
}

fn sqlite_exit_preserves_pending_evidence_and_exact_membership_completion(
    completion: bool,
    committed: bool,
) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let scratch = Scratch::new("pending-control-chain");
    let database = scratch.0.join("repository.sqlite");
    let (mut session, _) = setup_repository(
        SqliteRepository::create(&database).unwrap(),
        &[&alice, &bob],
        0xf0,
    );
    for transition in observations(&fixture).take(if completion { 4 } else { 3 }) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
    }
    if completion {
        session
            .apply_control(fixture.transitions[1].clone(), &mut Entropy(0x81))
            .unwrap();
    }
    drop(session.into_repository());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "history_keys::pending::durable::pending_chain_crash_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("NOOSALT_TEST_PENDING_DATABASE", &database)
        .env(
            "NOOSALT_TEST_PENDING_COMPLETION",
            if completion { "1" } else { "0" },
        )
        .env(
            "NOOSALT_TEST_PENDING_COMMITTED",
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
    assert_pending(&session, &bob, completion && committed);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .has_control(fixture.grant),
        completion || committed
    );
    for transition in observations(&fixture) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x82))
            .unwrap();
    }
    for transition in fixture.transitions.iter().skip(1).step_by(2) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x83))
            .unwrap();
    }
    let caller = bob.caller(session.kernel().unwrap());
    session
        .cache_historical_phase_secret(
            &caller,
            DOMAIN,
            fixture.grant,
            &bob.receiving,
            &mut Entropy(0x84),
        )
        .unwrap();
    session
        .retain_history_candidate(&fixture.candidate, &mut Entropy(0x85))
        .unwrap();
    let session = reopen(session);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    drop(session.into_repository());
    assert_no_secrets(
        &scratch.0,
        &[
            fixture.secret.expose_secret(),
            store_key().expose_secret(),
            &fixture.grant_record.to_canonical_bytes(),
        ],
    );
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn pending_chain_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_PENDING_DATABASE").unwrap());
    let completion = std::env::var("NOOSALT_TEST_PENDING_COMPLETION").unwrap() == "1";
    let committed = std::env::var("NOOSALT_TEST_PENDING_COMMITTED").unwrap() == "1";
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
    let transition = fixture.transitions[if completion { 3 } else { 6 }].clone();
    session
        .apply_control(transition, &mut Entropy(0x81))
        .unwrap();
    panic!("expected exit at the original pending control transaction")
}
