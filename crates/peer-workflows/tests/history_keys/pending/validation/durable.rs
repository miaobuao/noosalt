use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

test_cases! {
    sqlite_pending_metadata_replays_only_a_committed_original_without_destructors {
        before: (false),
        after: (true),
    }
}

fn sqlite_pending_metadata_replays_only_a_committed_original_without_destructors(committed: bool) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let scratch = Scratch::new("pending-historical-metadata");
    let database = scratch.0.join("repository.sqlite");
    let (mut session, _) = uncompleted(
        SqliteRepository::create(&database).unwrap(),
        &alice,
        &bob,
        &fixture,
    );
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    drop(session.into_repository());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "history_keys::pending::validation::durable::validation_receipt_crash_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("NOOSALT_TEST_VALIDATION_DATABASE", &database)
        .env("NOOSALT_TEST_VALIDATION_COMPLETION", "0")
        .env("NOOSALT_TEST_VALIDATION_RETAIN", "1")
        .env(
            "NOOSALT_TEST_VALIDATION_COMMITTED",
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
    assert_eq!(
        session.kernel().unwrap().retained_fact_count(),
        u64::from(committed)
    );
    assert_closed(&mut session, &bob, &fixture);
    session
        .retain_history_candidate(&fixture.candidate, &mut Entropy(0x83))
        .unwrap();
    let mut session = reopen(session);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    assert_closed(&mut session, &bob, &fixture);
    complete(&mut session, &fixture);
    let session = reopen(session);
    let kernel = session.kernel().unwrap();
    let reader = kernel
        .open_read(&bob.caller(kernel), DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel
            .read_fact(&reader, fixture.candidate.id())
            .unwrap()
            .original(),
        &fixture.candidate
    );
    drop(session.into_repository());
    assert_no_secrets(
        &scratch.0,
        &[fixture.secret.expose_secret(), store_key().expose_secret()],
    );
}

test_cases! {
    sqlite_material_and_disclosure_replay_only_their_own_committed_transactions {
        receipt_before: (false, false),
        receipt_after: (false, true),
        grant_completion_before: (true, false),
        grant_completion_after: (true, true),
    }
}

fn sqlite_material_and_disclosure_replay_only_their_own_committed_transactions(
    completion: bool,
    committed: bool,
) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let scratch = Scratch::new("history-validation-material");
    let database = scratch.0.join("repository.sqlite");
    let (mut session, _) = uncompleted(
        SqliteRepository::create(&database).unwrap(),
        &alice,
        &bob,
        &fixture,
    );
    if completion {
        cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
        for transition in fixture.transitions.iter().skip(1).step_by(2).take(3) {
            session
                .apply_control(transition.clone(), &mut Entropy(0x83))
                .unwrap();
        }
    }
    drop(session.into_repository());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "history_keys::pending::validation::durable::validation_receipt_crash_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("NOOSALT_TEST_VALIDATION_DATABASE", &database)
        .env(
            "NOOSALT_TEST_VALIDATION_COMPLETION",
            if completion { "1" } else { "0" },
        )
        .env(
            "NOOSALT_TEST_VALIDATION_COMMITTED",
            if committed { "1" } else { "0" },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let repository = SqliteRepository::open(&database).unwrap();
    assert_eq!(
        repository
            .read(material_key(&fixture.source))
            .unwrap()
            .is_some(),
        completion || committed
    );
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_control_ready(fixture.grant)
            .unwrap(),
        completion && committed
    );
    if completion {
        let kernel = session.kernel().unwrap();
        let caller = bob.caller(kernel);
        let proofs = resource_proofs(kernel, &fixture);
        let reader = kernel
            .open_read(&caller, DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(
            kernel.read_fact(&reader, fixture.candidate.id()).is_ok(),
            committed
        );
    } else {
        assert_closed(&mut session, &bob, &fixture);
    }
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    let mut session = reopen(session);
    if !completion {
        assert_closed(&mut session, &bob, &fixture);
    }
    complete(&mut session, &fixture);
    drop(session.into_repository());
    let session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0x91),
    )
    .unwrap();
    let kernel = session.kernel().unwrap();
    let caller = bob.caller(kernel);
    let handle = kernel
        .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
        .unwrap();
    assert!(
        session
            .load_historical_phase_secret(&caller, &handle)
            .unwrap()
            .same_secret(&fixture.secret)
    );
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fixture.candidate.id())
    );
    drop(session.into_repository());
    assert_no_secrets(
        &scratch.0,
        &[
            fixture.secret.expose_secret(),
            store_key().expose_secret(),
            &fixture.candidate.to_canonical_bytes(),
            &fixture.grant_record.to_canonical_bytes(),
        ],
    );
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn validation_receipt_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_VALIDATION_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_VALIDATION_COMMITTED").unwrap() == "1";
    let completion = std::env::var("NOOSALT_TEST_VALIDATION_COMPLETION").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    if std::env::var("NOOSALT_TEST_VALIDATION_RETAIN").is_ok() {
        session
            .retain_history_candidate(&fixture.candidate, &mut Entropy(0x83))
            .unwrap();
    } else if completion {
        session
            .apply_control(fixture.transitions[7].clone(), &mut Entropy(0x84))
            .unwrap();
    } else {
        cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    }
    panic!("expected exit at the original material or completion transaction")
}
