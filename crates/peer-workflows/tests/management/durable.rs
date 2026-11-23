use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

fn next_manager(alice: &Actor) -> ManagementSigningKey {
    ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut Entropy(0x80))
        .unwrap()
}

fn handoff(
    session: &ResourceSession<impl Repository>,
    alice: &Actor,
) -> SignedRequest<DeviceChanges> {
    user_request(
        session,
        alice,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: Some(Appointment::new(1, alice.subject, &next_manager(alice)).unwrap()),
        },
        1,
    )
}

#[test]
fn abrupt_exit_keeps_handoff_stop_state_and_exact_retry_result_atomic_and_encrypted() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let scratch = Scratch::new("management-issuance");
        let database = scratch.0.join("repository.sqlite");
        let (session, _) = setup_repository(
            SqliteRepository::create(&database).unwrap(),
            &[&alice],
            0xf0,
        );
        let request = handoff(&session, &alice);
        let expected = ControlRecord::sign(
            request.clone(),
            alice.reference(session.kernel().unwrap()),
            &alice.manager,
        )
        .unwrap();
        drop(session.into_repository());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "management::durable::management_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_MANAGEMENT_DATABASE", &database)
            .env(
                "NOOSALT_TEST_MANAGEMENT_COMMITTED",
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
            session
                .kernel()
                .unwrap()
                .identity(alice.subject.user)
                .unwrap()
                .manager()
                .unwrap()
                .term,
            u64::from(committed)
        );
        let caller = alice.caller(session.kernel().unwrap());
        let signer = CountSigner::new(&alice.manager);
        signer.enabled.set(!committed);
        assert_eq!(
            session.issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x60)),
            Ok(expected.clone())
        );
        assert_eq!(signer.calls.get(), usize::from(!committed));
        let next = user_request(&session, &alice, enrollment(&alice, 91), 2);
        assert_eq!(
            session.issue_user_control(&caller, next.clone(), &signer, &mut Entropy(0x61)),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        );
        session
            .issue_user_control(&caller, next, &next_manager(&alice), &mut Entropy(0x62))
            .unwrap();
        assert_no_secrets(
            &scratch.0,
            &[
                store_key().expose_secret(),
                &request.to_canonical_bytes(),
                &expected.to_canonical_bytes(),
                &alice.genesis.to_canonical_bytes(),
            ],
        );
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn management_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_MANAGEMENT_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_MANAGEMENT_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let caller = alice.caller(session.kernel().unwrap());
    let request = handoff(&session, &alice);
    session
        .issue_user_control(&caller, request, &alice.manager, &mut Entropy(0x60))
        .unwrap();
    panic!("expected process exit before returning the signed record")
}
