use super::*;
use std::path::Path;
use std::process::Command;

use local_repository::SqliteRepository;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

fn assert_writer_owned(path: &Path) {
    assert!(matches!(
        SqliteRepository::open(path),
        Err(RepositoryError::Busy)
    ));
}

#[test]
fn abrupt_setup_and_identity_commits_preserve_only_the_original_encrypted_progress_and_writer() {
    let card = RecoveryCard::generate(
        setup_request().operation,
        IDENTITY_PROFILE,
        &mut Entropy(10),
    )
    .unwrap();
    let words = card.phrase().expose_words();
    let receipt = RecoveryMaterial::from_persisted_card(TARGET, card).receipt();
    let alice = Actor::new(10);
    let identity = UserSetupIdentity {
        subject: alice.subject,
        genesis: alice.genesis.id(),
    };
    drop(alice);
    for commit in 1..=3 {
        for after in [false, true] {
            let scratch = Scratch::new("user-setup");
            let database = scratch.0.join("repository.sqlite");
            drop(
                ResourceSession::create(
                    SqliteRepository::create(&database).unwrap(),
                    STORE,
                    store_key(),
                    &mut Entropy(0xf0),
                )
                .unwrap(),
            );
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "user_setup::durable::user_setup_exit_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_USER_SETUP_DATABASE", &database)
                .env("NOOSALT_TEST_USER_SETUP_COMMIT", commit.to_string())
                .env(
                    "NOOSALT_TEST_USER_SETUP_AFTER",
                    if after { "1" } else { "0" },
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let mut host = ResourceHost::new(SqliteRepository::open(&database).unwrap(), STORE);
            let attempt = host.begin_user_setup_unlock().unwrap();
            let result = host.complete_protected_user_setup_unlock(
                attempt,
                ProtectedStoreKey::system_software(STORE, store_key()),
                &mut Entropy(0xa0),
            );
            if commit == 1 && !after {
                assert_eq!(
                    result,
                    Err(HostError::Session(IntentError::InvalidUserSetup))
                );
                assert_eq!(host.lock_state(), HostLockState::Locked);
            } else {
                let status = result.unwrap();
                assert_eq!(status.request, setup_request());
                assert_eq!(
                    status.material,
                    (commit > 2 || (commit == 2 && after)).then_some(receipt)
                );
                assert_eq!(status.identity, (commit == 3 && after).then_some(identity));
                if status.identity.is_some() {
                    host.with_local_device(|session, caller, _| {
                        assert_eq!(session.kernel()?.caller_subject(caller)?, identity.subject);
                        Ok(())
                    })
                    .unwrap();
                } else {
                    let request = host
                        .session_mut()
                        .unwrap()
                        .begin_recovery_material_request()
                        .unwrap();
                    assert_eq!(
                        request.action(),
                        if status.material.is_some() {
                            RecoveryMaterialAction::Read
                        } else {
                            RecoveryMaterialAction::Provision
                        }
                    );
                }
            }
            assert_writer_owned(&database);
            assert_no_secrets(&scratch.0, &[words.as_str().as_bytes(), &[0x42; 32]]);
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without session or SQLite destructors"]
fn user_setup_exit_worker() {
    let database = std::env::var_os("NOOSALT_TEST_USER_SETUP_DATABASE").unwrap();
    let commit = std::env::var("NOOSALT_TEST_USER_SETUP_COMMIT")
        .unwrap()
        .parse()
        .unwrap();
    let after = std::env::var("NOOSALT_TEST_USER_SETUP_AFTER").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((commit, after)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf0)).unwrap();
    session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    let mut cards = CardHost::default();
    let request = session.begin_recovery_material_request().unwrap();
    let result = request.resolve(&mut cards, USER, &mut Entropy(10));
    let material = session
        .complete_recovery_material_request(request, result, &mut Entropy(0x91))
        .unwrap();
    initialize(&mut session, &Actor::new(10), &material, &mut Entropy(0xa0)).unwrap();
    panic!("missing exit seam");
}
