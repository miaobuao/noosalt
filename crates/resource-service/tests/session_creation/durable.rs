use std::path::{Path, PathBuf};
use std::process::Command;

use resource_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

fn assert_writer_owned(database: &Path) {
    assert!(matches!(
        SqliteRepository::open(database),
        Err(RepositoryError::Busy)
    ));
    assert!(matches!(
        SqliteRepository::reserve_create(database),
        Err(RepositoryError::Busy)
    ));
}

#[test]
fn sqlite_creation_keeps_its_writer_and_exact_effects_through_uncertainty_and_restore_failure() {
    for committed in [false, true] {
        let scratch = Scratch::new("session-creation");
        let database = scratch.0.join("repository.sqlite");
        let reservation = SqliteRepository::reserve_create(&database).unwrap();
        assert!(!database.try_exists().unwrap());
        let probe = Rc::new(Probe::default());
        let creation = pending(reservation.create().unwrap(), &probe);
        assert_writer_owned(&database);

        probe.fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        let failure = creation.finish(&mut Entropy(0x60)).err().unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            })
        );
        assert_writer_owned(&database);

        probe.fault.set(Some(Fault::RecoveryBarrier));
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(RepositoryError::Unavailable)
        );
        assert_writer_owned(&database);

        let failure = failure
            .into_creation()
            .finish(&mut FailAfter {
                remaining: 0,
                entropy: Entropy(0x80),
            })
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Rule(RuleError::Crypto(CryptoError::EntropyUnavailable))
        );
        assert_writer_owned(&database);
        let attempts = probe.attempts.borrow().clone();
        assert_eq!(attempts.len(), if committed { 1 } else { 2 });
        assert!(attempts.iter().all(|effect| *effect == attempts[0]));

        let session = failure.into_creation().finish(&mut Entropy(0x90)).unwrap();
        session.kernel().unwrap();
        assert_writer_owned(&database);
        assert_eq!(*probe.attempts.borrow(), attempts);
        assert_no_secrets(&scratch.0, &[store_key().expose_secret()]);
        drop(session);

        let repository = SqliteRepository::open(&database).unwrap();
        for (key, _, value) in &attempts[0] {
            assert_eq!(
                repository.read(*key).unwrap().unwrap(),
                StoredRecord {
                    revision: RecordRevision::FIRST,
                    value: value.clone(),
                }
            );
        }
        let session =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xa0)).unwrap();
        session.kernel().unwrap();
    }
}

#[test]
fn abrupt_initial_commit_exit_preserves_atomic_records_and_never_implies_an_initialized_session() {
    let expected = TestRepository::default();
    drop(
        ResourceSession::create(expected.clone(), STORE, store_key(), &mut Entropy(0x60)).unwrap(),
    );
    for committed in [false, true] {
        let scratch = Scratch::new("session-creation-exit");
        let database = scratch.0.join("repository.sqlite");
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "durable::session_creation_exit_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_CREATION_DATABASE", &database)
            .env(
                "NOOSALT_TEST_CREATION_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let repository = SqliteRepository::open(&database).unwrap();
        for (key, record) in &*expected.records.borrow() {
            assert_eq!(
                repository.read(*key).unwrap(),
                committed.then(|| record.clone())
            );
        }
        let opened = ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x80));
        let session = if committed {
            opened.unwrap()
        } else {
            assert!(matches!(opened, Err(IntentError::InvalidStore)));
            // Only this fixture knows that this database belongs to an
            // unfinished first creation. Ordinary open must never reset it.
            let creation = ResourceSession::prepare_creation(
                SqliteRepository::open(&database).unwrap(),
                STORE,
                store_key(),
            );
            let failure = creation
                .finish(&mut FailAfter {
                    remaining: 0,
                    entropy: Entropy(0x60),
                })
                .err()
                .unwrap();
            assert_writer_owned(&database);
            drop(failure);
            let repository = SqliteRepository::open(&database).unwrap();
            for key in expected.records.borrow().keys() {
                assert!(repository.read(*key).unwrap().is_none());
            }
            ResourceSession::prepare_creation(repository, STORE, store_key())
                .finish(&mut Entropy(0x60))
                .unwrap()
        };
        session.kernel().unwrap();
        assert_no_secrets(&scratch.0, &[store_key().expose_secret()]);
        drop(session);
        let repository = SqliteRepository::open(&database).unwrap();
        for (key, record) in &*expected.records.borrow() {
            assert_eq!(repository.read(*key).unwrap().as_ref(), Some(record));
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn session_creation_exit_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_CREATION_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_CREATION_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::reserve_create(database)
            .unwrap()
            .create()
            .unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let _ = ResourceSession::prepare_creation(repository, STORE, store_key())
        .finish(&mut Entropy(0x60));
    panic!("expected abrupt exit at the original initial session transaction")
}
