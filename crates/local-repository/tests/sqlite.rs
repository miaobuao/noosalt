#![allow(
    clippy::exit,
    reason = "crash-consistency integration tests spawn subprocesses that exit abruptly at fault boundaries"
)]
#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use local_repository::SqliteRepository;
use protocol_types::LocalRecordId;
use protocol_types::cipher::ObjectNonce;
use protocol_types::codec::WireValue;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use replica_kernel::repository::{RecordWrite, Repository, RepositoryError, RepositoryTransaction};

#[path = "sqlite/discovery.rs"]
mod discovery;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-repository-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path.join("repository.sqlite")),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(self.0.parent().unwrap()).unwrap();
    }
}

// Repository treats these bytes as opaque ciphertext, not as AEAD evidence.
fn value(byte: u8) -> EncryptedLocalRecordV1 {
    EncryptedLocalRecordV1 {
        nonce: ObjectNonce::from_bytes([byte; 24]),
        ciphertext: vec![byte; 16],
    }
}

fn transaction(expected: Option<RecordRevision>) -> RepositoryTransaction {
    RepositoryTransaction {
        require_empty: false,
        writes: [1, 2]
            .map(|byte| RecordWrite {
                key: LocalRecordId::from_bytes([byte; 32]),
                expected,
                value: value(byte),
                prunable: false,
            })
            .into(),
    }
}

fn reservation_worker(path: &std::path::Path, mode: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "creation_reservation_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("NOOSALT_TEST_RESERVATION_DATABASE", path)
        .env("NOOSALT_TEST_RESERVATION_MODE", mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn creation_reservation_owns_one_physical_writer_before_and_after_database_initialization() {
    let scratch = Scratch::new();
    let reservation = SqliteRepository::reserve_create(&scratch.0).unwrap();
    assert!(!scratch.0.try_exists().unwrap());
    assert_eq!(
        std::fs::read_dir(scratch.0.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
    let alias = scratch.0.with_file_name("directory-alias");
    std::os::unix::fs::symlink(scratch.0.parent().unwrap(), &alias).unwrap();
    assert!(matches!(
        SqliteRepository::reserve_create(alias.join("repository.sqlite")),
        Err(RepositoryError::Busy)
    ));
    assert!(matches!(
        SqliteRepository::create(&scratch.0),
        Err(RepositoryError::Busy)
    ));
    reservation_worker(&scratch.0, "busy");
    let mut repository = reservation.create().unwrap();
    assert!(matches!(
        SqliteRepository::open(&scratch.0),
        Err(RepositoryError::Busy)
    ));
    reservation_worker(&scratch.0, "busy");
    repository.commit(&transaction(None)).unwrap();
    drop(repository);
    assert!(matches!(
        SqliteRepository::reserve_create(&scratch.0),
        Err(RepositoryError::Conflict)
    ));
    let repository = SqliteRepository::open(&scratch.0).unwrap();
    assert_eq!(
        repository
            .read(LocalRecordId::from_bytes([1; 32]))
            .unwrap()
            .unwrap()
            .value,
        value(1)
    );
}

#[test]
fn dropped_and_abruptly_exited_reservations_leave_no_database_and_release_the_writer() {
    let scratch = Scratch::new();
    let reservation = SqliteRepository::reserve_create(&scratch.0).unwrap();
    drop(reservation);
    assert!(!scratch.0.try_exists().unwrap());
    reservation_worker(&scratch.0, "exit");
    assert!(!scratch.0.try_exists().unwrap());
    let reservation = SqliteRepository::reserve_create(&scratch.0).unwrap();
    reservation_worker(&scratch.0, "busy");
    drop(reservation.create().unwrap());
    drop(SqliteRepository::open(&scratch.0).unwrap());
}

#[test]
fn creation_reservations_never_overwrite_existing_late_or_dangling_files() {
    let bytes = b"unrecognized or partially initialized installation";
    for late in [false, true] {
        let scratch = Scratch::new();
        let reservation = late.then(|| SqliteRepository::reserve_create(&scratch.0).unwrap());
        std::fs::write(&scratch.0, bytes).unwrap();
        if let Some(reservation) = reservation {
            assert!(matches!(
                reservation.create(),
                Err(RepositoryError::Conflict)
            ));
        }
        assert!(matches!(
            SqliteRepository::reserve_create(&scratch.0),
            Err(RepositoryError::Conflict)
        ));
        assert_eq!(std::fs::read(&scratch.0).unwrap(), bytes);
    }
    let scratch = Scratch::new();
    let missing = scratch.0.with_file_name("missing.sqlite");
    std::os::unix::fs::symlink(&missing, &scratch.0).unwrap();
    assert!(matches!(
        SqliteRepository::reserve_create(&scratch.0),
        Err(RepositoryError::Conflict)
    ));
    assert!(!missing.try_exists().unwrap());
    assert_eq!(std::fs::read_link(&scratch.0).unwrap(), missing);
}

#[test]
#[ignore = "subprocess helper also exits without reservation destructors"]
fn creation_reservation_worker() {
    let path = PathBuf::from(std::env::var_os("NOOSALT_TEST_RESERVATION_DATABASE").unwrap());
    match std::env::var("NOOSALT_TEST_RESERVATION_MODE")
        .unwrap()
        .as_str()
    {
        "busy" => assert!(matches!(
            SqliteRepository::reserve_create(path),
            Err(RepositoryError::Busy)
        )),
        "exit" => {
            let _reservation = SqliteRepository::reserve_create(&path).unwrap();
            assert!(!path.try_exists().unwrap());
            std::process::exit(0);
        }
        _ => panic!("invalid reservation test mode"),
    }
}

#[test]
fn sqlite_batches_are_atomic_compare_and_write_and_keep_full_width_revisions() {
    let scratch = Scratch::new();
    let mut repository = SqliteRepository::create(&scratch.0).unwrap();
    assert!(matches!(
        SqliteRepository::open(&scratch.0),
        Err(RepositoryError::Busy)
    ));
    let alias = scratch.0.with_file_name("alias.sqlite");
    std::os::unix::fs::symlink(&scratch.0, &alias).unwrap();
    assert!(matches!(
        SqliteRepository::open(&alias),
        Err(RepositoryError::Busy)
    ));
    let mut initial = transaction(None);
    initial.require_empty = true;
    repository.commit(&initial).unwrap();
    assert_eq!(repository.commit(&initial), Err(RepositoryError::Conflict));
    let mut stale = transaction(Some(RecordRevision::FIRST));
    stale.writes[1].expected = None;
    assert_eq!(repository.commit(&stale), Err(RepositoryError::Conflict));
    for byte in [1, 2] {
        assert_eq!(
            repository
                .read(LocalRecordId::from_bytes([byte; 32]))
                .unwrap()
                .unwrap()
                .revision,
            RecordRevision::FIRST
        );
    }
    let mut duplicate = transaction(Some(RecordRevision::FIRST));
    duplicate.writes[1].key = duplicate.writes[0].key;
    assert_eq!(
        repository.commit(&duplicate),
        Err(RepositoryError::InvalidTransaction)
    );
    let reader = rusqlite::Connection::open(&scratch.0).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM records", [], |row| row.get(0))
        .unwrap();
    repository
        .commit(&transaction(Some(RecordRevision::FIRST)))
        .unwrap();
    assert_eq!(repository.recover(), Err(RepositoryError::Busy));
    assert_eq!(
        repository.read(LocalRecordId::from_bytes([1; 32])),
        Err(RepositoryError::OutcomeUnknown)
    );
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    repository.recover().unwrap();
    // Revisions are BLOB u64, not SQLite's signed INTEGER or an f64 bridge.
    let connection = rusqlite::Connection::open(&scratch.0).unwrap();
    connection
        .execute(
            "UPDATE records SET revision = ?1",
            [u64::MAX.to_be_bytes().as_slice()],
        )
        .unwrap();
    drop(connection);
    assert_eq!(
        repository
            .read(LocalRecordId::from_bytes([1; 32]))
            .unwrap()
            .unwrap()
            .revision
            .get(),
        u64::MAX
    );
    assert_eq!(
        repository.commit(&transaction(RecordRevision::from_u64(u64::MAX))),
        Err(RepositoryError::CounterExhausted)
    );
    drop(repository);
    let repository = SqliteRepository::open(&scratch.0).unwrap();
    assert_eq!(
        repository
            .read(LocalRecordId::from_bytes([2; 32]))
            .unwrap()
            .unwrap()
            .revision
            .get(),
        u64::MAX
    );
}

#[test]
fn sqlite_recovery_distinguishes_uncommitted_work_from_an_acknowledged_wal_commit() {
    let scratch = Scratch::new();
    drop(SqliteRepository::create(&scratch.0).unwrap());
    for committed in [false, true] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_worker", "--ignored", "--nocapture"])
            .env("NOOSALT_TEST_DATABASE", &scratch.0)
            .env("NOOSALT_TEST_COMMITTED", if committed { "1" } else { "0" })
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let repository = SqliteRepository::open(&scratch.0).unwrap();
        for byte in [1, 2] {
            let record = repository
                .read(LocalRecordId::from_bytes([byte; 32]))
                .unwrap();
            assert_eq!(record.is_some(), committed);
            if let Some(record) = record {
                assert_eq!(record.value, value(byte));
            }
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors to leave the WAL behind"]
fn crash_worker() {
    let path = PathBuf::from(std::env::var_os("NOOSALT_TEST_DATABASE").unwrap());
    let mut repository = SqliteRepository::open(&path).unwrap();
    if std::env::var("NOOSALT_TEST_COMMITTED").unwrap() == "1" {
        repository.commit(&transaction(None)).unwrap();
    } else {
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        for write in transaction(None).writes {
            connection
                .execute(
                    "INSERT INTO records (key, revision, value) VALUES (?1, ?2, ?3)",
                    rusqlite::params![
                        write.key.as_bytes().as_slice(),
                        1_u64.to_be_bytes().as_slice(),
                        write.value.to_canonical_bytes()
                    ],
                )
                .unwrap();
        }
        // Both connection and its open transaction deliberately skip Drop.
        std::process::exit(0);
    }
    std::process::exit(0);
}

#[test]
fn existing_schema_or_ciphertext_corruption_never_silently_initializes_an_empty_store() {
    let scratch = Scratch::new();
    let mut repository = SqliteRepository::create(&scratch.0).unwrap();
    repository.commit(&transaction(None)).unwrap();
    let connection = rusqlite::Connection::open(&scratch.0).unwrap();
    connection
        .execute("UPDATE records SET value = X'8300'", [])
        .unwrap();
    assert_eq!(
        repository.read(LocalRecordId::from_bytes([1; 32])),
        Err(RepositoryError::Corrupt)
    );
    connection.pragma_update(None, "user_version", 2).unwrap();
    drop(connection);
    drop(repository);
    assert!(matches!(
        SqliteRepository::open(&scratch.0),
        Err(RepositoryError::Corrupt)
    ));
    assert!(matches!(
        SqliteRepository::create(&scratch.0),
        Err(RepositoryError::Conflict)
    ));
}
