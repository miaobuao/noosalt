#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use resource_core::repository::{RecordWrite, Repository, RepositoryError, RepositoryTransaction};
use resource_repository::SqliteRepository;
use resource_types::LocalRecordId;
use resource_types::cipher::ObjectNonce;
use resource_types::codec::WireValue;
use resource_types::local::{EncryptedLocalRecordV1, RecordRevision};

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
            })
            .into(),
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
