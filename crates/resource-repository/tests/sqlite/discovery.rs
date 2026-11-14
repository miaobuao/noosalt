use std::os::unix::fs::symlink;

use resource_repository::SqliteInstallation;
use resource_types::LocalStoreId;
use resource_types::local::LocalInstallationV1;

use super::*;

const STORE: LocalStoreId = LocalStoreId::from_bytes([0x61; 32]);

fn sidecar(path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

#[test]
fn discovery_transfers_one_physical_writer_without_treating_format_or_locator_as_initialization() {
    let scratch = Scratch::new();
    let SqliteInstallation::Unformatted(mut reservation) =
        SqliteRepository::discover(&scratch.0).unwrap()
    else {
        panic!("expected an unformatted namespace")
    };
    assert_eq!(reservation.installation_id(), Ok(None));
    assert!(!scratch.0.try_exists().unwrap());
    reservation_worker(&scratch.0, "busy");
    reservation.bind_installation(STORE).unwrap();
    drop(reservation);
    let SqliteInstallation::Unformatted(mut reservation) =
        SqliteRepository::discover(&scratch.0).unwrap()
    else {
        panic!("a locator is not a database")
    };
    assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
    let mut repository = reservation.finish().unwrap();
    repository.commit(&transaction(None)).unwrap();
    drop(repository);
    let SqliteInstallation::Existing(mut opening) = SqliteRepository::discover(&scratch.0).unwrap()
    else {
        panic!("an existing database must not become a new-installation reservation")
    };
    assert_eq!(opening.installation_id(), Ok(Some(STORE)));
    reservation_worker(&scratch.0, "busy");
    let alias = scratch.0.with_file_name("database-alias");
    symlink(&scratch.0, &alias).unwrap();
    assert!(matches!(
        SqliteRepository::discover(&alias),
        Err(RepositoryError::Busy)
    ));
    let mut repository = opening.finish().unwrap();
    assert_eq!(repository.installation_id(), Ok(Some(STORE)));
    assert_eq!(
        repository
            .read(LocalRecordId::from_bytes([1; 32]))
            .unwrap()
            .unwrap()
            .value,
        value(1)
    );
    drop(repository);
    let SqliteInstallation::Existing(opening) = SqliteRepository::discover(alias).unwrap() else {
        panic!("a physical leaf alias is the same existing installation")
    };
    drop(opening.finish().unwrap());
}

#[test]
fn an_existing_missing_binding_or_invalid_format_is_never_reclassified_or_reinitialized() {
    for bytes in [
        None,
        Some(b"".as_slice()),
        Some(b"unknown partial database".as_slice()),
    ] {
        let scratch = Scratch::new();
        if let Some(bytes) = bytes {
            std::fs::write(&scratch.0, bytes).unwrap();
        } else {
            drop(SqliteRepository::create(&scratch.0).unwrap());
        }
        let original = std::fs::read(&scratch.0).unwrap();
        let SqliteInstallation::Existing(mut opening) =
            SqliteRepository::discover(&scratch.0).unwrap()
        else {
            panic!("even an empty unknown file is not an unformatted namespace")
        };
        assert_eq!(opening.installation_id(), Ok(None));
        assert!(!sidecar(&scratch.0, ".installation").try_exists().unwrap());
        if bytes.is_some() {
            let failure = opening.finish().err().unwrap();
            assert_eq!(failure.error(), RepositoryError::Corrupt);
            assert_eq!(std::fs::read(&scratch.0).unwrap(), original);
            assert!(matches!(
                SqliteRepository::discover(&scratch.0),
                Err(RepositoryError::Busy)
            ));
        } else {
            let mut repository = opening.finish().unwrap();
            assert_eq!(repository.installation_id(), Ok(None));
            assert_eq!(
                repository.read(LocalRecordId::from_bytes([1; 32])),
                Ok(None)
            );
        }
    }
    let scratch = Scratch::new();
    let wal = sidecar(&scratch.0, "-wal");
    std::fs::write(&wal, b"unknown WAL without a database").unwrap();
    assert!(matches!(
        SqliteRepository::discover(&scratch.0),
        Err(RepositoryError::Conflict)
    ));
    assert_eq!(
        std::fs::read(wal).unwrap(),
        b"unknown WAL without a database"
    );
    assert!(!scratch.0.try_exists().unwrap());
}

#[test]
fn a_busy_opening_barrier_retains_the_writer_and_observations_until_exact_recovery() {
    let scratch = Scratch::new();
    let mut reservation = SqliteRepository::reserve_create(&scratch.0).unwrap();
    reservation.bind_installation(STORE).unwrap();
    let mut repository = reservation.finish().unwrap();
    repository.commit(&transaction(None)).unwrap();
    drop(repository);
    let mut opening = SqliteRepository::reserve_open(&scratch.0).unwrap();
    assert_eq!(opening.installation_id(), Ok(Some(STORE)));
    let reader = rusqlite::Connection::open(&scratch.0).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM records", [], |row| row.get(0))
        .unwrap();
    let writer = rusqlite::Connection::open(&scratch.0).unwrap();
    writer
        .execute(
            "UPDATE records SET revision = ?1",
            [2_u64.to_be_bytes().as_slice()],
        )
        .unwrap();
    let failure = opening.finish().err().unwrap();
    assert_eq!(failure.error(), RepositoryError::Busy);
    assert_eq!(
        format!("{failure:?}"),
        "SqliteOpenFailure { error: Busy, .. }"
    );
    reservation_worker(&scratch.0, "busy");
    let mut opening = failure.into_reservation();
    assert_eq!(opening.installation_id(), Ok(Some(STORE)));
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    drop(writer);
    let mut repository = opening.finish().unwrap();
    assert_eq!(repository.installation_id(), Ok(Some(STORE)));
    for byte in [1, 2] {
        let record = repository
            .read(LocalRecordId::from_bytes([byte; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(record.revision.get(), 2);
        assert_eq!(record.value, value(byte));
    }
}

#[test]
fn the_observed_existing_file_cannot_be_replaced_removed_or_given_another_physical_name() {
    for tamper in 0..4 {
        let scratch = Scratch::new();
        drop(SqliteRepository::create(&scratch.0).unwrap());
        let opening = SqliteRepository::reserve_open(&scratch.0).unwrap();
        let other = scratch.0.with_file_name("other.sqlite");
        match tamper {
            0 => std::fs::remove_file(&scratch.0).unwrap(),
            1 => {
                drop(SqliteRepository::create(&other).unwrap());
                std::fs::rename(&other, &scratch.0).unwrap();
            }
            2 => std::fs::hard_link(&scratch.0, other).unwrap(),
            _ => {
                std::fs::rename(&scratch.0, &other).unwrap();
                symlink(&other, &scratch.0).unwrap();
            }
        }
        let failure = opening.finish().err().unwrap();
        assert_eq!(failure.error(), RepositoryError::Corrupt);
        reservation_worker(&scratch.0, "busy");
        if scratch.0.symlink_metadata().is_ok() {
            std::fs::remove_file(&scratch.0).unwrap();
        }
        let failure = failure.into_reservation().finish().err().unwrap();
        assert_eq!(failure.error(), RepositoryError::Corrupt);
        assert!(!scratch.0.try_exists().unwrap());
    }
}

#[test]
fn opening_preserves_missing_locator_evidence_even_when_the_original_bytes_are_restored() {
    let scratch = Scratch::new();
    let mut reservation = SqliteRepository::reserve_create(&scratch.0).unwrap();
    reservation.bind_installation(STORE).unwrap();
    drop(reservation.finish().unwrap());
    let mut opening = SqliteRepository::reserve_open(&scratch.0).unwrap();
    assert_eq!(opening.installation_id(), Ok(Some(STORE)));
    let locator = sidecar(&scratch.0, ".installation");
    std::fs::remove_file(&locator).unwrap();
    assert_eq!(opening.installation_id(), Err(RepositoryError::Corrupt));
    std::fs::write(
        locator,
        LocalInstallationV1 { store: STORE }.to_canonical_bytes(),
    )
    .unwrap();
    let failure = opening.finish().err().unwrap();
    assert_eq!(failure.error(), RepositoryError::Corrupt);
    assert_eq!(failure.into_error(), RepositoryError::Corrupt);
    let mut repository = SqliteRepository::open(&scratch.0).unwrap();
    assert_eq!(repository.installation_id(), Ok(Some(STORE)));
}
