use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use protocol_types::LocalRecordId;
use protocol_types::cipher::ObjectNonce;
use protocol_types::codec::WireValue;
use protocol_types::local::{EncryptedLocalRecordV1, LocalInstallationV1};
use replica_kernel::repository::{RecordWrite, Repository, RepositoryTransaction};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Boundary {
    StageCreated,
    SchemaPrepared,
    Formatted,
    FileSynced,
    Renamed,
    DirectorySynced,
    Connected,
    Recovered,
}

const BOUNDARIES: [Boundary; 8] = [
    Boundary::StageCreated,
    Boundary::SchemaPrepared,
    Boundary::Formatted,
    Boundary::FileSynced,
    Boundary::Renamed,
    Boundary::DirectorySynced,
    Boundary::Connected,
    Boundary::Recovered,
];
const STORE: LocalStoreId = LocalStoreId::from_bytes([0x69; 32]);
const RECORD: LocalRecordId = LocalRecordId::from_bytes([0x71; 32]);

impl SqliteCreateReservation {
    pub(super) fn inject(&self, boundary: Boundary) -> Result<(), RepositoryError> {
        if self
            .fault
            .get()
            .is_some_and(|(expected, _)| expected == boundary)
        {
            let (_, exit) = self.fault.take().unwrap();
            if exit {
                std::process::exit(0);
            }
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-format-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }

    fn database(&self) -> PathBuf {
        self.0.join("repository.sqlite")
    }

    fn pending(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".format.pending."))
            .map(|path| {
                let bytes = std::fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn write_one(repository: &mut SqliteRepository) -> EncryptedLocalRecordV1 {
    let value = EncryptedLocalRecordV1 {
        nonce: ObjectNonce::from_bytes([0x73; 24]),
        ciphertext: vec![0x79; 16],
    };
    repository
        .commit(&RepositoryTransaction {
            require_empty: true,
            writes: vec![RecordWrite {
                key: RECORD,
                expected: None,
                value: value.clone(),
                prunable: false,
            }],
        })
        .unwrap();
    value
}

fn assert_complete_empty_format(path: &Path) {
    let metadata = path.symlink_metadata().unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let application: u32 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .unwrap();
    let schema: u32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(application, APPLICATION_ID);
    assert_eq!(schema, 1);
    let count: i64 = connection
        .query_row("SELECT count(*) FROM records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
}

#[test]
fn every_format_failure_retains_the_writer_and_only_publishes_the_original_complete_inode() {
    for boundary in BOUNDARIES {
        let scratch = Scratch::new();
        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        reservation.bind_installation(STORE).unwrap();
        reservation.fault.set(Some((boundary, false)));
        let failure = reservation.finish().err().unwrap();
        assert_eq!(failure.error(), RepositoryError::OutcomeUnknown);
        assert_eq!(
            format!("{failure:?}"),
            "SqliteCreateFailure { error: OutcomeUnknown, .. }"
        );
        assert!(matches!(
            SqliteRepository::reserve_create(scratch.database()),
            Err(RepositoryError::Busy)
        ));
        let partial = (boundary < Boundary::Formatted).then(|| scratch.pending());
        let mut reservation = failure.into_reservation();
        assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
        let original = match &reservation.state {
            CreationState::Prepared { file, .. } | CreationState::Published(file) => {
                let metadata = file.metadata().unwrap();
                Some((metadata.dev(), metadata.ino()))
            }
            CreationState::Vacant => None,
            CreationState::Rejected(_) => panic!("transient failure must retain preparation"),
        };
        if boundary < Boundary::Renamed {
            assert!(!scratch.database().try_exists().unwrap());
            for suffix in ["-wal", "-shm", "-journal"] {
                assert!(!suffixed(&scratch.database(), suffix).try_exists().unwrap());
            }
        } else {
            assert_complete_empty_format(&scratch.database());
        }
        let mut repository = reservation.finish().unwrap();
        assert_eq!(repository.installation_id(), Ok(Some(STORE)));
        assert_complete_empty_format(&scratch.database());
        if let Some(original) = original {
            let metadata = scratch.database().metadata().unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), original);
        }
        if let Some(partial) = partial {
            assert_eq!(scratch.pending(), partial);
        } else {
            assert!(scratch.pending().is_empty());
        }
        assert!(matches!(
            SqliteRepository::open(scratch.database()),
            Err(RepositoryError::Busy)
        ));
        let value = write_one(&mut repository);
        drop(repository);
        let mut repository = SqliteRepository::open(scratch.database()).unwrap();
        assert_eq!(repository.installation_id(), Ok(Some(STORE)));
        assert_eq!(repository.read(RECORD).unwrap().unwrap().value, value);
    }
}

#[test]
fn exits_on_all_format_boundaries_leave_either_no_database_or_a_complete_single_link_database() {
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let scratch = Scratch::new();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite::creation::tests::format_exit_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_FORMAT_DATABASE", scratch.database())
            .env("NOOSALT_TEST_FORMAT_BOUNDARY", index.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{boundary:?}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let pending = scratch.pending();
        let mut repository = if boundary < Boundary::Renamed {
            assert!(!scratch.database().try_exists().unwrap());
            let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
            assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
            reservation.finish().unwrap()
        } else {
            assert_complete_empty_format(&scratch.database());
            assert!(matches!(
                SqliteRepository::reserve_create(scratch.database()),
                Err(RepositoryError::Conflict)
            ));
            SqliteRepository::open(scratch.database()).unwrap()
        };
        assert_eq!(scratch.pending(), pending);
        assert_eq!(repository.installation_id(), Ok(Some(STORE)));
        assert_complete_empty_format(&scratch.database());
        let value = write_one(&mut repository);
        drop(repository);
        let repository = SqliteRepository::open(scratch.database()).unwrap();
        assert_eq!(repository.read(RECORD).unwrap().unwrap().value, value);
    }
}

#[test]
#[ignore = "subprocess helper exits without format or SQLite destructors"]
fn format_exit_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_FORMAT_DATABASE").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_FORMAT_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let mut reservation = SqliteRepository::reserve_create(database).unwrap();
    reservation.bind_installation(STORE).unwrap();
    reservation.fault.set(Some((BOUNDARIES[boundary], true)));
    if let Err(_err) = reservation.finish() {}
    panic!("expected abrupt exit at the format boundary")
}

#[test]
fn a_published_database_cannot_disappear_change_inodes_or_gain_a_second_physical_name() {
    for tamper in 0..5 {
        let scratch = Scratch::new();
        let reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        reservation.fault.set(Some((Boundary::Renamed, false)));
        let reservation = reservation.finish().err().unwrap().into_reservation();
        let other = scratch.0.join("other.sqlite");
        match tamper {
            0 => std::fs::remove_file(scratch.database()).unwrap(),
            1 => {
                drop(SqliteRepository::create(&other).unwrap());
                std::fs::rename(&other, scratch.database()).unwrap();
            }
            2 => std::fs::hard_link(scratch.database(), &other).unwrap(),
            3 => {
                std::fs::rename(scratch.database(), &other).unwrap();
                symlink(&other, scratch.database()).unwrap();
            }
            _ => std::fs::write(scratch.database(), b"corrupt published original inode").unwrap(),
        }
        let failure = reservation.finish().err().unwrap();
        assert_eq!(failure.error(), RepositoryError::Corrupt, "tamper={tamper}");
        assert!(matches!(
            SqliteRepository::reserve_create(scratch.database()),
            Err(RepositoryError::Busy)
        ));
        if scratch.database().symlink_metadata().is_ok() {
            std::fs::remove_file(scratch.database()).unwrap();
        }
        let failure = failure.into_reservation().finish().err().unwrap();
        assert_eq!(failure.error(), RepositoryError::Corrupt);
        assert!(!scratch.database().try_exists().unwrap());
    }
}

#[test]
fn a_late_valid_format_is_not_adopted_and_clearing_it_does_not_authorize_reinitialization() {
    let scratch = Scratch::new();
    let reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
    reservation.fault.set(Some((Boundary::FileSynced, false)));
    let reservation = reservation.finish().err().unwrap().into_reservation();
    let other = scratch.0.join("other.sqlite");
    drop(SqliteRepository::create(&other).unwrap());
    std::fs::rename(&other, scratch.database()).unwrap();
    let unknown = std::fs::read(scratch.database()).unwrap();
    let failure = reservation.finish().err().unwrap();
    assert_eq!(failure.error(), RepositoryError::Conflict);
    assert_eq!(std::fs::read(scratch.database()).unwrap(), unknown);
    std::fs::remove_file(scratch.database()).unwrap();
    let failure = failure.into_reservation().finish().err().unwrap();
    assert_eq!(failure.error(), RepositoryError::Conflict);
    assert!(!scratch.database().try_exists().unwrap());
}

#[test]
fn an_uncertain_rename_is_resolved_only_by_the_original_file_identity() {
    for committed in [false, true] {
        let scratch = Scratch::new();
        let reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        reservation.fault.set(Some((Boundary::FileSynced, false)));
        let reservation = reservation.finish().err().unwrap().into_reservation();
        let CreationState::Prepared { path, file } = &reservation.state else {
            panic!("expected a retained complete format")
        };
        let original = file.metadata().unwrap().ino();
        if committed {
            rename_noreplace(&reservation.access.directory, path, &scratch.database()).unwrap();
        }
        let repository = reservation.finish().unwrap();
        assert_eq!(scratch.database().metadata().unwrap().ino(), original);
        assert!(scratch.pending().is_empty());
        assert_eq!(repository.read(RECORD), Ok(None));
        assert_complete_empty_format(&scratch.database());
    }
}

#[test]
fn explicitly_discarding_a_failure_releases_only_ownership_not_prepared_or_published_data() {
    for boundary in [Boundary::FileSynced, Boundary::Renamed] {
        let scratch = Scratch::new();
        let reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        reservation.fault.set(Some((boundary, false)));
        let failure = reservation.finish().err().unwrap();
        let pending = scratch.pending();
        let published = scratch.database().try_exists().unwrap();
        assert_eq!(failure.into_error(), RepositoryError::OutcomeUnknown);
        assert_eq!(scratch.pending(), pending);
        assert_eq!(scratch.database().try_exists().unwrap(), published);
        if published {
            drop(SqliteRepository::open(scratch.database()).unwrap());
        } else {
            drop(SqliteRepository::reserve_create(scratch.database()).unwrap());
        }
    }
}

#[test]
fn unknown_final_sidecars_and_unknown_stages_are_neither_replayed_overwritten_nor_deleted() {
    let unknown = b"unknown bytes must not be replayed or removed";
    for suffix in ["-wal", "-shm", "-journal"] {
        for late in [false, true] {
            let scratch = Scratch::new();
            let reservation =
                late.then(|| SqliteRepository::reserve_create(scratch.database()).unwrap());
            let sidecar = suffixed(&scratch.database(), suffix);
            std::fs::write(&sidecar, unknown).unwrap();
            if let Some(reservation) = reservation {
                let failure = reservation.finish().err().unwrap();
                assert_eq!(failure.error(), RepositoryError::Conflict);
                std::fs::remove_file(&sidecar).unwrap();
                assert_eq!(
                    failure.into_reservation().finish().err().unwrap().error(),
                    RepositoryError::Conflict
                );
            } else {
                assert!(matches!(
                    SqliteRepository::reserve_create(scratch.database()),
                    Err(RepositoryError::Conflict)
                ));
                assert_eq!(std::fs::read(&sidecar).unwrap(), unknown);
            }
            assert!(!scratch.database().try_exists().unwrap());
        }
    }
    let scratch = Scratch::new();
    let prefix = ".format.pending.";
    let stage0 = suffixed(&scratch.database(), &format!("{prefix}0000000000000000"));
    let stage1 = suffixed(
        &scratch.database(),
        &format!("{prefix}0000000000000001-journal"),
    );
    let stage2 = suffixed(&scratch.database(), &format!("{prefix}0000000000000002"));
    let outside = scratch.0.join("outside");
    for path in [&stage0, &stage1, &outside] {
        std::fs::write(path, unknown).unwrap();
    }
    symlink(&outside, &stage2).unwrap();
    let pending = scratch.pending();
    drop(SqliteRepository::create(scratch.database()).unwrap());
    assert_eq!(scratch.pending(), pending);
    assert_eq!(std::fs::read(outside).unwrap(), unknown);
    assert!(stage2.is_symlink());
}

#[test]
fn exclusive_rename_itself_never_replaces_a_late_file_symlink_or_directory() {
    for kind in 0..3 {
        let scratch = Scratch::new();
        let staged = scratch.0.join("staged");
        let target = scratch.database();
        std::fs::write(&staged, b"prepared format").unwrap();
        match kind {
            0 => std::fs::write(&target, b"late unrelated file").unwrap(),
            1 => symlink(scratch.0.join("missing"), &target).unwrap(),
            _ => std::fs::create_dir(&target).unwrap(),
        }
        let original = target.symlink_metadata().unwrap();
        let directory = File::open(&scratch.0).unwrap();
        assert_eq!(
            rename_noreplace(&directory, &staged, &target),
            Err(RepositoryError::Conflict)
        );
        assert_eq!(target.symlink_metadata().unwrap().ino(), original.ino());
        assert_eq!(std::fs::read(&staged).unwrap(), b"prepared format");
    }
}

#[test]
fn installation_observations_survive_a_format_failure_and_cannot_be_reset_by_later_repair() {
    let scratch = Scratch::new();
    let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
    reservation.bind_installation(STORE).unwrap();
    reservation.fault.set(Some((Boundary::FileSynced, false)));
    let reservation = reservation.finish().err().unwrap().into_reservation();
    let metadata = suffixed(&scratch.database(), ".installation");
    std::fs::remove_file(&metadata).unwrap();
    let failure = reservation.finish().err().unwrap();
    assert_eq!(failure.error(), RepositoryError::Corrupt);
    std::fs::write(
        metadata,
        LocalInstallationV1 { store: STORE }.to_canonical_bytes(),
    )
    .unwrap();
    assert_eq!(
        failure.into_reservation().finish().err().unwrap().error(),
        RepositoryError::Corrupt
    );
    assert!(!scratch.database().try_exists().unwrap());
}
