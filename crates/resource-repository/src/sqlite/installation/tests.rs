use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::SqliteRepository;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Boundary {
    Written,
    FileSynced,
    Linked,
    Published,
    Cleaned,
}

const BOUNDARIES: [Boundary; 5] = [
    Boundary::Written,
    Boundary::FileSynced,
    Boundary::Linked,
    Boundary::Published,
    Boundary::Cleaned,
];
const STORE: LocalStoreId = LocalStoreId::from_bytes([0x41; 32]);
const OTHER: LocalStoreId = LocalStoreId::from_bytes([0x43; 32]);

impl InstallationMetadata {
    pub(super) fn inject(&mut self, boundary: Boundary) -> Result<(), RepositoryError> {
        if self.fault.is_some_and(|(expected, _)| expected == boundary) {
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
                "noosalt-installation-{}-{}",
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

    fn metadata(&self) -> PathBuf {
        self.0.join("repository.sqlite.installation")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn identity_retries_every_publication_boundary_under_the_original_physical_writer() {
    for boundary in BOUNDARIES {
        let scratch = Scratch::new();
        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        assert_eq!(reservation.installation_id(), Ok(None));
        reservation.access.installation.fault = Some((boundary, false));
        assert_eq!(
            reservation.bind_installation(STORE),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert!(matches!(
            SqliteRepository::reserve_create(scratch.database()),
            Err(RepositoryError::Busy)
        ));
        assert!(!scratch.database().try_exists().unwrap());
        assert_eq!(
            reservation.installation_id().unwrap(),
            (boundary >= Boundary::Linked).then_some(STORE)
        );
        reservation.bind_installation(STORE).unwrap();
        let bytes = std::fs::read(scratch.metadata()).unwrap();
        assert_eq!(
            bytes,
            LocalInstallationV1 { store: STORE }.to_canonical_bytes()
        );
        assert_eq!(
            std::fs::metadata(scratch.metadata())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
        assert_eq!(
            reservation.bind_installation(OTHER),
            Err(RepositoryError::Conflict)
        );
        assert_eq!(std::fs::read(scratch.metadata()).unwrap(), bytes);

        let mut repository = reservation.create().unwrap();
        assert_eq!(repository.installation_id(), Ok(Some(STORE)));
        assert!(matches!(
            SqliteRepository::open(scratch.database()),
            Err(RepositoryError::Busy)
        ));
        drop(repository);
        let alias = scratch.0.join("alias.sqlite");
        symlink(scratch.database(), &alias).unwrap();
        let mut repository = SqliteRepository::open(alias).unwrap();
        assert_eq!(repository.installation_id(), Ok(Some(STORE)));
    }
}

#[test]
fn creation_reuses_the_published_identity_after_reservation_drop_and_preserves_unknown_staging() {
    let scratch = Scratch::new();
    let staged = scratch
        .0
        .join("repository.sqlite.installation.pending.0000000000000000");
    let unknown = b"unknown or partial staging must not be overwritten";
    std::fs::write(&staged, unknown).unwrap();
    let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
    reservation.bind_installation(STORE).unwrap();
    drop(reservation);
    assert!(!scratch.database().try_exists().unwrap());
    assert_eq!(std::fs::read(&staged).unwrap(), unknown);
    let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
    assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
    assert_eq!(
        reservation.bind_installation(OTHER),
        Err(RepositoryError::Conflict)
    );
    assert!(!scratch.database().try_exists().unwrap());
}

#[test]
fn malformed_nonregular_and_oversized_metadata_never_looks_like_an_absent_installation() {
    let canonical = LocalInstallationV1 { store: STORE }.to_canonical_bytes();
    for fault in 0..8 {
        let scratch = Scratch::new();
        let path = scratch.metadata();
        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        match fault {
            0 => std::fs::write(&path, []).unwrap(),
            1..=3 => {
                let mut bytes = canonical.clone();
                match fault {
                    1 => bytes[1] = 2,
                    2 => bytes[4] ^= 1,
                    _ => bytes.push(0),
                }
                std::fs::write(&path, bytes).unwrap();
            }
            4 => File::create(&path).unwrap().set_len(1_u64 << 32).unwrap(),
            5 => {
                let outside = scratch.0.join("outside");
                std::fs::write(&outside, &canonical).unwrap();
                symlink(outside, &path).unwrap();
            }
            6 => symlink(scratch.0.join("missing"), &path).unwrap(),
            _ => std::fs::create_dir(&path).unwrap(),
        }
        let metadata = path.symlink_metadata().unwrap();
        let original = (fault < 4 || fault == 5).then(|| std::fs::read(&path).unwrap());
        assert_eq!(reservation.installation_id(), Err(RepositoryError::Corrupt));
        assert_eq!(
            reservation.bind_installation(STORE),
            Err(RepositoryError::Corrupt)
        );
        assert_eq!(path.symlink_metadata().unwrap().len(), metadata.len());
        assert_eq!(path.is_symlink(), metadata.is_symlink());
        if let Some(original) = original {
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        assert!(!scratch.database().try_exists().unwrap());
    }
}

#[test]
fn known_metadata_cannot_disappear_or_change_across_the_writer_transfer() {
    for changed in [false, true] {
        let scratch = Scratch::new();
        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        reservation.bind_installation(STORE).unwrap();
        if changed {
            std::fs::write(
                scratch.metadata(),
                LocalInstallationV1 { store: OTHER }.to_canonical_bytes(),
            )
            .unwrap();
        } else {
            std::fs::remove_file(scratch.metadata()).unwrap();
        }
        assert_eq!(reservation.installation_id(), Err(RepositoryError::Corrupt));
        assert_eq!(
            reservation.bind_installation(STORE),
            Err(RepositoryError::Corrupt)
        );
        assert!(matches!(
            reservation.create(),
            Err(RepositoryError::Corrupt)
        ));
        assert!(!scratch.database().try_exists().unwrap());

        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        std::fs::write(
            scratch.metadata(),
            LocalInstallationV1 { store: STORE }.to_canonical_bytes(),
        )
        .unwrap();
        assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
        let mut repository = reservation.create().unwrap();
        std::fs::remove_file(scratch.metadata()).unwrap();
        assert_eq!(repository.installation_id(), Err(RepositoryError::Corrupt));
        std::fs::write(
            scratch.metadata(),
            LocalInstallationV1 { store: OTHER }.to_canonical_bytes(),
        )
        .unwrap();
        assert_eq!(repository.installation_id(), Err(RepositoryError::Corrupt));
    }
}

#[test]
fn late_database_presence_does_not_authorize_a_new_identity_or_modify_unknown_bytes() {
    let scratch = Scratch::new();
    let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
    let bytes = b"late unknown database, never initialize or bind over it";
    std::fs::write(scratch.database(), bytes).unwrap();
    assert_eq!(
        reservation.bind_installation(STORE),
        Err(RepositoryError::Conflict)
    );
    assert!(!scratch.metadata().try_exists().unwrap());
    assert_eq!(std::fs::read(scratch.database()).unwrap(), bytes);
}

#[test]
fn process_exit_on_each_identity_boundary_reuses_only_a_published_complete_identifier() {
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let scratch = Scratch::new();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite::installation::tests::identity_exit_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_IDENTITY_DATABASE", scratch.database())
            .env("NOOSALT_TEST_IDENTITY_BOUNDARY", index.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
        assert_eq!(
            reservation.installation_id().unwrap(),
            (boundary >= Boundary::Linked).then_some(STORE)
        );
        reservation.bind_installation(STORE).unwrap();
        assert_eq!(reservation.installation_id(), Ok(Some(STORE)));
        assert!(!scratch.database().try_exists().unwrap());
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn identity_exit_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_IDENTITY_DATABASE").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_IDENTITY_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let mut reservation = SqliteRepository::reserve_create(database).unwrap();
    reservation.access.installation.fault = Some((BOUNDARIES[boundary], true));
    reservation.bind_installation(STORE).unwrap();
    panic!("expected abrupt exit at the identity publication boundary")
}
