use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use replica_kernel::repository::{InstallationDatabaseState, InstallationRepository, Repository};

use super::*;
use crate::SqliteRepository;
use crate::sqlite::immutable::Boundary;

const STORE: LocalStoreId = LocalStoreId::from_bytes([0x61; 32]);
const PLAN: &[u8] = b"opaque exact canonical initial ciphertext plan";
const BOUNDARIES: [Boundary; 5] = [
    Boundary::Written,
    Boundary::FileSynced,
    Boundary::Linked,
    Boundary::Published,
    Boundary::Cleaned,
];

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-bootstrap-metadata-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("{error}"),
            }
        }
    }
    fn database(&self) -> PathBuf {
        self.0.join("repository.sqlite")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn execute(
    metadata: &mut BootstrapMetadata,
    artifact: usize,
    directory: &File,
) -> Result<(), RepositoryError> {
    match artifact {
        0 => metadata.begin(STORE, directory),
        1 => metadata.save_plan(STORE, PLAN, directory),
        2 => metadata.complete(STORE, LocalBootstrapPlanId::for_plan(PLAN), directory),
        _ => unreachable!(),
    }
}

fn seed(metadata: &mut BootstrapMetadata, artifact: usize, directory: &File) {
    metadata.snapshot(PLAN.len(), directory).unwrap();
    for previous in 0..artifact {
        execute(metadata, previous, directory).unwrap();
    }
}

fn inject(metadata: &mut BootstrapMetadata, artifact: usize, boundary: Boundary, exit: bool) {
    let file = match artifact {
        0 => &mut metadata.intent,
        1 => &mut metadata.plan,
        2 => &mut metadata.completion,
        _ => unreachable!(),
    };
    file.fault = Some((boundary, exit));
}

#[test]
fn every_bootstrap_artifact_retains_original_bytes_and_writer_across_all_publication_faults() {
    for artifact in 0..3 {
        for boundary in BOUNDARIES {
            let scratch = Scratch::new();
            let reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
            let directory = File::open(&scratch.0).unwrap();
            let mut metadata = BootstrapMetadata::new(&scratch.database());
            seed(&mut metadata, artifact, &directory);
            inject(&mut metadata, artifact, boundary, false);
            assert_eq!(
                execute(&mut metadata, artifact, &directory),
                Err(RepositoryError::OutcomeUnknown)
            );
            assert!(matches!(
                SqliteRepository::reserve_create(scratch.database()),
                Err(RepositoryError::Busy)
            ));
            let state = metadata.snapshot(PLAN.len(), &directory).unwrap();
            let present = match artifact {
                0 => state.intent.is_some(),
                1 => state.plan.is_some(),
                _ => state.completion.is_some(),
            };
            assert_eq!(present, boundary >= Boundary::Linked);
            execute(&mut metadata, artifact, &directory).unwrap();
            let suffix = [
                ".bootstrap.intent",
                ".bootstrap.plan",
                ".bootstrap.complete",
            ][artifact];
            let file = scratch.0.join(format!("repository.sqlite{suffix}"));
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert!(!scratch.database().try_exists().unwrap());
            drop(reservation);
        }
    }
}

#[test]
fn process_exit_at_every_bootstrap_publication_boundary_reuses_only_complete_immutable_records() {
    for artifact in 0..3 {
        for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
            let scratch = Scratch::new();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite::bootstrap::tests::bootstrap_exit_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_BOOTSTRAP_DATABASE", scratch.database())
                .env("NOOSALT_TEST_BOOTSTRAP_ARTIFACT", artifact.to_string())
                .env("NOOSALT_TEST_BOOTSTRAP_BOUNDARY", index.to_string())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let _reservation = SqliteRepository::reserve_create(scratch.database()).unwrap();
            let directory = File::open(&scratch.0).unwrap();
            let mut metadata = BootstrapMetadata::new(&scratch.database());
            let state = metadata.snapshot(PLAN.len(), &directory).unwrap();
            let present = match artifact {
                0 => state.intent.is_some(),
                1 => state.plan.is_some(),
                _ => state.completion.is_some(),
            };
            assert_eq!(present, boundary >= Boundary::Linked);
            execute(&mut metadata, artifact, &directory).unwrap();
            assert!(!scratch.database().try_exists().unwrap());
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without metadata destructors"]
fn bootstrap_exit_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_BOOTSTRAP_DATABASE").unwrap());
    let artifact: usize = std::env::var("NOOSALT_TEST_BOOTSTRAP_ARTIFACT")
        .unwrap()
        .parse()
        .unwrap();
    let boundary: usize = std::env::var("NOOSALT_TEST_BOOTSTRAP_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let _reservation = SqliteRepository::reserve_create(&database).unwrap();
    let directory = File::open(database.parent().unwrap()).unwrap();
    let mut metadata = BootstrapMetadata::new(&database);
    seed(&mut metadata, artifact, &directory);
    inject(&mut metadata, artifact, BOUNDARIES[boundary], true);
    execute(&mut metadata, artifact, &directory).unwrap();
    panic!("expected publication exit")
}

#[test]
fn lifecycle_retains_the_original_writer_and_never_formats_from_ordinary_recovery() {
    let scratch = Scratch::new();
    let mut repository = SqliteRepository::discover(scratch.database())
        .unwrap()
        .into_repository();
    assert_eq!(
        repository.database_state(),
        InstallationDatabaseState::Absent
    );
    assert_eq!(repository.recover(), Err(RepositoryError::OutcomeUnknown));
    assert_eq!(
        repository.prepare_database(),
        Err(RepositoryError::InvalidTransaction)
    );
    assert!(!scratch.database().try_exists().unwrap());
    repository.bootstrap_snapshot(PLAN.len()).unwrap();
    repository.begin_bootstrap(STORE).unwrap();
    repository.bind_installation(STORE).unwrap();
    repository.save_bootstrap_plan(STORE, PLAN).unwrap();
    repository.prepare_database().unwrap();
    assert_eq!(repository.database_state(), InstallationDatabaseState::Open);
    repository
        .complete_bootstrap(STORE, LocalBootstrapPlanId::for_plan(PLAN))
        .unwrap();
    assert!(matches!(
        SqliteRepository::open(scratch.database()),
        Err(RepositoryError::Busy)
    ));
    drop(repository);
    let mut repository = SqliteRepository::discover(scratch.database())
        .unwrap()
        .into_repository();
    let snapshot = repository.bootstrap_snapshot(PLAN.len()).unwrap();
    assert_eq!(
        snapshot.intent,
        Some(LocalBootstrapIntentV1 { store: STORE })
    );
    assert_eq!(snapshot.plan.as_deref(), Some(PLAN));
    assert_eq!(
        snapshot.completion,
        Some(LocalBootstrapCompletionV1 {
            store: STORE,
            plan: LocalBootstrapPlanId::for_plan(PLAN)
        })
    );
    repository.prepare_database().unwrap();
    repository.recover().unwrap();
    let moved = scratch.0.join("moved.sqlite");
    std::fs::rename(scratch.database(), &moved).unwrap();
    assert_eq!(repository.recover(), Err(RepositoryError::Corrupt));
    assert!(!scratch.database().try_exists().unwrap());
    std::fs::rename(moved, scratch.database()).unwrap();
    assert_eq!(repository.recover(), Err(RepositoryError::Corrupt));
}

#[test]
fn unknown_installation_evidence_does_not_authorize_a_fresh_bootstrap() {
    for suffix in [
        ".installation",
        ".format.pending.0000000000000000",
        ".bootstrap.plan.pending.0000000000000000",
        ".objects",
        ".unexpected",
    ] {
        let scratch = Scratch::new();
        let mut repository = SqliteRepository::discover(scratch.database())
            .unwrap()
            .into_repository();
        let path = scratch.0.join(format!("repository.sqlite{suffix}"));
        if suffix == ".installation" {
            std::fs::write(
                &path,
                protocol_types::local::LocalInstallationV1 { store: STORE }.to_canonical_bytes(),
            )
            .unwrap();
        } else {
            std::fs::write(&path, b"unknown evidence").unwrap();
        }
        let original = std::fs::read(&path).unwrap();
        assert_eq!(
            repository.begin_bootstrap(STORE),
            Err(RepositoryError::Conflict)
        );
        assert_eq!(std::fs::read(path).unwrap(), original);
        assert!(!scratch.database().try_exists().unwrap());
    }
}

#[test]
fn malformed_sparse_or_symlinked_bootstrap_data_is_not_absent_and_never_repaired() {
    for artifact in 0..3 {
        for shape in 0..4 {
            let scratch = Scratch::new();
            let directory = File::open(&scratch.0).unwrap();
            let mut metadata = BootstrapMetadata::new(&scratch.database());
            seed(&mut metadata, artifact, &directory);
            let suffix = [
                ".bootstrap.intent",
                ".bootstrap.plan",
                ".bootstrap.complete",
            ][artifact];
            let path = scratch.0.join(format!("repository.sqlite{suffix}"));
            match shape {
                0 => std::fs::write(&path, []).unwrap(),
                1 => OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap()
                    .set_len(1_u64 << 32)
                    .unwrap(),
                2 => {
                    let outside = scratch.0.join("outside");
                    std::fs::write(&outside, b"unknown").unwrap();
                    symlink(&outside, &path).unwrap();
                }
                _ => std::fs::create_dir(&path).unwrap(),
            }
            assert!(matches!(
                metadata.snapshot(PLAN.len(), &directory),
                Err(RepositoryError::Corrupt)
            ));
            assert!(path.symlink_metadata().is_ok());
            assert_eq!(
                execute(&mut metadata, artifact, &directory),
                Err(RepositoryError::Corrupt)
            );
        }
    }
}

#[test]
fn observed_bootstrap_artifacts_cannot_disappear_or_change_even_after_later_restoration() {
    for artifact in 0..3 {
        for removed in [false, true] {
            let scratch = Scratch::new();
            let directory = File::open(&scratch.0).unwrap();
            let mut metadata = BootstrapMetadata::new(&scratch.database());
            seed(&mut metadata, 2, &directory);
            execute(&mut metadata, 2, &directory).unwrap();
            metadata.snapshot(PLAN.len(), &directory).unwrap();
            let suffix = [
                ".bootstrap.intent",
                ".bootstrap.plan",
                ".bootstrap.complete",
            ][artifact];
            let path = scratch.0.join(format!("repository.sqlite{suffix}"));
            let original = std::fs::read(&path).unwrap();
            if removed {
                std::fs::remove_file(&path).unwrap();
            } else {
                let mut wrong = original.clone();
                *wrong.last_mut().unwrap() ^= 1;
                std::fs::write(&path, wrong).unwrap();
            }
            assert!(matches!(
                metadata.snapshot(PLAN.len(), &directory),
                Err(RepositoryError::Corrupt)
            ));
            std::fs::write(&path, original).unwrap();
            assert_eq!(metadata.check(&directory), Err(RepositoryError::Corrupt));
            assert!(matches!(
                metadata.snapshot(PLAN.len(), &directory),
                Err(RepositoryError::Corrupt)
            ));
        }
    }
}
